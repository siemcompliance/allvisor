"""Prepares a server with the root password, used once and never stored.

ESXi: installs the panel's public key over SSH. Proxmox: creates user, permission and token through its API.
In both cases the server's identity is already confirmed when the password goes out.
"""
import http.client
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from urllib.parse import quote, urlencode
from xml.sax.saxutils import escape

import paramiko

from . import proxmox, ssh, system
from .ssh import ConnectionFailure

PVE_USER = "panel@pve"
KEY_COMMENT = "Created by the panel"
q = shlex.quote


class SecondFactorRequired(Exception):
    """Proxmox asks for that account's second factor."""


# ==================== ESXi ====================
def _with_password(conn, password, method, script):
    """Runs a script signing in with the password, only once: a second attempt would spend another failure on the ESXi host.

    It is done inside this process, without the ssh command: the password does not go through disk, arguments or environment.
    -> (exit code or None if it was cut, output, error)
    """
    kind, key = conn["host_key"].split()[:2]
    t = None
    try:
        t = paramiko.Transport(socket.create_connection((conn["address"], conn["port"]), 10))
        t.get_security_options().key_types = tuple(["rsa-sha2-512", "rsa-sha2-256"] if kind == "ssh-rsa" else [kind])
        t.start_client(timeout=20)
        if t.get_remote_server_key().get_base64() != key:
            raise ConnectionFailure("The server's identity is not the one you confirmed. The password was not sent.")
        if method == "password":
            t.auth_password(conn["user"], password, fallback=False)
        else:
            answers = [password]
            t.auth_interactive(conn["user"], lambda title, how, asks: [answers.pop() if answers else "" for _ in asks])
        if not t.is_authenticated():
            raise paramiko.AuthenticationException
        c = t.open_session(timeout=20)
        c.settimeout(60)
        c.exec_command(script)
        out = c.makefile("rb").read().decode(errors="replace")
        return c.recv_exit_status(), out, c.makefile_stderr("rb").read().decode(errors="replace")
    except paramiko.AuthenticationException:
        raise ConnectionFailure("The ESXi host rejected the root password. After several failures in a row, ESXi locks the "
                                "account for about 15 minutes even if the password is right.")
    except paramiko.ssh_exception.IncompatiblePeer:
        raise ConnectionFailure("The server's identity is not the one you confirmed. The password was not sent.")
    except (paramiko.SSHException, OSError, EOFError) as e:
        raise ConnectionFailure(f"The SSH connection was cut: {str(e) or type(e).__name__}")
    finally:
        t and t.close()


@contextmanager
def _known(conn):
    """File with the only host key accepted: the one the person confirmed."""
    d = tempfile.mkdtemp(prefix="pm-", dir=system.TMP)
    try:
        n = conn["address"] if conn["port"] == 22 else f"[{conn['address']}]:{conn['port']}"
        with open(f"{d}/known", "w") as f:
            f.write(f"{n} {conn['host_key']}\n")
        yield f"{d}/known"
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _ssh(conn, order, options, timeout=60):
    with _known(conn) as kh:
        cmd = ["ssh", "-T", "-p", str(conn["port"]), "-l", conn["user"]]
        for o in ["StrictHostKeyChecking=yes", f"UserKnownHostsFile={system.ssh_path(kh)}", f"GlobalKnownHostsFile={os.devnull}",
                  "ConnectTimeout=10", "ControlPath=none", "ControlMaster=no", "ForwardAgent=no",
                  "UpdateHostKeys=no", *options]:
            cmd += ["-o", o]
        try:
            p = subprocess.run(cmd + ["--", conn["address"], order], stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, errors="replace", timeout=timeout, **system.HIDDEN)
        except subprocess.TimeoutExpired:
            raise ConnectionFailure(f"{conn['address']} did not respond in time over SSH.")
    if p.returncode == 255 and "HOST IDENTIFICATION HAS CHANGED" in p.stderr:
        raise ConnectionFailure("The server's identity is not the one you confirmed. The password was not sent.")
    return p.returncode, p.stdout, p.stderr


def accepts_key(conn):
    """-> (gets in with the panel's key, methods the server offers)"""
    with ssh.agent(ssh.private_key()) as s:
        rc, _, err = _ssh(conn, "true", ["BatchMode=yes", *ssh.identity(s), "PreferredAuthentications=publickey"])
    if rc != 255:
        return True, ""
    m = re.search(r"Permission denied \(([^)]*)\)", err)
    if not m:
        raise ConnectionFailure(f"Could not get into {conn['address']} over SSH: {(err.strip().splitlines() or ['no reply'])[-1]}")
    return False, m[1]


# Since ESXi 8.0 U2 keys are managed with esxcli; before, with the file. If esxcli does not leave
# the key in the file sshd reads, it is also added there. It does not touch any keys already present.
PUT = r"""
K=%s; B=%s; F=/etc/ssh/keys-root/authorized_keys
vmware -v 2>/dev/null | grep -q ESXi || { echo NOESXI; exit 3; }
if [ -s $F ] && [ -n "$(tail -c 1 $F)" ]; then echo >> $F; fi
if esxcli system ssh key list -u root >/dev/null 2>&1; then
  esxcli system ssh key list -u root | grep -qF "$B" || esxcli system ssh key add -u root -k "$K" 2>&1
fi
if ! grep -qF "$B" $F 2>/dev/null; then
  mkdir -p /etc/ssh/keys-root
  echo "$K" >> $F || exit 4
fi
echo DONE
grep -iE '^ *(pubkeyauthentication|authorizedkeysfile|permitrootlogin)' /etc/ssh/sshd_config
ls -l $F
"""
REMOVE = r"""
K=%s; B=%s; F=/etc/ssh/keys-root/authorized_keys
if esxcli system ssh key list -u root 2>/dev/null | grep -qF "$B"; then esxcli system ssh key remove -u root -k "$K" 2>&1; fi
if grep -qF "$B" $F 2>/dev/null; then T=$(grep -vF "$B" $F); printf '%%s' "${T:+$T
}" > $F; fi
grep -qF "$B" $F 2>/dev/null || echo WITHDRAWN
"""


def _script(g):
    k = ssh.public_key()
    return g % (q(k), q(k.split()[1]))


def esxi(conn, password):
    """Installs the panel's key. -> list of what was done"""
    ok, methods = accepts_key(conn)
    if ok:
        return ["The panel's key was already authorized; nothing was changed."]
    if not password:
        raise ConnectionFailure("This ESXi host does not accept the panel's key yet: the root password is needed.")
    method = next((m for m in ("keyboard-interactive", "password") if m in methods), None)
    if not method:
        raise ConnectionFailure("This ESXi host does not allow SSH sign-in with a password. Use the manual preparation from its console.")
    rc, out_path, err = _with_password(conn, password, method, _script(PUT))
    if "NOESXI" in out_path:
        raise ConnectionFailure("That server is not an ESXi host. Nothing was changed on it.")
    if "DONE" not in out_path:
        raise ConnectionFailure(f"The ESXi host did not allow the key to be saved: {(out_path + err).strip()[-300:]}")
    if not accepts_key(conn)[0]:
        raise ConnectionFailure("The key was saved on the ESXi host, but its SSH service still does not accept it. "
                            "Data to find out why: " + " | ".join(out_path.split("DONE", 1)[1].split("\n")).strip(" |"))
    return ["Panel public key authorized for root on the ESXi host."]


def withdraw_esxi(conn):
    """Removes only the panel's key, signing in with it."""
    with ssh.agent(ssh.private_key()) as s:
        rc, out_path, err = _ssh(conn, _script(REMOVE), ["BatchMode=yes", *ssh.identity(s)])
    if rc == 255 and "Permission denied" in err:
        return ["The ESXi host no longer accepted the panel's key."]
    if "WITHDRAWN" not in out_path or accepts_key(conn)[0]:
        raise ConnectionFailure(f"The key could not be withdrawn from the ESXi host. {(out_path + err).strip()[-200:]}")
    return ["Panel key withdrawn from the ESXi host."]


# ---------- enabling SSH through the official API ----------
def read_web_fingerprint(address):
    return proxmox.read_fingerprint(address, 443)


def _soap(address, fingerprint, body, cookie=None):
    k, h = proxmox._open(address, 443)
    try:
        if h != fingerprint:
            raise ConnectionFailure("The ESXi web certificate is not the one you confirmed. The password was not sent.")
        k.request("POST", "/sdk", ('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv='
                                   '"http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>' + body
                                   + "</soapenv:Body></soapenv:Envelope>").encode(),
                  {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": "urn:vim25/6.5",
                   **({"Cookie": cookie} if cookie else {})})
        r = k.getresponse()
        return r.read().decode(errors="replace"), (r.getheader("Set-Cookie") or "").split(";")[0]
    except (OSError, http.client.HTTPException) as e:
        raise ConnectionFailure(f"The ESXi host did not answer properly through its API: {e}")
    finally:
        k.close()


SSH_STEP = "In the ESXi web interface: Host > Actions > Services > Enable Secure Shell (SSH)."


def enable_ssh(address, fingerprint, password):
    r, cookie = _soap(address, fingerprint, '<Login xmlns="urn:vim25"><_this type="SessionManager">ha-sessionmgr</_this>'
                      f"<userName>root</userName><password>{escape(password)}</password></Login>")
    if "InvalidLogin" in r:
        raise ConnectionFailure("The ESXi host rejected the root password. After several failures in a row it locks the account for about 15 minutes.")
    if "LoginResponse" not in r or not cookie:
        raise ConnectionFailure(f"Could not sign in to the ESXi API. Enable it by hand. {SSH_STEP}")
    try:
        r, _ = _soap(address, fingerprint, '<StartService xmlns="urn:vim25"><_this type="HostServiceSystem">serviceSystem</_this>'
                     "<id>TSM-SSH</id></StartService>", cookie)
    finally:
        try:
            _soap(address, fingerprint, '<Logout xmlns="urn:vim25"><_this type="SessionManager">ha-sessionmgr</_this></Logout>', cookie)
        except ConnectionFailure:
            pass
    if "RestrictedVersion" in r or "prohibits execution" in r:
        raise ConnectionFailure(f"This ESXi licence (the free one) does not allow SSH to be enabled from outside. Enable it yourself and continue. {SSH_STEP}")
    if "StartServiceResponse" not in r and "InvalidState" not in r:
        m = re.search(r"<faultstring>(.*?)</faultstring>", r, re.S)
        raise ConnectionFailure(f"The ESXi host did not enable SSH ({m[1][:200] if m else 'unknown reply'}). {SSH_STEP}")


# ==================== Proxmox ====================
class _PVE:
    def __init__(self, conn, user, password, otp):
        self.conn, self.head = conn, {}
        u = user if "@" in user else user + "@pam"
        r = self("POST", "/access/ticket", dict(username=u, password=password), entry=True)
        if r.get("NeedTFA"):
            if not otp:
                raise SecondFactorRequired()
            otp = otp.strip()
            t = "totp" if re.fullmatch(r"\d{6}", otp.replace(" ", "")) else "recovery"
            r = self("POST", "/access/ticket", {"username": u, "tfa-challenge": r["ticket"],
                                                "password": f"{t}:{otp.replace(' ', '')}"}, entry=True, tfa=True)
        self.head = {"Cookie": "PVEAuthCookie=" + quote(r["ticket"], safe=""), "CSRFPreventionToken": r["CSRFPreventionToken"]}

    def __call__(self, method, path, data=None, entry=False, tfa=False):
        k, h = proxmox._open(self.conn["address"], self.conn["port"])
        try:
            if h != self.conn["fingerprint"]:
                raise ConnectionFailure("The Proxmox certificate is not the one you confirmed. The password was not sent.")
            k.request(method, "/api2/json" + path, urlencode(data) if data else None,
                      {**self.head, **({"Content-Type": "application/x-www-form-urlencoded"} if data else {})})
            r = k.getresponse()
            body = r.read()
        except (OSError, http.client.HTTPException) as e:
            raise ConnectionFailure(f"Error talking to Proxmox: {e}")
        finally:
            k.close()
        if r.status == 401 and entry:
            raise ConnectionFailure("Proxmox rejected the second factor code." if tfa else
                                "Proxmox rejected the user or the password.")
        if r.status == 403:
            raise ConnectionFailure("That account has no permission to prepare access. Use root@pam.")
        if r.status != 200:
            raise ConnectionFailure(f"Proxmox did not accept a step ({method} {path.split('/token')[0]}): {r.status} {r.reason[:200]}")
        try:
            return json.loads(body)["data"]
        except (ValueError, KeyError):
            raise ConnectionFailure("Proxmox gave a reply that is not understood.")


def _permission(pve, token, erase=False):
    pve("PUT", "/access/acl", {"path": "/", "roles": "PVEAuditor", "tokens": token, **({"delete": 1} if erase else {})})


def pve(conn, user, password, otp=None, old=""):
    """Creates a read-only token and withdraws the previous one if the panel also created it.

    -> (identifier, secret, what was done)"""
    p = _PVE(conn, user, password, otp)
    done = []
    u = next((x for x in p("GET", "/access/users") if x["userid"] == PVE_USER), None)
    if not u:
        p("POST", "/access/users", dict(userid=PVE_USER, comment=KEY_COMMENT))
        done.append(f"User {PVE_USER} created, without a password.")
    elif not int(u.get("enable", 1)):
        raise ConnectionFailure(f"The user {PVE_USER} already exists on Proxmox, but it is disabled. Enable it or delete it and repeat.")
    p("PUT", "/access/acl", dict(path="/", roles="PVEAuditor", users=PVE_USER))
    # The token has separate permissions: even if someone widens the user's, this one only reads
    name = "auto-" + secrets.token_hex(3)
    t = p("POST", f"/access/users/{quote(PVE_USER)}/token/{name}", dict(privsep=1, comment=KEY_COMMENT))
    complete = f"{PVE_USER}!{name}"
    try:
        _permission(p, complete)
        proxmox.inventory(dict(conn, user=complete, demo=0), t["value"])
    except ConnectionFailure:
        try:
            _delete_token(p, complete)
        except ConnectionFailure:
            pass
        raise
    done.append(f"Token {complete} created with the PVEAuditor role (read-only).")
    if old.startswith(PVE_USER + "!auto-"):
        try:
            _delete_token(p, old)
            done.append(f"Previous token {old} deleted.")
        except ConnectionFailure:
            done.append(f"The previous token, {old}, could not be deleted: delete it by hand on Proxmox.")
    chain = int((t.get("info") or {}).get("expire") or 0)
    if chain:
        done.append(f"Due to your Proxmox policy, the token expires on {time.strftime('%d/%m/%Y', time.localtime(chain))}.")
    return complete, t["value"], done


def _delete_token(p, complete):
    u, n = complete.split("!")
    if n in [x["tokenid"] for x in p("GET", f"/access/users/{quote(u)}/token")]:
        _permission(p, complete, erase=True)
        p("DELETE", f"/access/users/{quote(u)}/token/{n}")


def withdraw_pve(conn, user, password, otp=None):
    """Deletes this connection's token, and the user if the panel created it and nobody uses it any more."""
    p = _PVE(conn, user, password, otp)
    u = conn["user"].split("!")[0]
    entry = next((x for x in p("GET", "/access/users") if x["userid"] == u), None)
    if not entry:
        return ["The token no longer existed on Proxmox."]
    _delete_token(p, conn["user"])
    done = [f"Token {conn['user']} deleted from Proxmox."]
    if u == PVE_USER and entry.get("comment") == KEY_COMMENT and not p("GET", f"/access/users/{quote(u)}/token"):
        p("DELETE", f"/access/users/{quote(u)}")
        done.append(f"User {u} deleted from Proxmox.")
    return done
