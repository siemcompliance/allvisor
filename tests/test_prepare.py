"""Automatic setup with the root password, against simulated ESXi and Proxmox.

The ESXi hosts are real sshd (one through PAM, another through password) with their own /etc/shadow and keys.
The ESXi part needs Linux, root and sshd; the Proxmox one runs on any computer with openssl. Uses ports 2211, 2212, 2213 and 443 of 127.0.0.2.
"""
import glob
import http.server
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, unquote

import pytest

LAB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab")
lab_only = pytest.mark.skipif(not os.path.exists("/usr/sbin/sshd") or getattr(os, "geteuid", lambda: 1)() != 0, reason="no SSH lab")
ROOT = "Róot'\"$x`&<9 %z"      # with everything that usually breaks quoting, XML and forms
OTHER = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA of-someone-else"

# from 9.8 on, sshd shuts out for a while an address that fails to sign in, and these tests fail on purpose, all from the same address
_V = re.search(r"OpenSSH_(\d+)\.(\d+)", subprocess.run(["ssh", "-V"], capture_output=True, text=True).stderr) if shutil.which("ssh") else None
NO_PENALTY = "PerSourcePenalties no\n" if _V and (int(_V[1]), int(_V[2])) >= (9, 8) else ""
ESXCLI = r"""#!/bin/bash
if [ "$1 $2 $3" = "system ssh key" ]; then
  [ -e /simhost/new ] || { echo "Error: Unknown command or namespace system ssh key"; exit 1; }
  F=/etc/ssh/keys-root/authorized_keys; op=$4; shift 4; K=
  while [ $# -gt 0 ]; do case $1 in -u) shift;; -k) K=$2; shift;; esac; shift; done
  case $op in list) cat $F;; add) echo "$K" >> $F;;
    remove) [ -n "$K" ] || { : > $F; exit; }; grep -vxF "$K" $F > /tmp/k$$; cat /tmp/k$$ > $F; rm /tmp/k$$;; esac
  exit 0
fi
exec python3 /simbin/fake-esxcli/esxcli "$@"
"""


class ESXi:
    def __init__(self, d, name, port, method, new, password=ROOT):
        self.d, self.port = f"{d}/{name}", port
        os.makedirs("/run/sshd", exist_ok=True)       # sshd does not start without it, nor if others can write in it
        os.chmod("/run/sshd", 0o755)
        for x in ("sim", "etcssh/keys-root", "vol/volumes/uuid-1", "bin/fake-esxcli"):
            os.makedirs(f"{self.d}/{x}")
        for f, t in (("name", name), ("version", "VMware ESXi 8.0.3 build-1"), ("cpu", "Xeon,6,85,7"), ("free", "99999999999")):
            open(f"{self.d}/sim/{f}", "w").write(t)
        new and open(f"{self.d}/sim/new", "w").close()
        self.keys = f"{self.d}/etcssh/keys-root/authorized_keys"
        open(self.keys, "w").write(OTHER)              # without a final newline, as an "echo -n" leaves it
        for t in ("vim-cmd", "vmware", "fake-esxcli/esxcli"):
            shutil.copy(LAB + "/fake.py", f"{self.d}/bin/{t}")
            os.chmod(f"{self.d}/bin/{t}", 0o755)
        open(f"{self.d}/bin/esxcli", "w").write(ESXCLI)
        os.chmod(f"{self.d}/bin/esxcli", 0o755)
        h = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=password, capture_output=True, text=True).stdout.strip()
        open(f"{self.d}/shadow", "w").write("".join(f"root:{h}:20000:0:99999:7:::\n" if l.startswith("root:") else l
                                                    for l in open("/etc/shadow")))
        self.hk = f"{self.d}/hk"
        subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-N", "", "-f", self.hk], check=True)
        open(f"{self.d}/etcssh/sshd_config", "w").write(
            NO_PENALTY + f"Port {port}\nHostKey {self.hk}\nAuthorizedKeysFile /etc/ssh/keys-%u/authorized_keys\nStrictModes no\nPidFile none\n"
            f"PermitRootLogin yes\nLogLevel VERBOSE\nSetEnv PATH=/simbin:/usr/bin:/bin\nUsePAM {'yes' if method == 'pam' else 'no'}\n"
            f"PasswordAuthentication {'no' if method == 'pam' else 'yes'}\nKbdInteractiveAuthentication {'yes' if method == 'pam' else 'no'}\n")
        self.p = None

    def power_on(self):
        d = self.d
        self.p = subprocess.Popen(["unshare", "-m", "sh", "-c", f"""mkdir -p /vmfs /simhost /simbin
mount --bind {d}/vol /vmfs; mount --bind {d}/sim /simhost; mount --bind {d}/bin /simbin
mount --bind {d}/shadow /etc/shadow; mount --bind {d}/etcssh /etc/ssh
exec /usr/sbin/sshd -D -E {d}/sshd.log -f /etc/ssh/sshd_config"""])
        time.sleep(1)

    def power_off(self):
        if self.p:
            self.p.kill()
            self.p.wait()

    def audit_log(self):
        return open(f"{self.d}/sshd.log").read()

    def lines(self):
        return open(self.keys).read().splitlines()


def serve_up(cls, ip, port=0):
    d = tempfile.mkdtemp(dir="/tmp")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d + "/k", "-out", d + "/c",
                    "-days", "9", "-subj", "/CN=x"], check=True, capture_output=True)
    s = http.server.ThreadingHTTPServer((ip, port), cls)
    s.handle_error = lambda *a: None      # the client closes without saying goodbye
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(d + "/c", d + "/k")
    s.socket = c.wrap_socket(s.socket, server_side=True)
    shutil.rmtree(d)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


class API(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def reply(self, cur, txt, reason=None, **head):
        b = txt.encode()
        self.send_response(cur, reason)
        for k, v in {**head, "Content-Length": str(len(b))}.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        self.wfile.write(b)


class PVE(API):
    """pve-access-control semantics: second factor, CSRF, privsep, the token's own ACL."""
    def restarts(**more):
        PVE.users, PVE.tokens, PVE.acl = {"root@pam": {}}, {}, set()
        PVE.tfa, PVE.expires, PVE.no_nodes, PVE.tickets, PVE.entries = None, 0, False, {}, 0
        for k, v in more.items():
            setattr(PVE, k, v)

    def everything(self):
        d = {k: v[0] for k, v in parse_qs(self.body(), keep_blank_values=True).items()}
        r = unquote(self.path).removeprefix("/api2/json")
        ok = lambda x=None: self.reply(200, json.dumps({"data": x}))
        if r == "/access/ticket":
            PVE.entries += 1
            if "tfa-challenge" in d:
                good = PVE.tickets.pop(d["tfa-challenge"], None) == "challenge" and d["password"] in PVE.tfa
                if good:
                    PVE.tfa.remove(d["password"])      # each code is valid once
            else:
                good = d["username"] == "root@pam" and d["password"] == ROOT
                if good and PVE.tfa is not None:
                    t = "PVE:!tfa!" + secrets.token_hex(4)
                    PVE.tickets[t] = "challenge"
                    return ok(dict(ticket=t, NeedTFA=1, username="root@pam", CSRFPreventionToken="x"))
            if not good:
                return self.reply(401, "", "authentication failure")
            t = f"PVE:root@pam:{secrets.token_hex(4)}::a+b/c=="
            PVE.tickets[t] = "csrf-" + t[13:21]
            return ok(dict(ticket=t, username="root@pam", CSRFPreventionToken=PVE.tickets[t]))
        a = self.headers.get("Authorization")
        if a:
            tok, sec = a.removeprefix("PVEAPIToken=").split("=")
            if PVE.tokens.get(tok) != sec:
                return self.reply(401, "", "invalid token value!")
            reads = tok in PVE.acl and tok.split("!")[0] in PVE.acl and not PVE.no_nodes
            return ok({"version": "9.3.1"} if r == "/version" else [dict(type="node", node="pve1", maxcpu=8)] if reads and r == "/cluster/resources" else [])
        t = PVE.tickets.get(unquote((self.headers.get("Cookie") or "").removeprefix("PVEAuthCookie=")))
        if not t or t == "challenge":
            return self.reply(401, "", "No ticket")
        if self.command != "GET" and self.headers.get("CSRFPreventionToken") != t:
            return self.reply(401, "", "Permission denied - invalid csrf token")
        if r == "/access/users":
            if self.command == "GET":
                return ok([dict(userid=k, **v) for k, v in PVE.users.items()])
            if d["userid"] in PVE.users:
                return self.reply(500, "", "user already exists")
            PVE.users[d["userid"]] = dict(enable=1, comment=d["comment"])
            return ok()
        if r == "/access/acl":
            q = d.get("users") or d["tokens"]
            if d["path"] != "/" or d["roles"] != "PVEAuditor" or (q not in PVE.users and q not in PVE.tokens):
                return self.reply(500, "", "no such user or token")
            (PVE.acl.discard if d.get("delete") else PVE.acl.add)(q)
            return ok()
        m = re.fullmatch(r"/access/users/([^/]+)(/token(?:/(.+))?)?", r)
        u, n = m[1], m[3]
        if m[2] and not n:
            return ok([dict(tokenid=k.split("!")[1]) for k in PVE.tokens if k.startswith(u + "!")])
        if n and self.command == "POST":
            if f"{u}!{n}" in PVE.tokens:
                return self.reply(400, "", "Token already exists.")
            if d["privsep"] != "1":
                return self.reply(403, "", "cannot create privsep=0 token for other user")
            PVE.tokens[f"{u}!{n}"] = v = "11111111-2222-3333-4444-" + secrets.token_hex(6)
            return ok({"full-tokenid": f"{u}!{n}", "value": v, "info": dict(privsep=1, expire=PVE.expires)})
        if self.command == "DELETE":
            (PVE.tokens if n else PVE.users).pop(f"{u}!{n}" if n else u)
            return ok()
        self.reply(501, "", "Method not implemented")
    do_GET = do_POST = do_PUT = do_DELETE = everything


class SOAP(API):
    mode, power_on, seen_ones = "free_space", None, []

    def do_POST(self):
        c = self.body()
        SOAP.seen_ones.append(re.search(r"<(\w+) xmlns=\"urn:vim25", c)[1])
        missing = lambda t, s: self.reply(500, f"<soapenv:Fault><faultstring>{s}</faultstring><detail><{t}Fault xsi:type=\"{t}\"/></detail></soapenv:Fault>")
        if SOAP.seen_ones[-1] == "Login":
            import xml.etree.ElementTree as E
            p = next(x.text for x in E.fromstring(c).iter() if x.tag.endswith("}password"))
            if p != ROOT:
                return missing("InvalidLogin", "Cannot complete login due to an incorrect user name or password.")
            return self.reply(200, "<LoginResponse/>", Set_Cookie='vmware_soap_session="abc"; Path=/; HttpOnly')
        assert "vmware_soap_session" in self.headers["Cookie"]
        if SOAP.seen_ones[-1] == "StartService":
            if SOAP.mode == "free":
                return missing("RestrictedVersion", "Current license or ESXi version prohibits execution of the requested operation.")
            SOAP.power_on()
        self.reply(200, f"<{SOAP.seen_ones[-1]}Response/>")


@pytest.fixture(scope="module")
def watcher():
    """Keeps looking at the arguments and environment of all processes, and at ssh temporary files."""
    leaks, finish, b, laps = set(), threading.Event(), ROOT.encode(), [0]

    def look():
        while not finish.is_set():
            laps[0] += 1
            for f in glob.glob("/proc/[0-9]*/cmdline") + glob.glob("/proc/[0-9]*/environ") + glob.glob("/tmp/pm-*") + glob.glob("/tmp/pm-*/respond"):
                try:
                    if os.path.isfile(f) and b in open(f, "rb").read():
                        leaks.add(f)
                except OSError:
                    pass
    t = threading.Thread(target=look)
    t.start()
    yield leaks
    finish.set()
    t.join()
    assert laps[0] > 20


@pytest.fixture(scope="module")
def lab():
    d = tempfile.mkdtemp(prefix="lab-", dir="/tmp")
    os.chmod(d, 0o755)
    l = dict(new=ESXi(d, "new", 2211, "pam", True), old=ESXi(d, "old", 2212, "password", False), off_state=ESXi(d, "off_state", 2213, "pam", True))
    l["new"].power_on()
    l["old"].power_on()
    yield l
    for x in l.values():
        x.power_off()
    shutil.rmtree(d)


def no_trace(panel, watcher):
    assert not watcher
    b = ROOT.encode()
    fs = [panel.data + ".log"] + [os.path.join(r, f) for r, _, x in os.walk(panel.data) for f in x]
    assert not [f for f in fs if b in open(f, "rb").read() or json.dumps(ROOT)[1:-1].encode() in open(f, "rb").read()]
    assert not glob.glob("/tmp/pm-*/respond")


def data(e, **m):
    return dict(type="esxi", address="127.0.0.1", port=e.port, **m)


@lab_only
@pytest.mark.parametrize("which", ["new", "old"])
def test_esxi(panel, admin, lab, watcher, which):
    e = lab[which]
    x = data(e, name=which, mode="auto", root_password=ROOT)
    x["fingerprint"] = admin("connections/identity", data(e))["fingerprint"]
    # fingerprint that does not match: the password is not even attempted
    before = e.audit_log()
    admin("connections", {**x, "fingerprint": "SHA256:other_one"}, wait=409)
    assert "Failed" not in e.audit_log()[len(before):]
    r = admin("connections", {**x, "root_password": "bad_one"}, wait=502)
    assert "rejected the root password" in r["error"]
    assert len(re.findall(r"Failed (?:password|keyboard)", e.audit_log())) == 1      # a single failure, so as not to lock root
    assert e.lines() == [OTHER] and all(c["name"] != which for c in admin("connections"))
    r = admin("connections", x)
    k = admin("ssh-key")["key"]
    assert e.lines() == [OTHER, k] and "authorized" in r["done"][0]
    c = next(c for c in admin("connections") if c["id"] == r["id"])
    assert not c["error"] and c["inventory"]["version"].startswith("VMware ESXi"), c
    # repeating does not duplicate
    assert "already authorized" in admin(f"connections/{r['id']}/prepare", dict(root_password=ROOT))["done"][0]
    assert e.lines() == [OTHER, k]
    # someone deletes the key: the case of an added server that does not accept it
    open(e.keys, "w").write(OTHER + "\n")
    admin(f"connections/{r['id']}/refresh_now", {})
    assert "Prepare access" in next(c for c in admin("connections") if c["id"] == r["id"])["error"]
    admin(f"connections/{r['id']}/prepare", dict(root_password=ROOT))
    assert e.lines() == [OTHER, k] and not next(c for c in admin("connections") if c["id"] == r["id"])["error"]
    # remove with withdrawal: only the panel's key disappears
    assert "withdrawn" in admin(f"connections/{r['id']}/remove", dict(withdraw=True))["done"][0]
    assert e.lines() == [OTHER] and not admin("connections")
    no_trace(panel, watcher)


@lab_only
def test_not_esxi_and_changed_identity(panel, admin, lab, watcher):
    e = lab["old"]
    h = admin("connections/identity", data(e))["fingerprint"]
    os.rename(e.d + "/bin/vmware", e.d + "/bin/no")
    r = admin("connections", data(e, name="v", mode="auto", root_password=ROOT, fingerprint=h), wait=502)
    os.rename(e.d + "/bin/no", e.d + "/bin/vmware")
    assert "not an ESXi host" in r["error"] and e.lines() == [OTHER]
    cid = admin("connections", data(e, name="v", fingerprint=h))["id"]                  # the manual way is still there
    e.power_off()
    os.remove(e.hk)
    subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-N", "", "-f", e.hk], check=True)
    e.power_on()
    before = e.audit_log()
    r = admin(f"connections/{cid}/prepare", dict(root_password=ROOT), wait=502)
    assert "identity" in r["error"] or "Host key" in r["error"], r
    assert "Accepted" not in e.audit_log()[len(before):] and e.lines() == [OTHER]
    r = admin(f"connections/{cid}/remove", dict(withdraw=True), wait=502)            # if it cannot be withdrawn, it is not forgotten
    assert len(admin("connections")) == 1
    admin(f"connections/{cid}/remove", dict(withdraw=False))
    no_trace(panel, watcher)


@lab_only
def test_ssh_off(panel, admin, lab, watcher):
    e = lab["off_state"]
    s = serve_up(SOAP, "127.0.0.2", 443)
    SOAP.power_on = e.power_on
    x = {**data(e), "address": "127.0.0.2"}
    i = admin("connections/identity", x)
    assert i["ssh_off"] and "Enable" in i["step"]
    y = {**x, "web_fingerprint": i["web_fingerprint"], "root_password": ROOT}
    assert "was not sent" in admin("connections/enable-ssh", {**y, "web_fingerprint": "AA"}, wait=502)["error"] and not SOAP.seen_ones
    assert "rejected" in admin("connections/enable-ssh", {**y, "root_password": "bad_one"}, wait=502)["error"]
    SOAP.mode = "free"
    assert "licence" in admin("connections/enable-ssh", y, wait=502)["error"]
    assert SOAP.seen_ones[-1] == "Logout"
    SOAP.mode = "free_space"
    admin("connections/enable-ssh", y)
    h = admin("connections/identity", x)["fingerprint"]
    cid = admin("connections", {**x, "name": "ap", "mode": "auto", "root_password": ROOT, "fingerprint": h})["id"]
    assert not admin("connections")[0]["error"]
    admin(f"connections/{cid}/remove", dict(withdraw=True))
    s.shutdown()
    no_trace(panel, watcher)


def test_proxmox(panel, admin, watcher):
    s = serve_up(PVE, "127.0.0.1")
    PVE.restarts()
    x = dict(type="proxmox", address="127.0.0.1", port=s.server_address[1])
    h = admin("connections/identity", x)["fingerprint"]
    x.update(name="px", mode="auto", fingerprint=h, root_user="root@pam", root_password=ROOT)
    admin("connections", {**x, "fingerprint": "AA"}, wait=409)
    assert PVE.entries == 0
    assert "the user or the password" in admin("connections", {**x, "root_password": "bad_one"}, wait=502)["error"]
    # the normal case
    r = admin("connections", x)
    c = admin("connections")[0]
    t1 = c["user"]
    assert not c["error"] and re.fullmatch(r"panel@pve!auto-\w{6}", t1) and len(r["done"]) == 2, (c, r)
    assert PVE.acl == {"panel@pve", t1} and list(PVE.tokens) == [t1]
    assert not panel.stored(PVE.tokens[t1])
    # with a second factor and repeated: it replaces the previous token with a single code
    PVE.tfa = ["totp:123456", "recovery:aaaa-bbbb"]
    q = dict(root_user="root", root_password=ROOT)
    r = admin(f"connections/{c['id']}/prepare", q, wait=400)
    assert r["code"] == "tfa"
    assert "second factor" in admin(f"connections/{c['id']}/prepare", {**q, "otp": "000000"}, wait=502)["error"]
    PVE.expires = 1900000000
    r = admin(f"connections/{c['id']}/prepare", {**q, "otp": "123 456"})
    t2 = admin("connections")[0]["user"]
    assert list(PVE.tokens) == [t2] != [t1] and PVE.acl == {"panel@pve", t2} and "expires" in r["done"][-1], (r, PVE.acl)
    # remove and withdraw, with a recovery code
    r = admin(f"connections/{c['id']}/remove", {**q, "withdraw": True, "otp": "aaaa-bbbb"})
    assert not PVE.tokens and "panel@pve" not in PVE.users and len(r["done"]) == 2
    # user and token already created by hand: they are respected
    PVE.restarts(users={"root@pam": {}, "panel@pve": dict(enable=1)}, tokens={"panel@pve!migration": "s-1"}, acl={"panel@pve", "panel@pve!migration"})
    m = {k: x[k] for k in ("type", "address", "port", "name", "fingerprint")}
    cid = admin("connections", {**m, "user": "panel@pve!migration", "secret_value": "s-1"})["id"]
    assert not admin("connections")[0]["error"]
    admin(f"connections/{cid}/prepare", q)
    assert "panel@pve!migration" in PVE.tokens and len(PVE.tokens) == 2
    admin(f"connections/{cid}/remove", {**q, "withdraw": True})
    assert list(PVE.tokens) == ["panel@pve!migration"] and "panel@pve" in PVE.users
    # disabled user, and failed check: nothing halfway
    PVE.restarts(users={"root@pam": {}, "panel@pve": dict(enable=0)})
    assert "disabled" in admin("connections", x, wait=502)["error"] and not PVE.tokens
    PVE.restarts(no_nodes=True)
    admin("connections", x, wait=502)
    assert not PVE.tokens and not admin("connections") and PVE.acl == {"panel@pve"}
    s.shutdown()
    no_trace(panel, watcher)


def test_permissions_and_throttle(panel, admin, watcher):
    s = serve_up(PVE, "127.0.0.1")
    PVE.restarts()
    x = dict(type="proxmox", address="127.0.0.1", port=s.server_address[1])
    x.update(name="z", mode="auto", fingerprint=admin("connections/identity", x)["fingerprint"], root_user="root@pam", root_password="bad_one")
    admin("connections", {**x, "root_password": ""}, wait=400)
    n = 0
    while True:
        r = admin.c.post("connections", json=x)
        n += 1
        if r.status_code == 429:
            break
        assert r.status_code == 502 and n < 12
    assert PVE.entries == n - 1
    other = panel.client()
    for path in ("connections", "connections/enable-ssh", "connections/1/prepare", "connections/1/remove"):
        other(path, x, wait=401)
    s.shutdown()
    no_trace(panel, watcher)
