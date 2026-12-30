"""SSH access to the servers that use it: the panel's own key, ephemeral agent and pinned fingerprint."""
import base64
import hashlib
import os
import secrets
import shutil
import signal
import subprocess
import tempfile
import time
from contextlib import contextmanager

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import config, system
from .db import Unavailable, database, save_secret, secret_value, shared

_known = dict(at=0, text=None)


class ConnectionFailure(Exception):
    pass


def private_key():
    """ECDSA P-256: ESXi rejects ed25519 keys (Broadcom KB 394011)."""
    with database() as c:
        pem = secret_value(c, "ssh")
    if not pem:
        with database(write=True) as c:
            pem = secret_value(c, "ssh")
            if not pem:
                pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                    serialization.NoEncryption()).decode()
                save_secret(c, "ssh", pem)
    return pem


def public_key():
    k = serialization.load_ssh_private_key(private_key().encode(), None).public_key()
    return k.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode() \
        + " allvisor"


@contextmanager
def agent(pem):
    """Lends the key to ssh while the block lasts. -> what options() needs

    The private key goes to an agent through standard input and never touches the disk. On Windows, which has no such agent,
    it goes in a file of a folder only this user can read, and is deleted at the end.
    """
    d = tempfile.mkdtemp(prefix="pm-", dir=system.TMP)
    if system.PLAIN_SSH:
        f = os.path.join(d, "key")
        try:
            system.private_file(f, pem.encode())
            yield f
        finally:
            shutil.rmtree(d, ignore_errors=True)
        return
    s = f"{d}/a"
    # The agent lives as long as "cat", and that one as long as the panel: even if the panel dies suddenly, the key does not stay in memory.
    p = subprocess.Popen(["ssh-agent", "-a", s, "sh", "-c", "echo $SSH_AGENT_PID; exec cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True, start_new_session=True)
    pid = None
    try:
        pid = int(p.stdout.readline())
        subprocess.run(["ssh-add", "-q", "-"], input=pem, text=True, capture_output=True, check=True,
                       env={**os.environ, "SSH_AUTH_SOCK": s})
        yield s
    finally:
        if pid:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        p.stdin.close()
        p.stdout.close()
        p.wait()
        shutil.rmtree(d, ignore_errors=True)


def identity(s):
    return (["IdentityAgent=none", f"IdentityFile={system.ssh_path(s)}", "IdentitiesOnly=yes"] if system.PLAIN_SSH
            else [f"IdentityAgent={s}", "IdentityFile=none", "IdentitiesOnly=no"])


def options(s):
    if shared() and time.time() - _known["at"] > 2:      # another copy may have added or removed a server
        try:
            write_known_hosts()
        except Unavailable:
            pass
    return ["StrictHostKeyChecking=yes", f"UserKnownHostsFile={system.ssh_path(config.DATA_DIR / 'known-hosts')}",
            f"GlobalKnownHostsFile={os.devnull}", *identity(s),
            "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "ForwardAgent=no"]


def target(conn):
    if conn["demo"]:
        return conn["address"]
    p = f":{conn['port']}" if conn["port"] != 22 else ""
    return f"ssh://{conn['user']}@{conn['address']}{p}" if p else f"{conn['user']}@{conn['address']}"


def fingerprint(host_key):
    h = hashlib.sha256(base64.b64decode(host_key.split()[1])).digest()
    return "SHA256:" + base64.b64encode(h).decode().rstrip("=")


def read_host_key(address, port, where="ESXi"):
    r = subprocess.run(["ssh-keyscan", "-T", "6", "-p", str(port), "-t", "ecdsa,rsa,ed25519", address],
                       capture_output=True, text=True, **system.HIDDEN)
    keys = {}
    for l in r.stdout.splitlines():
        p = l.split()
        if len(p) >= 3 and not l.startswith("#"):
            keys[p[1]] = f"{p[1]} {p[2]}"
    for t in ("ecdsa-sha2-nistp256", "ssh-ed25519", "ssh-rsa"):
        if t in keys:
            return keys[t]
    raise ConnectionFailure(f"{address}:{port} does not respond over SSH. Check that the SSH service "
                        f"is running on the {where} host and that this computer can reach that address.")


def write_known_hosts():
    with database() as c:
        rows = c.execute("SELECT address,port,host_key FROM connections WHERE host_key IS NOT NULL AND demo=0").fetchall()
    text, to = "".join(f"{f[0] if f[1] == 22 else f'[{f[0]}]:{f[1]}'} {f[2]}\n" for f in rows), config.DATA_DIR / "known-hosts"
    if text != _known["text"] or not to.exists():
        t = config.DATA_DIR / f"known-hosts.{secrets.token_hex(4)}.tmp"
        t.write_text(text)
        os.replace(t, to)
    _known.update(at=time.time(), text=text)
