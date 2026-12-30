"""Proxmox VE inventory through its official API, with a token and a certificate pinned by fingerprint."""
import hashlib
import http.client
import json
import os
import secrets
import socket
import ssl
from urllib.parse import urlencode

from .ssh import ConnectionFailure


class NoAnswer(ConnectionFailure):
    """The request went out, but it is not known whether it was carried out."""


def _open(address, port, timeout=10):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # the identity is checked with the fingerprint, before sending anything
    k = http.client.HTTPSConnection(address, port, timeout=timeout, context=ctx)
    try:
        k.connect()
    except (OSError, socket.timeout) as e:
        raise ConnectionFailure(f"{address}:{port} does not respond: {e}")
    h = hashlib.sha256(k.sock.getpeercert(True)).hexdigest().upper()
    return k, ":".join(h[i:i + 2] for i in range(0, 64, 2))


def read_fingerprint(address, port):
    k, h = _open(address, port)
    k.close()
    return h


def api(conn, token, method, path, data=None, whole=False, timeout=10, file=None):
    """One call with the token. whole: returns the full reply, not only "data"."""
    if conn["demo"]:
        from .demo import pve
        return pve.api(method, path, data, whole)
    k, h = _open(conn["address"], conn["port"], timeout)
    try:
        if h != conn["fingerprint"]:
            raise ConnectionFailure("The Proxmox certificate has changed since you added it. "
                                "If you renewed it, remove the connection and add it again.")
        head = {"Authorization": f"PVEAPIToken={conn['user']}={token}"}
        if data and method in ("GET", "DELETE"):
            path, data = path + "?" + urlencode(data), None
        if file:
            b = secrets.token_hex(16)
            head["Content-Type"] = "multipart/form-data; boundary=" + b
            body = "".join(f'--{b}\r\nContent-Disposition: form-data; name="{a}"\r\n\r\n{v}\r\n' for a, v in data.items()).encode()
            body += f'--{b}\r\nContent-Disposition: form-data; name="filename"; filename="{file[0]}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()
            last = f"\r\n--{b}--\r\n".encode()
            if isinstance(file[1], bytes):
                body += file[1] + last
            else:       # a disk image does not fit in memory
                head["Content-Length"] = str(len(body) + os.path.getsize(file[1]) + len(last))
                body = _stream(body, file[1], last)
        else:
            body = urlencode(data) if data else None
            if data:
                head["Content-Type"] = "application/x-www-form-urlencoded"
        k.request(method, "/api2/json" + path, body, head)
        r = k.getresponse()
        body = r.read()
        if r.status == 401:
            raise ConnectionFailure("Proxmox rejected the token. Check the identifier and the secret.")
        if r.status == 403:
            raise ConnectionFailure("The panel's token has no permission for this on Proxmox.")
        if r.status != 200:
            raise ConnectionFailure(f"Proxmox did not accept it: {_reason(r, body)}")
        j = json.loads(body)
        return j if whole else j["data"]
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise NoAnswer(f"Error talking to Proxmox: {e}")
    finally:
        k.close()


def _stream(first, path, last):
    yield first
    with open(path, "rb") as f:
        while b := f.read(2**20):
            yield b
    yield last


def send(conn, token, path, data, name, content):
    """File upload, in the format of a web form. The file goes last, as Proxmox requires."""
    if conn["demo"]:
        from .demo import pve
        return pve.upload(path, data, name, content)
    return api(conn, token, "POST", path, data, timeout=600 if isinstance(content, bytes) else 3600, file=(name, content))


def _reason(r, body):
    try:
        j = json.loads(body)
    except ValueError:
        j = {}
    e = "; ".join(f"{a}: {str(b).strip()}" for a, b in (j.get("errors") or {}).items())
    return (e or str(j.get("message") or r.reason)).strip()[:400]


def _get(conn, token, path):
    return api(conn, token, "GET", path)


def convert(version, resources, networks=()):
    cur = {"running": "powered_on", "stopped": "powered_off", "paused": "suspended", "suspended": "suspended"}
    return dict(
        version=f"Proxmox VE {version.get('version', '?')}",
        machines=[dict(name=r["node"], cpu="", cores_per_socket=r.get("maxcpu", 0), signature=None,
                      ram_mb=r.get("maxmem", 0) // 2**20, is_powered_on=r.get("status", "online") == "online")
                 for r in resources if r["type"] == "node"],
        datastores=[dict(name=f"{r['storage']} ({r['node']})", uuid="", type=r.get("plugintype", ""), node=r["node"], common=r["storage"] if r.get("shared") else None,
                         free_space=r.get("maxdisk", 0) - r.get("disk", 0), total=r.get("maxdisk", 0))
                    for r in resources if r["type"] == "storage"],
        networks=list(networks),
        vms=[dict(name=r.get("name") or str(r["vmid"]), ds=r["node"], folder=str(r["vmid"]),
                  state=cur.get(r.get("status"), "unknown"), ram_mb=r.get("maxmem", 0) // 2**20,
                  cpus=r.get("maxcpu", 0), so="container" if r["type"] == "lxc" else "", separate_memory=False, networks=[], path=r["id"] if "id" in r else f"{r['type']}/{r['vmid']}", ha=r.get("hastate") or None)
             for r in resources if r["type"] in ("qemu", "lxc") and not r.get("template")])


def inventory(conn, token):
    rec = _get(conn, token, "/cluster/resources")
    networks = []
    for n in rec:
        if n["type"] == "node" and n.get("status", "online") == "online":
            try:
                networks += [dict(name=i["iface"], vlan=0, switch=n["node"]) for i in _get(conn, token, f"/nodes/{n['node']}/network") if i.get("type") in ("bridge", "OVSBridge")]
            except ConnectionFailure:
                pass    # without the networks, the rest of the inventory is still useful
    inv = convert(_get(conn, token, "/version"), rec, networks)
    if not inv["machines"]:
        raise ConnectionFailure("The token gets in, but sees no node. Give the PVEAuditor role on \"/\" "
                            "to the token and also to its user.")
    return inv
