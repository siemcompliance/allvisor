"""S3 gateways: a minimal VM that publishes a bucket over NFS to the chosen hosts.

The VM image ships with the panel. Its configuration goes on the CD itself, with a single-use secret: with it the panel
checks that it is talking to the VM it has just created, pins its certificate and replaces it with another secret.
The S3 secret key passes through here once, on its way to the VM, and is not stored.
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl as tls
import sys
import threading
import time
from urllib.parse import urlsplit

from fastapi import APIRouter, Body, Depends, Request

from . import changes, config, copies, db, esxi_config, esxi_vm, platforms, pve_config, pve_vm, proxmox, jobs, system
from .auth import error, ip, role
from .datacenters import ha_is_off
from .db import audit, database, save_secret, secret_value
from .esxi_config import NotPossible, _integer, _p, _plan, q, size_text
from .ssh import ConnectionFailure

router = APIRouter(prefix="/api/gateways")
DIR = config.ROOT_DIR / "app" / "image"
EXPORT_DIR = "/bucket"
MARK, SLOT = b"GATEWAY-CONFIG-HERE", 65536
PROVIDERS = {"AWS": "Amazon S3", "Minio": "MinIO", "Wasabi": "Wasabi", "Cloudflare": "Cloudflare R2", "Ceph": "Ceph", "Other": "Other S3-compatible"}
CONTENT = "iso,vztmpl,backup"
UNSEEN_AFTER = 90      # seconds without a reply before warning
ACTIVE = set()      # gateways this copy is working with
_one = threading.Lock()


# ---------- the image ----------
def image_info():
    return json.loads((DIR / "s3-gateway.json").read_text())


def image(conf):
    """The CD of one particular gateway: the panel's image, verified, with its configuration inside."""
    b = bytearray((DIR / "s3-gateway.iso").read_bytes())
    if hashlib.sha256(b).hexdigest() != image_info()["sha256"]:
        raise NotPossible("The gateway image that ships with the panel is damaged. Copy the panel folder again.")
    c = json.dumps(conf, ensure_ascii=False).encode()
    if b.count(MARK) != 1 or len(c) > SLOT:
        raise NotPossible("The gateway image is not the one this panel expects.")
    i = b.index(MARK)
    b[i:i + SLOT] = c.ljust(SLOT)
    return bytes(b)


# ---------- talking to the VM ----------
def _sign(password, text):
    return hmac.new(password.encode(), text.encode(), hashlib.sha256).hexdigest()


class NoAnswer(ConnectionFailure):
    pass


def call(addr, path, data=None, token_="", fingerprint=None, timeout=15):
    """-> (reply, certificate fingerprint). With a fingerprint, nothing is sent if the certificate is a different one."""
    ctx = tls.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, tls.CERT_NONE     # the VM itself made the certificate: its fingerprint is compared
    k = http.client.HTTPSConnection(addr, 8443, timeout=timeout, context=ctx)
    try:
        k.connect()
        h = hashlib.sha256(k.sock.getpeercert(True)).hexdigest()
        if fingerprint and h != fingerprint:
            raise ConnectionFailure(f"Another machine answers at {addr}, not the gateway the panel created.")
        k.request("GET" if data is None else "POST", path, None if data is None else json.dumps(data), {"Authorization": "Bearer " + token_, "Content-Type": "application/json"})
        r = k.getresponse()
        j = json.loads(r.read(2**20))
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise NoAnswer(f"The gateway does not respond at {addr}: {e}")
    finally:
        k.close()
    if r.status == 422:
        raise NotPossible(str(j.get("error")))
    if r.status != 200:
        raise ConnectionFailure(f"The gateway says: {j.get('error') or r.status}")
    return j, h


def _ask_gateway(p, path, data=None, timeout=15):
    if p["demo"]:
        from .demo import gateway
        return gateway.asks(p, path, data)
    with database() as c:
        t = secret_value(c, f"gateway:{p['id']}") or ""
    return call(p["ip"], path, data, t, p["fingerprint"], timeout)[0]


def claim(addr, seed, token_):
    """The VM proves that it knows the secret on its CD before the panel sends it anything. -> fingerprint"""
    challenge = secrets.token_hex(16)
    r, h = call(addr, "/hello?challenge=" + challenge, timeout=6)
    if not hmac.compare_digest(str(r.get("signature")), _sign(seed, f"hello|{challenge}|{h}")):
        raise NotPossible(f"A machine that is not the one the panel has just created answers at {addr}. Nothing was sent to it.")
    call(addr, "/claim", dict(token=token_), _sign(seed, "claim"), h)
    return h


# ---------- data ----------
def _row(r):
    return {**json.loads(r["data"]), **{k: r[k] for k in ("id", "name", "connection_id", "demo", "state", "seen", "created", "user")}, "last": json.loads(r["last"] or "null")}


def one_gateway(pid):
    with database() as c:
        r = c.execute("SELECT * FROM gateways WHERE id=?", (pid,)).fetchone()
    if not r:
        raise error(404, "That gateway no longer exists.")
    return _row(r)


def all_gateways(c):
    return [_row(r) for r in c.execute("SELECT * FROM gateways ORDER BY lower(name)")]


def save(p, **k):
    p.update(k)
    out, mark = ("id", "name", "connection_id", "demo", "state", "seen", "created", "user", "last"), copies.mark()

    def put(c):
        c.execute("UPDATE gateways SET state=?, data=? WHERE id=?" + (" AND node=?" if mark else ""), (p["state"], json.dumps({a: b for a, b in p.items() if a not in out}), p["id"], *([mark] if mark else [])))
    if mark:      # it tells what a job has done
        return db.persist(put)
    with database(write=True) as c:
        put(c)


def on_host(c, cid):
    """{datastore name: gateway} of what that server has connected to a bucket."""
    return {p["name"]: p for p in all_gateways(c) for h in p["hosts"] if h["id"] == cid and h["ok"]}


def protected(c, cid, path):
    return next((p for p in all_gateways(c) if p["connection_id"] == cid and p.get("path") and p["path"] == path and p["state"] != "failed"), None)


@copies.on_orphans
def _halfway(c, live, homes):
    for r in c.execute("SELECT * FROM gateways WHERE state='removed'").fetchall():
        if r["node"] not in live:
            c.execute("DELETE FROM gateways WHERE id=?", (r["id"],))
            c.execute("DELETE FROM secrets WHERE key=?", (f"gateway:{r['id']}",))
    for r in c.execute("SELECT * FROM gateways WHERE state='working'").fetchall():
        if r["node"] in live and (r["node"] != copies.me.id or r["id"] in ACTIVE or time.time() - r["created"] < 60):
            continue
        d = json.loads(r["data"])
        d["output"] = ((f"The copy {copies.name_of(r['node'])} stopped halfway. " if db.shared() else "The panel was closed halfway. ")
                       + ("Enter the bucket details again to finish." if d.get("fingerprint") else "Remove it and create it again."))
        c.execute("UPDATE gateways SET state=?, data=? WHERE id=?", ("incomplete" if d.get("fingerprint") else "uncertain", json.dumps(d), r["id"]))


# ---------- validation ----------
def _bucket(d, old=None):
    b = {k: str(d.get(k) or "").strip() for k in ("provider", "address", "region", "bucket", "prefix", "key_id", "ca_pem")}
    if b["provider"] not in PROVIDERS:
        raise NotPossible("Choose which S3 it is.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,61}[A-Za-z0-9]", b["bucket"]):
        raise NotPossible("The bucket name is not valid: just its name, without s3:// or slashes.")
    b["prefix"] = b["prefix"].strip("/")
    if len(b["prefix"]) > 200 or not re.fullmatch(r"[\w .()+=@/-]*", b["prefix"]) or any(x in ("", ".", "..") for x in b["prefix"].split("/")) and b["prefix"]:
        raise NotPossible("The folder inside the bucket accepts letters, numbers, spaces and . _ - ( ) + = @, with / between folders.")
    if not re.fullmatch(r"[a-z0-9-]{0,40}", b["region"]):
        raise NotPossible("The region is written like eu-south-2.")
    if b["provider"] == "AWS":
        b["address"] = ""
        if not b["region"]:
            raise NotPossible("Enter the bucket's region, for example eu-south-2.")
    else:
        x = b["address"] if "://" in b["address"] else "https://" + b["address"]
        u = urlsplit(x)
        try:
            good = u.scheme in ("http", "https") and re.fullmatch(r"[A-Za-z0-9.-]+", u.hostname or "") and u.path in ("", "/") and not u.query and not u.username and (u.port is None or u.port > 0)
        except ValueError:
            good = False
        if not good:
            raise NotPossible("The S3 address looks like https://s3.example.com or https://10.0.0.5:9000, without the bucket name.")
        b["address"] = x.rstrip("/")
    if b["ca_pem"] and "BEGIN CERTIFICATE" not in b["ca_pem"] or len(b["ca_pem"]) > 20000:
        raise NotPossible("Paste the whole certificate of the authority, in PEM format.")
    password = str(d.get("password") or "").strip()
    if not re.fullmatch(r"[\x21-\x7e]{3,200}", b["key_id"]) or password and not re.fullmatch(r"[\x21-\x7e]{3,300}", password):
        raise NotPossible("The access key or the secret key do not look complete.")
    if not password and not (old and old["key_id"] == b["key_id"] and old["address"] == b["address"]):
        raise NotPossible("Enter the secret key.")
    b["read_only"], b["path"] = bool(d.get("read_only")), bool(d.get("path")) if b["provider"] == "Other" else b["provider"] in ("Minio", "Ceph", "Cloudflare")
    return b, password


def _network(d):
    try:
        i = ipaddress.IPv4Interface(str(d.get("ip") or "").strip())
        g = ipaddress.IPv4Address(str(d.get("gateway_ip") or "").strip()) if str(d.get("gateway_ip") or "").strip() else None
        dns = [str(ipaddress.IPv4Address(x)) for x in re.split(r"[\s,;]+", str(d.get("dns") or "").strip()) if x]
    except ValueError:
        raise NotPossible("Enter the IP with its prefix, like 10.0.0.60/24, and the gateway and DNS as IPs.")
    if not 8 <= i.network.prefixlen <= 30 or i.ip in (i.network.network_address, i.network.broadcast_address):
        raise NotPossible("The gateway VM's IP needs its prefix, for example 10.0.0.60/24, and cannot be the network or broadcast address.")
    if g and (g not in i.network or g == i.ip):
        raise NotPossible(f"The network gateway must be on the same network as the VM, {i.network}.")
    if len(dns) > 3:
        raise NotPossible("At most, three DNS servers.")
    return i, str(g or ""), dns


def _answers(addr):
    """Is there already something at that IP?"""
    try:
        socket.create_connection((addr, 443), 1).close()
        return True
    except ConnectionRefusedError:
        return True
    except OSError:
        pass
    return system.ping(addr)


def _ips(x, t, network):
    """Addresses that server will reach the gateway from. -> (list, configuration read)"""
    platforms.not_yet(x, "Connecting S3 buckets")
    if x["type"] == "esxi":
        e = esxi_config.read(x)
        l = [v for v in e["vmk"] if v["ip"] and v["ip"] != "0.0.0.0"]
        near = [v["ip"] for v in l if ipaddress.IPv4Address(v["ip"]) in network.network]
        return near or [v["ip"] for v in l if v["management"]], e
    e, l = pve_config.read(x, t), []
    theirs = {n["name"]: n.get("ip") for n in proxmox.api(x, t, "GET", "/cluster/status") if n.get("type") == "node"}
    for n in e["nodes"]:
        i = [r["cidr"].split("/")[0] for r in n["networks"] if r.get("cidr")]
        near = [y for y in i if ipaddress.ip_address(y) in network.network]
        l += near or [y for y in [theirs.get(n["name"])] if y] or i
    return sorted({y for y in l if ":" not in y}), e


def _hosts(ids, name, network, demo_):
    """The chosen servers, checked. -> [{id, name, type, ips, ok}]"""
    r = []
    for i in dict.fromkeys(int(y) for y in ids or []):
        x, t = changes._connection(i)
        if x["demo"] != demo_:
            raise NotPossible("Real and simulated servers cannot be mixed.")
        l, e = _ips(x, t, network)
        if not l:
            raise NotPossible(f"It is not known which IP {x['name']} will reach the gateway from.")
        if x["type"] == "proxmox" and not e["permissions"]["storage_name"]:
            raise NotPossible(f"The panel can only read on {x['name']}. Give it the permissions first, in its storage tab.")
        if any(y["name"].lower() == name.lower() for y in e["datastores" if x["type"] == "esxi" else "storages"]):
            raise NotPossible(f"There is already a storage with the name {name} on {x['name']}.")
        r.append(dict(id=i, name=x["name"], type=x["type"], ips=l, ok=False))
    return r


def _mount_command(h, name, addr, read):
    if h["type"] == "esxi":
        return f"esxcli storage nfs add --host={addr} --share={EXPORT_DIR} --volume-name={q(name)}" + (" --readonly" if read else "")
    return f"pvesh create /storage --type nfs --storage {name} --server {addr} --export {EXPORT_DIR} --content {CONTENT} --options vers=3,nolock"


def _vm(d, x, t, name, disk):
    """Checks where the VM goes. -> data for its creation"""
    platforms.not_yet(x, "Connecting S3 buckets")
    s3 = x["s3"]
    if x["type"] == "esxi":
        if d.get("storage_name") in s3:
            raise NotPossible("The VM cannot keep its disk in a bucket. Choose another datastore.")
        with esxi_config.session(x) as s:
            p = esxi_vm.vm_create(x, s, None, dict(name=name, so="other5xlinux-64", cpus=2, ram_mb=1024, disk_gb=disk, storage_name=d.get("storage_name"), network=d.get("network") or "-"), iso=f"{name}.iso")
        return dict(plan=p, warnings=[a for a in p["warnings"] if a.startswith("On ")], node=None, path=f"/vmfs/volumes/{d['storage_name']}/{name}/{name}.vmx", iso=f"/vmfs/volumes/{d['storage_name']}/{name}/{name}.iso")
    perms = pve_config.permissions(x, t)
    if not (perms["vm"] and perms["iso"]):
        raise NotPossible(f"The panel lacks permissions on {x['name']} to upload the image and create the VM. Press \"Permissions\" in its storage tab and grant them again.")
    n = pve_vm._name(name)
    node = pve_config._node(x, t, d.get("node"))
    o = pve_vm.options(x, t, node)
    a, av = pve_vm._sto(o, d.get("storage_name"), disk + 1)
    isos = [y["storage"] for y in pve_vm._storages(x, t, node, "iso") if y["storage"] not in s3]
    if not isos:
        raise NotPossible(f"There is no storage on {node} that accepts ISO images.")
    yes = "local" if "local" in isos else isos[0]
    iso = f"{yes}:iso/{n}.iso"
    if iso in [y["id"] for y in o["isos"]]:
        raise NotPossible(f"There is already an image {n}.iso on {yes}. Use another name.")
    c = dict(name=n, ostype="l26", cores=2, sockets=1, memory=1024, cpu="x86-64-v2-AES", scsihw="virtio-scsi-single", bios="ovmf", machine="q35", efidisk0=f"{a['name']}:1,efitype=4m",
             scsi0=f"{a['name']}:{disk},iothread=1", ide2=f"{iso},media=cdrom", net0="virtio," + pve_vm._network(o, d), boot="order=ide2;scsi0", onboot=1, startup="order=1,up=30", description="S3 gateway created by the panel. Remove it from the panel: it may have files waiting to upload.")
    return dict(create=c, warnings=av, node=node, iso=iso, path=None)


def plan_out(d, password_asked=True):
    x, t = changes._connection(d.get("connection"))
    name = pve_config._id(d.get("name"))
    if len(name) > 30 or "." in name:
        raise NotPossible("The name has at most 30 letters, numbers or hyphens.")
    b, password = _bucket(d)
    network, gateway_ip, dns = _network(d)
    addr = str(network.ip)
    disk = _integer(d.get("disk_gb"), 8, 4096, "The gateway's disk")
    if b["address"] and not re.fullmatch(r"[\d.]+", urlsplit(b["address"]).hostname) and not dns or not b["address"] and not dns:
        raise NotPossible("Enter at least one DNS server: the gateway has to find the S3 by its name.")
    with database() as c:
        for p in all_gateways(c):
            if p["name"].lower() == name.lower() or p["ip"] == addr:
                raise NotPossible("There is already a gateway with that name or that IP.")
    for v in x["inv"].get("vms", []):
        if v["name"].lower() == name.lower():
            raise NotPossible(f"There is already a VM named {name} on {x['name']}.")
    hosts = _hosts(d.get("hosts"), name, network, x["demo"])
    if not hosts:
        raise NotPossible("Choose at least one host to connect it to.")
    if any(addr in h["ips"] for h in hosts) or addr == x["address"] or not x["demo"] and _answers(addr):
        raise NotPossible(f"There is already a machine with the IP {addr}. The gateway needs a free one.")
    v = _vm(d, x, t, name, disk)
    f = image_info()
    mb = f"{f['bytes'] / 1e6:.0f} MB"
    if x["type"] == "esxi":
        vm = [_p(f"Create the VM {name} on {x['name']}: 2 vCPUs, 1 GB of RAM and a {disk} GB disk that grows as it is used", "", "", "\n".join(y["show"] for y in v["plan"]["steps"])),
              _p(f"Upload its boot image ({mb})", "", "", f"cat > {v['iso']}"), _p("Make it start by itself with the server", "", "", "vim-cmd hostsvc/autostartmanager/update_autostartentry ID PowerOn 5 1 GuestShutdown systemDefault systemDefault")]
    else:
        vm = [_p(f"Upload its boot image ({mb}) to {v['iso'].split(':')[0]}, on {v['node']}", "", "", f"pvesh create /nodes/{v['node']}/storage/{v['iso'].split(':')[0]}/upload --content iso --filename {name}.iso"),
              _p(f"Create the VM {name}: 2 vCPUs, 1 GB of RAM, a {disk} GB disk and automatic start", "", "", pve_config._call("", "POST", f"/nodes/{v['node']}/qemu", dict(vmid="ID", **v["create"]))["show"])]
    steps = vm + [_p(f"Power it on and wait for it to answer at {addr}", "", "", "Power on"), _p("Check that it is the VM that has just been created", "", "", f"GET https://{addr}:8443/hello"),
                  _p(f"Test the bucket {b['bucket']}: list, " + ("without writing anything" if b["read_only"] else "write, read and delete a small file"), "", "", f"POST https://{addr}:8443/test"),
                  _p("Publish it over NFS only for " + ", ".join(i for h in hosts for i in h["ips"]), "", "", f"POST https://{addr}:8443/configure")]
    steps += [_p(f"Connect it on {h['name']} with the name {name}", "", "", _mount_command(h, name, addr, b["read_only"])) for h in hosts]
    av = v["warnings"] + ["It is good for ISO images, templates and backups. Not for the disks of running VMs: S3 cannot take that use, and the panel does not offer it for that.",
                        f"Whatever you copy is saved first on the gateway's disk and uploaded afterwards. A file larger than {disk} GB does not fit in one go, and if you delete the VM before it uploads, it is lost.",
                        "If the gateway is powered off, the hosts stop seeing this storage until it comes back."]
    if any(h["type"] == "proxmox" for h in hosts) and b["read_only"]:
        av.append("Proxmox does not know that it is read-only: if someone tries to write, it will fail.")
    return dict(x=x, t=t, vm=v, password=password, steps=steps, warnings=av, data=dict(
        ip=addr, network=str(network), gateway_ip=gateway_ip, dns=dns, disk_gb=disk, bucket=b, hosts=hosts, node=v["node"], storage_name=d.get("storage_name"), path=v["path"], iso=v["iso"], version=f["version"], fingerprint=None, server_name=x["name"], type=x["type"]), name=name)


# ---------- jobs ----------
def _launch(p, title, steps, user, addr=None, on_failure=None, finish="ready"):
    """steps: [(text, function)]. One after another; the result is kept in the gateway and in the log."""
    before = p["state"]
    with _one:
        if p["id"] in ACTIVE:
            raise error(409, "Another change is already being made to this gateway.")
        ACTIVE.add(p["id"])
    try:
        with copies.note() as c:
            mark = copies.me.id
            if not c.execute("UPDATE gateways SET state='working', node=? WHERE id=? AND (state<>'working' OR node=?)", (mark, p["id"], mark)).rowcount:
                raise error(409, "Another change is already being made to this gateway.")
    except BaseException:
        ACTIVE.discard(p["id"])
        raise
    save(p, state="working", task=title, steps=[a for a, _ in steps], step=0, output="", bad=False)

    def runs():
        try:
            notes = []
            for i, (_, f) in enumerate(steps):
                save(p, step=i)
                copies.start()
                n = f()
                notes += [n] if n else []
            r = dict(state=finish, step=len(steps), output="\n".join(notes))
        except Exception as e:
            t = str(e) if isinstance(e, (NotPossible, ConnectionFailure)) else type(e).__name__
            cur, extra = on_failure(p) if on_failure else (before, "")
            r = dict(state=cur, output="\n".join(filter(None, [t, extra])), bad=True)
        try:
            for i in {h["id"] for h in p["hosts"]} | {p["connection_id"]} - {None}:
                jobs.refresh(i)
        finally:
            save(p, **r)
            ACTIVE.discard(p["id"])
        ok = not r.get("bad")
        db.persist(lambda c: audit(c, user, None, "Result of a change", f"{p['name']}. {title}: " + ("done." if ok else "failed.") + (f" {p['output'][:300]}" if p["output"] else ""), ok))

    def attends():
        with copies.working(mark):
            runs()
    threading.Thread(target=attends, daemon=True).start()


def _apply(x, t, p, progress=lambda *a: None):
    if x["type"] == "esxi":
        cur, txt = changes._esxi(secrets.token_hex(8), x, p, "", progress)
    else:
        cur, txt = pve_config.execute(x, t, p["steps"], progress, p.get("limit", 900))
    if cur != "done":
        raise NotPossible(txt or "The server gave no reason.")


def _upload(x, t, p, data):
    if x["type"] == "esxi":
        with esxi_config.session(x) as s:
            s.upload(p["iso"], data)
    else:
        a, f = p["iso"].split(":iso/")
        pve_config.upload(x, t, p["node"], a, f, data)


def _id_esxi(s, path):
    v = next((v for v in s.h.vms() if v["path"] == path), None)
    if not v:
        raise NotPossible("The gateway VM is no longer on that server.")
    return v["id"]


def _autostart(x, p):
    """Without this, after a power cut the hosts would be left without the storage. If the server has it off and there are other VMs on the list, it is not turned on: they would start too."""
    with esxi_config.session(x) as s:
        i = _id_esxi(s, p["path"])
        rc, t = s.sh(f"""A="vim-cmd hostsvc/autostartmanager"
E=no; $A/get_defaults | grep -q 'enabled = true' && E=yes
if [ $E = no ] && $A/get_autostartseq | grep -q 'key = '; then echo OTHERS; exit 0; fi
[ $E = yes ] || $A/enable_autostart 1 || exit 1
R=$($A/update_autostartentry {i} PowerOn 5 1 GuestShutdown systemDefault systemDefault 2>&1) || {{ echo "$R"; exit 1; }}
echo "$R" | grep -qiE 'invalid|fault' && {{ echo "$R"; exit 1; }}
$A/get_autostartseq | grep -q ":{i}'" && echo SET_OK""")
    if "OTHERS" in t:
        return f"{x['name']} has automatic start turned off and there are other VMs on its list: it has not been enabled. Enable it on the ESXi host if you want the gateway to start by itself."
    if rc or "SET_OK" not in t:
        return f"It could not be confirmed that the gateway starts by itself with {x['name']}. Check it on the ESXi host, under Host > Manage > System > Autostart."


def _conf(p, seed):
    return dict(name=p["name"], ip=p["network"], gateway_ip=p["gateway_ip"], dns=p["dns"], seed=seed)


def _power_on(x, t, p):
    op = esxi_vm.plan_op(x, "vm_power_on", dict(path=p["path"])) if x["type"] == "esxi" else pve_vm.plan_op(x, t, "vm_power_on", dict(path=p["path"]))
    _apply(x, t, op)


def _wait(f, seconds, bad):
    finish = time.time() + seconds
    while True:
        try:
            return f()
        except ConnectionFailure:
            if time.time() > finish:
                raise NotPossible(bad)
        time.sleep(2 if seconds > 5 else .2)


def _bucket_steps(p, b, password):
    """Test, publish. The key does not leave this function except towards the VM."""
    def test_it():
        r = _ask_gateway(p, "/test", dict(b, password=password), 60)
        return "\n".join(r.get("warnings") or [])

    def publish():
        _ask_gateway(p, "/configure", dict(hosts=[i for h in p["hosts"] for i in h["ips"]], bucket=dict(b, password=password, wait=5)), 90)
        save(p, bucket=b)
    return [("Test the bucket", test_it), ("Publish it over NFS", publish)]


def _connect(p, h):
    def f():
        x, t = changes._connection(h["id"])
        if x["type"] == "esxi":
            e = esxi_config.read(x)
            if any(y["name"] == p["name"] and y.get("remote") == f"{p['ip']}:{EXPORT_DIR}" for y in e["datastores"]):
                op = None       # it was already there
            else:
                op = esxi_config.nfs_create(x, e, dict(name=p["name"], server_name=p["ip"], path=EXPORT_DIR, read_only=p["bucket"]["read_only"]))
        else:
            e = pve_config.read(x, t)
            pve_config._sto(e, dict(name=p["name"]))
            op = _plan("", [pve_config._call("", "POST", "/storage", dict(type="nfs", storage=p["name"], server=p["ip"], export=EXPORT_DIR, content=CONTENT, options="vers=3,nolock"), [("DELETE", f"/storage/{p['name']}", {})])])
        if op:
            _apply(x, t, op)
        h["ok"] = True
        save(p)
    return f


def _unused_plan(p, h):
    """The plan to disconnect it from that server, which refuses if any VM uses it. None: it is no longer there."""
    x, t = changes._connection(h["id"])
    if x["type"] == "esxi":
        with esxi_config.session(x) as s:
            e = esxi_config.read(x, s)
            if not any(y["name"] == p["name"] for y in e["datastores"]):
                return x, t, None
            use_it = s.sh(f"cat /vmfs/volumes/*/*/*.vmx 2>/dev/null | grep -F {q('/' + p['name'] + '/')} | head -n 3")[1].strip()
            if use_it:
                raise NotPossible(f"There is a VM on {h['name']} that has a CD or a disk from {p['name']}. Remove it first.")
            return x, t, esxi_config.ds_remove(x, e, dict(name=p["name"]), s)
    e = pve_config.read(x, t)
    if not any(y["name"] == p["name"] for y in e["storages"]):
        return x, t, None
    return x, t, pve_config.storage_remove(x, t, e, dict(name=p["name"]))


def _disconnect(p, h):
    def f():
        x, t, op = _unused_plan(p, h)
        if op:
            _apply(x, t, op)
        p["hosts"].remove(h)
        save(p)
    return f


def _stop(p):
    """Orderly shutdown: the gateway closes whatever it has open and records what is still to be uploaded."""
    x, t = changes._connection(p["connection_id"])

    def state():
        if x["type"] == "esxi":
            with esxi_config.session(x) as s:
                return s.h.state(_id_esxi(s, p["path"])) == "Powered off"
        return pve_vm.read(x, t, p["path"])["state"] == "powered_off"
    if state():
        return x, t
    try:
        _ask_gateway(p, "/power_off", {})
    except (ConnectionFailure, NotPossible):
        pass
    for _ in range(40):
        if state():
            return x, t
        time.sleep(.3 if p["demo"] else 2)
    if x["type"] == "esxi":
        _apply(x, t, esxi_vm.plan_op(x, "vm_power_off", dict(path=p["path"])))
    else:
        _apply(x, t, pve_vm.plan_op(x, t, "vm_power_off", dict(path=p["path"])))
    return x, t


def _delete_vm(p):
    if not p.get("connection_id"):
        return
    x, t = changes._connection(p["connection_id"])
    if x["type"] == "esxi":
        with esxi_config.session(x) as s:
            there_is = any(v["path"] == p["path"] for v in s.h.vms())
        if there_is:
            x, t = _stop(p)
            _apply(x, t, esxi_vm.plan_op(x, "vm_delete", dict(path=p["path"])))
        with esxi_config.session(x) as s:        # vim-cmd deletes its own files; the image was put there by the panel
            s.sh(f"rm -f {q(p['iso'])}; rmdir {q(os.path.dirname(p['iso']))} 2>/dev/null; true")
        return
    if p.get("path") and any(v.get("id") == p["path"] for v in proxmox.api(x, t, "GET", "/cluster/resources", dict(type="vm"))):
        x, t = _stop(p)
        _apply(x, t, pve_vm.plan_op(x, t, "vm_delete", dict(path=p["path"])))
    a = p["iso"].split(":")[0]
    if p["iso"] in [y["volid"] for y in proxmox.api(x, t, "GET", f"/nodes/{p['node']}/storage/{a}/content", dict(content="iso"), timeout=30)]:
        pve_config.call(x, t, "DELETE", f"/nodes/{p['node']}/storage/{a}/content/{p['iso']}", None)


def _create(p, pl, user):
    x, t, seed, token = pl["x"], pl["t"], secrets.token_hex(32), secrets.token_hex(32)
    cd = image(_conf(p, seed))
    with database(write=True) as c:
        save_secret(c, f"gateway:{p['id']}", token)
    done = []

    def create():
        done.append("vm")
        if x["type"] == "esxi":
            return _apply(x, t, pl["vm"]["plan"])
        n = str(proxmox.api(x, t, "GET", "/cluster/nextid"))
        _apply(x, t, dict(steps=[pve_config._call("", "POST", f"/nodes/{p['node']}/qemu", dict(pl["vm"]["create"], vmid=int(n)))], limit=3600))
        save(p, path=f"qemu/{n}")

    def upload():
        done.append("iso")
        _upload(x, t, p, cd)

    def power_on():
        _power_on(x, t, p)
        if p["demo"]:
            from .demo import gateway
            gateway.is_born(p, seed)

    def claim_it():
        if p["demo"]:
            time.sleep(1)
            return save(p, fingerprint="simulated")
        save(p, fingerprint=_wait(lambda: claim(p["ip"], seed, token), 180, f"The VM is powered on but does not answer at {p['ip']}. Check that the chosen network and the IP are the right ones and that this computer can reach it."))
    b = p["bucket"]
    f = ([create, upload, lambda: _autostart(x, p)] if x["type"] == "esxi" else [upload, create]) + [power_on, claim_it] + [g for _, g in _bucket_steps(p, b, pl["password"])]
    f += [_connect(p, h) for h in p["hosts"]]

    def failure(p):
        if p.get("fingerprint"):
            return ("ready", "The gateway works, but it could not be connected on every host. Fix the cause and press \"Hosts\".") if p["step"] >= len(f) - len(p["hosts"]) else ("incomplete", "The VM is created and waiting. Correct the details and press \"Finish\".")
        try:
            if done:
                _delete_vm(p)
            return "failed", "What had been created has been deleted."
        except (NotPossible, ConnectionFailure) as e:
            return "uncertain", f"What was created could not be deleted either: {e} Check the VM {p['name']} on {p['server_name']}."
    _launch(p, "Create the gateway", [(q_["text"], g) for q_, g in zip(pl["steps"], f, strict=True)], user, on_failure=failure)


# ---------- monitoring ----------
def _look(p):
    try:
        e = _ask_gateway(p, "/state", timeout=8)
    except (ConnectionFailure, NotPossible) as x:
        with database(write=True) as c:
            r = c.execute("SELECT last FROM gateways WHERE id=?", (p["id"],)).fetchone()
            if r:
                c.execute("UPDATE gateways SET last=? WHERE id=?", (json.dumps({**(json.loads(r["last"] or "null") or {}), "without": str(x)}), p["id"]))
        return
    with database(write=True) as c:
        c.execute("UPDATE gateways SET last=?, seen=? WHERE id=?", (json.dumps(e), time.time(), p["id"]))


def watch():
    while True:
        l = []
        if not copies.leads():
            time.sleep(1)
            continue
        try:
            with database() as c:
                l = [p for p in all_gateways(c) if p["state"] in ("ready", "incomplete") and p.get("fingerprint")]
            h = [threading.Thread(target=_look, args=(p,), daemon=True) for p in l]
            [y.start() for y in h]
            [y.join(15) for y in h]
        except Exception as e:
            print("Gateway watcher:", repr(e), file=sys.stderr, flush=True)
        time.sleep(3 if any(p["demo"] for p in l) else 20)


def warnings(p):
    u, r, already = p["last"] or {}, [], time.time()
    n = lambda k, one, several: f"1 {one}" if k == 1 else f"{k} {several}"
    if p["state"] == "uncertain":
        return [dict(bad=True, text="The creation was left halfway. Check it.")]
    if p["state"] == "incomplete":
        return [dict(bad=False, text="The bucket still has to be configured.")]
    if p["state"] != "ready":
        return []
    if u.get("without") and already - (p["seen"] or p["created"]) > (5 if p["demo"] else UNSEEN_AFTER):
        return [dict(bad=True, text="The gateway does not answer. While that lasts, the hosts do not see this storage." + (f" It has {n(u['pending_count'], 'file', 'files')} waiting to upload on its disk: do not delete the VM." if u.get("pending_count") else ""))]
    pend = f" It has {n(u['pending_count'], 'file', 'files')} waiting to upload ({size_text(u['pending_bytes'])}), safe on its disk." if u.get("pending_count") else ""
    if u.get("failure") and already - (u.get("failing_since") or 0) > (0 if p["demo"] else 60):
        r.append(dict(bad=True, text=("It is not published. " if not u.get("published") else "") + u["failure"] + pend))
    elif u.get("retries"):
        r.append(dict(bad=True, text=f"{n(u['retries'], 'file cannot be uploaded', 'files cannot be uploaded')} to the bucket and it keeps trying."))
    if u.get("total") and (u.get("pending_bytes") or 0) > .7 * u["total"]:
        r.append(dict(bad=True, text="The gateway's disk is almost full of files waiting to upload. If it fills up, the copies in progress will fail."))
    if f := [h["name"] for h in p["hosts"] if not h["ok"]]:
        r.append(dict(bad=False, text=f"Not connected on {', '.join(f)}."))
    return r


# ---------- routes ----------
def _view(p):
    r = {k: v for k, v in p.items() if k not in ("fingerprint",)}
    r["bucket"] = {k: v for k, v in p["bucket"].items() if k != "ca_pem"}
    r["ca_pem"], r["warnings"], r["newer_version"] = bool(p["bucket"].get("ca_pem")), warnings(p), image_info()["version"] if p["version"] != image_info()["version"] else None
    return r


@router.get("")
def all_items(s=Depends(role("viewer"))):
    with database() as c:
        return [_view(p) for p in all_gateways(c)]


@router.get("/alerts")
def alerts(s=Depends(role("viewer"))):
    with database() as c:
        return [dict(id=p["id"], name=p["name"], demo=p["demo"], **a) for p in all_gateways(c) for a in warnings(p) if a["bad"]]


@router.get("/options")
def options(connection: int, node: str = "", s=Depends(role("admin"))):
    x, t = changes._connection(connection)
    if not x["inv"]:
        raise error(400, "This server has not been read yet. Press \"Refresh\".")
    changes._attempt(lambda: platforms.not_yet(x, "Connecting S3 buckets"))
    if x["type"] == "esxi":
        changes._attempt(lambda: esxi_vm._hw_version(x))
        i = x["inv"]
        e = changes._attempt(lambda: esxi_config.read(x))
        r = dict(networks=[dict(name=y) for y in sorted({y["name"] for y in i.get("networks", [])})], storages=[dict(name=y["name"], free_space=y["free_space"], total=y["total"]) for y in i.get("datastores", []) if y["name"] not in x["s3"]], permissions=True)
        ref = next((v["ip"] + "/" + v["netmask"] for v in e["vmk"] if v["management"] and v["ip"]), None)
    else:
        o = changes._attempt(lambda: pve_vm.options(x, t, node))
        perms = changes._attempt(lambda: pve_config.permissions(x, t))
        r = dict(networks=o["networks"], storages=[y for y in o["storages"] if y["name"] not in x["s3"]], nodes=o["nodes"], node=o["node"], permissions=perms["vm"] and perms["iso"] and perms["storage_name"])
        ref = next((z["cidr"] for y in changes._attempt(lambda: pve_config.read(x, t))["nodes"] if y["name"] == o["node"] for z in y["networks"] if z.get("cidr") and z["management"]), None)
    return dict(r, network=str(ipaddress.ip_interface(ref).network) if ref else "", providers=list(PROVIDERS.items()), version=image_info()["version"])


@router.post("/prepare")
def prepare(d: dict = Body(), s=Depends(role("admin"))):
    pl = changes._attempt(lambda: plan_out(d))
    return dict(title=f"Add the bucket {pl['data']['bucket']['bucket']} as {pl['name']}", steps=[dict(text=p["text"], order=p["show"]) for p in pl["steps"]], warnings=pl["warnings"])


@router.post("")
def create(req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    pl = changes._attempt(lambda: plan_out(d))
    with database(write=True) as c:
        for i in {h["id"] for h in pl["data"]["hosts"]} | {pl["x"]["id"]}:
            ha_is_off(c, c.execute("SELECT cluster_id FROM connections WHERE id=?", (i,)).fetchone()[0])
        pid = c.execute("INSERT INTO gateways(name,connection_id,demo,state,data,node,created,\"user\") VALUES(?,?,?,'working',?,?,?,?)", (pl["name"], pl["x"]["id"], pl["x"]["demo"], json.dumps(pl["data"]), copies.me.id, time.time(), s["name"])).lastrowid
        b = pl["data"]["bucket"]
        audit(c, s["name"], ip(req), "New S3 gateway", f"{pl['name']}, on {pl['x']['name']}, with IP {pl['data']['ip']}. Bucket {b['bucket']}, access key {b['key_id']}. " + " | ".join(p["text"] for p in pl["steps"]))
    _create(one_gateway(pid), pl, s["name"])
    return dict(id=pid)


@router.get("/{pid}")
def view(pid: int, s=Depends(role("viewer"))):
    return _view(one_gateway(pid))


def _free(p, *states):
    if p["state"] == "working":
        raise error(409, "Another change is already being made to this gateway.")
    if p["state"] not in states:
        raise error(409, "This gateway is not ready for that.")


@router.post("/{pid}/bucket")
def change_bucket(pid: int, req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    p = one_gateway(pid)
    _free(p, "ready", "incomplete")
    b, password = changes._attempt(lambda: _bucket({"ca_pem": p["bucket"].get("ca_pem"), **d}, p["bucket"] if p["state"] == "ready" else None))
    incomplete = p["state"] == "incomplete"
    steps = _bucket_steps(p, b, password) + [(f"Connect it on {h['name']}", _connect(p, h)) for h in p["hosts"] if not h["ok"]]
    with database(write=True) as c:
        audit(c, s["name"], ip(req), "S3 gateway changed", f"{p['name']}: bucket {b['bucket']}, access key {b['key_id']}")
    _launch(p, "Change the bucket" if not incomplete else "Finish the configuration", steps, s["name"],
            on_failure=lambda p: ("ready", "The bucket is fine. Some host still has to be connected.") if p["step"] >= 2 else ("incomplete" if incomplete else "ready", "" if incomplete else "It stays as it was."))
    return {}


@router.post("/{pid}/hosts")
def change_hosts(pid: int, req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    p = one_gateway(pid)
    _free(p, "ready")
    wants = [int(y) for y in d.get("hosts") or []]
    has = {h["id"] for h in p["hosts"] if h["ok"]}
    new_ones = changes._attempt(lambda: _hosts([i for i in wants if i not in has], p["name"], ipaddress.IPv4Interface(p["network"]), p["demo"]))
    out = [h for h in p["hosts"] if h["ok"] and h["id"] not in wants]
    if not new_ones and not out:
        p["hosts"] = [h for h in p["hosts"] if h["ok"]]
        save(p)
        return {}
    for h in out:
        changes._attempt(lambda: _unused_plan(p, h))
    with database(write=True) as c:
        for h in new_ones + out:
            ha_is_off(c, c.execute("SELECT cluster_id FROM connections WHERE id=?", (h["id"],)).fetchone()[0])
        audit(c, s["name"], ip(req), "S3 gateway changed", f"{p['name']}." + (f" Connect on {', '.join(h['name'] for h in new_ones)}." if new_ones else "") + (f" Remove from {', '.join(h['name'] for h in out)}." if out else ""))
    p["hosts"] = [h for h in p["hosts"] if h["ok"]] + new_ones
    allows = lambda: _ask_gateway(p, "/configure", dict(hosts=[i for h in p["hosts"] for i in h["ips"]])) and None
    _launch(p, "Change the hosts", [(f"Remove it from {h['name']}", _disconnect(p, h)) for h in out] + [("Give access only to the chosen hosts", allows)] + [(f"Connect it on {h['name']}", _connect(p, h)) for h in new_ones], s["name"])
    return {}


@router.post("/{pid}/image")
def refresh_now(pid: int, req: Request, s=Depends(role("admin", True))):
    """Changing the CD changes the whole program. The data and the keys are on the disk and are not touched."""
    p = one_gateway(pid)
    _free(p, "ready", "incomplete")
    before = p["state"]
    with database(write=True) as c:
        audit(c, s["name"], ip(req), "S3 gateway changed", f"{p['name']}: image {p['version']} to {image_info()['version']}")

    def upload():
        x, t = changes._connection(p["connection_id"])
        _upload(x, t, p, image(_conf(p, secrets.token_hex(32))))
    _launch(p, "Update the gateway", [("Shut it down", lambda: _stop(p) and None), ("Change the image", upload), ("Power it on", lambda: _power_on(*changes._connection(p["connection_id"]), p)),
                                          ("Wait until it publishes again", lambda: _wait(lambda: _came_back(p, before), 240, "The gateway has not answered again. Look at its screen.")), ("Record the version", lambda: save(p, version=image_info()["version"]))], s["name"], finish=before)
    return {}


def _came_back(p, before):
    e = _ask_gateway(p, "/state", timeout=8)
    if before == "ready" and not e.get("published"):
        raise ConnectionFailure("not publishing yet")


@router.post("/{pid}/remove")
def remove(pid: int, req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    p = one_gateway(pid)
    if p["state"] == "working":
        raise error(409, "Another change is already being made to this gateway.")
    if str(d.get("confirmation") or "").strip() != p["name"]:
        raise error(400, f"To confirm, type the name: {p['name']}")
    if p["state"] == "ready" and not d.get("accept_loss"):
        try:
            e = _ask_gateway(p, "/state", timeout=8)
        except (ConnectionFailure, NotPossible):
            raise error(409, "The gateway does not answer and it is not known whether it still has files to upload. Power it on and wait, or tick that you accept losing them.")
        if e.get("pending_count") != 0:
            raise error(409, "The gateway still has files to upload to the bucket. Wait until they finish, or tick that you accept losing them.")
    for h in [h for h in p["hosts"] if h["ok"]]:
        changes._attempt(lambda: _unused_plan(p, h))
    with database(write=True) as c:
        for i in {h["id"] for h in p["hosts"] if h["ok"]} | {p["connection_id"]} - {None}:
            ha_is_off(c, c.execute("SELECT cluster_id FROM connections WHERE id=?", (i,)).fetchone()[0])
        audit(c, s["name"], ip(req), "S3 gateway removed", f"{p['name']}, bucket {p['bucket']['bucket']}." + (" Accepting the loss of what was waiting to upload." if d.get("accept_loss") else ""))
    if p["state"] == "failed":
        _forget(p)
        return {}
    steps = [(f"Remove it from {h['name']}", _disconnect(p, h)) for h in p["hosts"] if h["ok"]]
    if not d.get("accept_loss") and p["state"] == "ready":
        steps.append(("Check again that nothing is waiting to upload", lambda: _nothing(p)))
    _launch(p, "Remove the gateway", steps + [("Shut down and delete the VM", lambda: _delete_vm(p))], s["name"], finish="removed")
    threading.Thread(target=lambda: (_finishes(p), one_gateway(pid)["state"] == "removed" and _forget(p)), daemon=True).start()
    return {}


def _nothing(p):
    if _ask_gateway(p, "/state").get("pending_count") != 0:
        raise NotPossible("New files have arrived that have not been uploaded yet. The VM has not been deleted.")


def _finishes(p):
    while p["id"] in ACTIVE:
        time.sleep(.2)
    time.sleep(3)       # so that the screen gets to see the end


def _forget(p):
    with database(write=True) as c:
        c.execute("DELETE FROM gateways WHERE id=?", (p["id"],))
        c.execute("DELETE FROM secrets WHERE key=?", (f"gateway:{p['id']}",))
