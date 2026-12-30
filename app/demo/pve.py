"""A fake Proxmox API, with state: networks, storages, disks and permissions."""
import hashlib
import json
import re
import threading
import time

from ..ssh import ConnectionFailure
from . import DIR

VM_PRIV = ("VM.Audit,VM.PowerMgmt,VM.Snapshot,VM.Snapshot.Rollback,VM.Console,VM.Allocate,VM.Config.CDROM,VM.Config.CPU,VM.Config.Disk,"
           "VM.Config.HWType,VM.Config.Memory,VM.Config.Network,VM.Config.Options")
N = "pve-demo"
_c = threading.RLock()
CAB = {"10.0.30.10:3260": "iqn.2020-01.demo:array"}
LUNS_LIST = {"0.0.1.scsi-36000demo0000000000d1": 3000 * 10**9, "0.0.2.scsi-36000demo0000000000d2": 1000 * 10**9}
HAS_DATA = "0.0.2.scsi-36000demo0000000000d2"


def initial():
    e = lambda n, **k: dict(iface=n, type="eth", active=1, exists=1, method="manual", **k)
    vm = {"100": dict(type="qemu", status="running", snaps=[], config=dict(name="demo-monitor", cores=2, sockets=1, memory="4096", ostype="l26", scsihw="virtio-scsi-single", agent="1", boot="order=scsi0;ide2;net0", ide2="none,media=cdrom",
                              net0="virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1", scsi0="demo-nfs:100/vm-100-disk-0.qcow2,iothread=1,size=32G")),
          "101": dict(type="lxc", status="running", snaps=[], config=dict(hostname="demo-dns", cores=1, memory=512, ostype="debian", net0="name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:02,ip=dhcp,type=veth", rootfs="demo-nfs:101/vm-101-disk-0.raw,size=8G"))}
    return dict(permissions=[], tasks={}, new=None, vm=vm, network={
        "enp1s0": e("enp1s0"), "enp2s0": e("enp2s0"), "enp3s0": e("enp3s0"), "enp4s0": e("enp4s0"),
        "vmbr0": dict(iface="vmbr0", type="bridge", active=1, autostart=1, method="static", cidr="10.0.10.21/24", address="10.0.10.21", netmask="24", gateway="10.0.10.1", bridge_ports="enp1s0", bridge_stp="off", bridge_fd="0")},
        storage_name={"local": dict(storage="local", type="dir", path="/var/lib/vz", content="iso,vztmpl,backup"), "demo-nfs": dict(storage="demo-nfs", type="nfs", server="10.0.30.20", export="/volumen1/pve", path="/mnt/pve/demo-nfs", content="images,backup")},
        disks=[dict(devpath="/dev/nvme0n1", by_id_link="/dev/disk/by-id/nvme-DEMO_A", size=500107862016, model="DEMO NVMe", serial="NVME0000AA01", type="nvme", used="partitions", gpt=1),
                dict(devpath="/dev/sda", by_id_link="/dev/disk/by-id/ata-DEMO_B", size=1920383410176, model="DEMO SSD", serial="SSD00000BB02", type="ssd", gpt=0),
                dict(devpath="/dev/sdb", by_id_link="/dev/disk/by-id/ata-DEMO_C", size=4000787030016, model="DEMO HDD", serial="HDD00000CC03", type="hdd", used="ext4", gpt=0)])


def _read():
    f = DIR / "pve.json"
    return {**initial(), **json.loads(f.read_text())} if f.exists() else initial()


def _save(e):
    t = DIR / "pve.tmp"
    t.write_text(json.dumps(e))
    t.replace(DIR / "pve.json")


def permissions(granted):
    with _c:
        e = _read()
        e["permissions"] = ["network", "storage_name", "disks", "vm", "iso"] if granted else []
        _save(e)


def api(method, path, data=None, whole=False):
    if method != "GET":
        time.sleep(0.4)
    with _c:
        e = _read()
        r = _serve(e, method, path, data or {})
        if method != "GET":
            _save(e)
    r = r if isinstance(r, dict) and "data" in r else {"data": r}
    return r if whole else r["data"]


def upload(path, data, name, content):
    """Uploading an ISO: here it is only recorded as present."""
    a = path.split("/")[4]
    time.sleep(1)
    with _c:
        e = _read()
        "iso" in e["permissions"] or _error("The panel's token has no permission for this on Proxmox.")
        size = len(content) if isinstance(content, bytes) else content.stat().st_size
        if isinstance(content, bytes) and hashlib.sha256(content).hexdigest() != data["checksum"]:
            _error("Proxmox did not accept it: checksum mismatch")
        k = data["content"]
        k in e["storage_name"][a]["content"].split(",") or _error(f"Proxmox did not accept it: storage '{a}' does not support '{k}' content")
        e.setdefault("isos", {})[f"{a}:{k}/{name}"] = size
        u = _task(e)
        _save(e)
    return u


def _error(t):
    raise ConnectionFailure(t)


def _disk(i, k, v):
    """"demo-nfs:32,iothread=1" creates a 32 GB disk."""
    s, _, o = str(v).partition(",")
    a, _, n = s.partition(":")
    if "import-from=" in o:
        n, o = "4", ",".join(x for x in o.split(",") if not x.startswith("import-from="))
    return f"{a}:{i}/vm-{i}-disk-{k}.qcow2" + (f",{o}" if o else "") + f",size={n}G" if n.isdigit() else v


def _vm(e, m, i, p, d, asks, no):
    if m != "GET":
        asks("vm")
    if i is None:
        i = str(d["vmid"])
        m2 = re.search(r"import-from=([^,]+)", str(d.get("scsi0")))
        m2 and m2[1] not in e.get("isos", {}) and no(f"volume '{m2[1]}' does not exist")
        i in e["vm"] and no(f"unable to create VM {i}: VM {i} already exists on node '{N}'")
        e["vm"][i] = dict(type="qemu", status="stopped", snaps=[], config={k: _disk(i, k, v) for k, v in d.items() if k != "vmid"})
        c = e["vm"][i]["config"]
        if "net0" in c:
            c["net0"] = re.sub(r"^(\w+),", r"\1=BC:24:11:AA:00:" + f"{int(i) % 90 + 10},", c["net0"])
        return _task(e)
    v = e["vm"].get(i) or no(f"Configuration file 'nodes/{N}/qemu-server/{i}.conf' does not exist")
    if v.get("off_at") and time.time() > v["off_at"]:       # the first start is over
        v["status"] = "stopped"
        v.pop("off_at")
    c, dig = v["config"], hashlib.sha1(json.dumps(v["config"], sort_keys=True).encode()).hexdigest()
    if "digest" in d and d["digest"] != dig:
        no("detected modified configuration - file changed by other user? Try again.")
    if not p and m == "DELETE":
        v["status"] != "stopped" and no(f"VM {i} is running - destroy failed")
        e["vm"].pop(i)
        return _task(e)
    if p == ["config"]:
        if m == "GET":
            return dict(c, digest=dig)
        for k in str(d.get("delete") or "").split(","):
            c.pop(k, None)
        c.update({k: _disk(i, k, w) for k, w in d.items() if k not in ("delete", "digest")})
        return _task(e) if m == "POST" else None
    if p == ["pending"]:
        return [dict(key=k, value=w) for k, w in c.items()]
    if p == ["resize"]:
        c[d["disk"]] = re.sub(r"size=\w+", "size=" + d["size"], c[d["disk"]])
        return _task(e)
    if p == ["status", "current"]:
        return dict(status="running" if v["status"] in ("running", "paused") else "stopped", qmpstatus=v["status"], agent=1 if c.get("agent") else 0)
    if p[0] == "status":
        o = p[1]
        if (o == "start") == (v["status"] != "stopped") and o not in ("resume", "suspend"):
            no(f"VM {i} already running" if o == "start" else f"VM {i} not running")
        v["status"] = {"start": "running", "resume": "running", "suspend": "paused", "shutdown": "stopped", "stop": "stopped"}.get(o, v["status"])
        if o == "start" and "iso/allvisor-" in str(c.get("ide2")):
            c["ide2"].split(",")[0] in e.get("isos", {}) or no("volume does not exist")
            v["off_at"] = time.time() + 4
        return _task(e)
    if p[0] == "snapshot":
        act = v.get("current")
        if m == "GET":
            return [{k: w for k, w in s.items() if w is not None} for s in v["snaps"]] + [dict(name="current", description="You are here!", **({"parent": act} if act else {}))]
        if len(p) == 1:
            v["snaps"].append(dict(name=d["snapname"], description=d.get("description") or "", snaptime=int(time.time()), vmstate=int(d.get("vmstate") or 0), parent=act))
            v["current"] = d["snapname"]
        else:
            s = next(x for x in v["snaps"] if x["name"] == p[1])
            if m == "DELETE":
                v["snaps"].remove(s)
                for x in v["snaps"]:
                    x["parent"] = s["parent"] if x["parent"] == p[1] else x["parent"]
                v["current"] = s["parent"] if act == p[1] else act
            else:
                v["current"], v["status"] = p[1], "running" if s["vmstate"] else "stopped"
        return _task(e)
    no(f"not simulated: {m} {'/'.join(p)}")


def _task(e, bad=None):
    u = f"UPID:{N}:{len(e['tasks']):08X}:demo:"
    e["tasks"][u] = dict(finish=time.time() + 1.5, exit=bad or "OK")
    return u


def _serve(e, m, path, d):
    p = path.strip("/").split("/")
    asks = lambda x: x in e["permissions"] or _no("The panel's token has no permission for this on Proxmox.")

    def _no(t):
        raise ConnectionFailure(t if t.startswith("The token") else f"Proxmox did not accept it: {t}")
    if path == "/version":
        return {"version": "demo"}
    if path == "/access/permissions":
        if d["path"] in ("/vms", "/sdn"):
            return {d["path"]: {x: 1 for x in (VM_PRIV.split(",") if d["path"] == "/vms" else ["SDN.Use"])} if "vm" in e["permissions"] else {"VM.Audit": 1}}
        return {d["path"]: dict([("Sys.Audit", 1)] + ([("Sys.Modify", 1)] if ("network" if d["path"] == "/nodes" else "disks") in e["permissions"] and d["path"] != "/storage" else [])
                                + ([("Datastore.AllocateTemplate", 1)] if d["path"] == "/storage" and "iso" in e["permissions"] else []) + ([("Datastore.Allocate", 1), ("Datastore.AllocateSpace", 1)] if d["path"] == "/storage" and "storage_name" in e["permissions"] else []))}
    if path == "/cluster/status":
        return [dict(type="node", name=N, ip="10.0.10.21", online=1, local=1)]
    if path == "/nodes":
        return [dict(node=N, status="online")]
    if path == "/cluster/resources":
        vm = [dict(id=f"{v['type']}/{i}", type=v["type"], vmid=int(i), node=N, name=v["config"].get("name") or v["config"].get("hostname"), status="running" if v["status"] == "running" else v["status"], maxmem=int(v["config"]["memory"]) * 2**20,
                   maxcpu=int(v["config"]["cores"])) for i, v in e["vm"].items()]
        return vm if d.get("type") == "vm" else [dict(type="node", node=N, maxcpu=32, maxmem=128 * 2**30)] + [
            dict(type="storage", storage=s, node=N, plugintype=x["type"], maxdisk=x.get("total", 4 * 10**12), disk=x.get("total", 4 * 10**12) // (4 if s == "demo-nfs" else 100)) for s, x in e["storage_name"].items() if x["type"] != "iscsi"] + vm
    if path == "/cluster/nextid":
        return str(next(i for i in range(100, 999) if str(i) not in e["vm"]))
    if p[2:3] in (["qemu"], ["lxc"]):
        return _vm(e, m, p[3] if len(p) > 3 else None, p[4:], d, asks, _no)
    if p[:1] == ["storage"]:
        if m == "GET":
            return list(e["storage_name"].values())
        asks("storage_name")
        if m == "PUT":
            e["storage_name"][p[1]].update({k: v for k, v in d.items() if k != "digest"})
            return None
        if m == "DELETE":
            any((x.get("base") or "").startswith(p[1] + ":") for x in e["storage_name"].values()) and _no("can't remove storage - storage is used as base of another storage")
            e["storage_name"].pop(p[1])
            return None
        s = d["storage"]
        s in e["storage_name"] and _no(f"storage ID '{s}' already defined")
        f = DIR / "gateways.json"
        s3 = json.loads(f.read_text()).get(d.get("server")) if f.exists() else None
        if d["type"] == "nfs" and d["server"] != "10.0.30.20" and not (s3 and "10.0.10.21" in s3["hosts"] and d["export"] == "/bucket"):
            _no(f"create storage failed: storage '{s}' is not online")
        if d["type"] == "lvm" and d["base"].split(":", 1)[1] == HAS_DATA:
            _no("create storage failed: device contains data (ext4) - wipe it first if it is no longer needed")
        e["storage_name"][s] = dict(d, **({"total": LUNS_LIST[d["base"].split(":", 1)[1]]} if d["type"] == "lvm" else {}))
        return dict(storage=s, type=d["type"])
    if p[2:3] == ["tasks"]:
        t = e["tasks"][p[3]]
        return dict(status="running") if time.time() < t["finish"] else dict(status="stopped", exitstatus=t["exit"])
    if p[2:3] == ["scan"]:
        asks("storage_name")
        time.sleep(0.5)
        if p[3] == "nfs":
            return [dict(path="/volumen1/vm", options="10.0.0.0/16"), dict(path="/volumen1/iso", options="10.0.0.0/16")] if d["server"] == "10.0.30.20" else _no("rpc mount export: RPC: Unable to receive")
        return [dict(target=CAB[d["portal"]], portal=d["portal"] + ",1")] if d["portal"] in CAB else _no("iscsiadm: No portals found")
    if p[2:] == ["storage"]:
        return [dict(storage=s, type=x["type"], avail=3 * 10**12, total=4 * 10**12, active=1, content=x["content"]) for s, x in e["storage_name"].items() if d.get("content", "") in (x.get("content") or "").split(",") + [""]]
    if p[2:3] == ["storage"] and d.get("content") in ("iso", "import"):
        k0 = d["content"]
        return ([dict(volid=f"{p[3]}:iso/demo-linux.iso", content="iso", size=10**9)] if p[3] == "local" and k0 == "iso" else []) + [dict(volid=k, content=k0, size=v) for k, v in e.get("isos", {}).items() if k.startswith(f"{p[3]}:{k0}/")]
    if p[2:3] == ["storage"] and m == "DELETE":
        asks("storage_name")
        e["isos"].pop("/".join(p[5:]))
        return _task(e)
    if p[2:3] == ["storage"]:
        return [dict(volid=f"{p[3]}:{k}", size=v, format="raw", content="images") for k, v in LUNS_LIST.items()] if e["storage_name"].get(p[3], {}).get("type") == "iscsi" else []
    if p[2:3] == ["apt"]:
        return [dict(Package="libpve-storage-perl", OldVersion="9.1.20", CurrentState="Installed")]
    if p[2:3] == ["disks"]:
        if m == "GET":
            return e["disks"]
        asks("disks")
        x = next(y for y in e["disks"] if y["by_id_link"] == d["device"])
        x.get("used") and _no(f"device '{x['devpath']}' is already in use")
        x["used"] = "LVM" if p[3] == "lvmthin" else "ext4"
        e["storage_name"][d["name"]] = dict(storage=d["name"], type="lvmthin" if p[3] == "lvmthin" else "dir", nodes=N, content="images,rootdir", total=x["size"], **({"vgname": d["name"]} if p[3] == "lvmthin" else {"path": f"/mnt/pve/{d['name']}"}))
        return _task(e)
    if p[2:3] == ["network"]:
        act, i = e["new"] if e["new"] is not None else e["network"], p[3] if len(p) > 3 else d.get("iface")
        if m == "GET":
            return dict(data=list(act.values()), **({"changes": "--- interfaces\n+++ interfaces.new"} if e["new"] is not None else {}))
        asks("network")
        if len(p) == 3 and m == "PUT":
            f = DIR / "pve-breakdown"
            bad = f.read_text() if f.exists() else None
            f.unlink(missing_ok=True)
            for x in act.values():
                x["active"] = 1
            e["network"], e["new"] = act, None
            return _task(e, bad)
        if len(p) == 3 and m == "DELETE":
            e["new"] = None
            return None
        act = json.loads(json.dumps(act))
        if m == "DELETE":
            act.pop(i)
        else:
            m == "POST" and i in act and _no("iface: interface already exists")
            m == "PUT" and i not in act and _no("iface: interface does not exist")
            x = act.setdefault(i, dict(iface=i))
            for k in str(d.get("delete", "")).split(","):
                x.pop(k, None)
            x.update({k: v for k, v in d.items() if k not in ("iface", "delete")}, method="static" if d.get("cidr") else "manual")
            if x["type"] == "vlan" and re.search(r"\.\d+$", i):
                x["vlan-raw-device"], x["vlan-id"] = i.rsplit(".", 1)
        e["new"] = act
        return None
    _no(f"not simulated: {m} {path}")
