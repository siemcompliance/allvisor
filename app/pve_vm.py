"""Proxmox virtual machines and containers through its official API: read and plan changes."""
import re
import time

from .esxi_config import NotPossible, _integer, _plan, size_text
from .proxmox import api
from .pve_config import _call, _node, permissions

SYSTEMS = {"l26": "Linux", "win11": "Windows 11, Server 2022 or 2025", "win10": "Windows 10, Server 2016 or 2019", "other": "Other system"}
GB = 2**30
DISK = r"(?:scsi|virtio|sata|ide)\d+"


def _props(v):
    """"local:100/vm.qcow2,size=32G" -> (first value, {key: value})"""
    p = str(v).split(",")
    return p[0], dict(x.split("=", 1) for x in p if "=" in x)


def _bytes(t):
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT]?)", t or "")
    return int(float(m[1]) * 1024 ** " KMGT".index(m[2] or " ")) if m else 0


def _find(conn, token, path):
    x = next((y for y in api(conn, token, "GET", "/cluster/resources", dict(type="vm")) if y.get("id", f"{y['type']}/{y['vmid']}") == path), None)
    if not x:
        raise NotPossible("That VM is no longer on Proxmox. Press \"Refresh\".")
    return x, f"/nodes/{x['node']}/{x['type']}/{x['vmid']}"


def read(conn, token, path):
    g = lambda r, d=None: api(conn, token, "GET", r, d)
    x, b = _find(conn, token, path)
    c, st, sn = g(b + "/config"), g(b + "/status/current"), g(b + "/snapshot")
    lxc = x["type"] == "lxc"
    disks, cd, nics = [], None, []
    for k, v in sorted(c.items()):
        if re.fullmatch(r"net\d+", k):
            f, p = _props(v)
            z = re.match(r"(\w+)=([0-9A-Fa-f:]{17})", f)
            nics.append(dict(key=k, network=p.get("bridge", ""), vlan=int(p.get("tag") or 0), model="veth" if lxc else z[1] if z else f, mac=p.get("hwaddr", "") if lxc else z[2] if z else "", text=str(v)))
        elif re.fullmatch(DISK, k) and not lxc or lxc and re.fullmatch(r"rootfs|mp\d+", k):
            f, p = _props(v)
            if p.get("media") == "cdrom":
                if "cloudinit" not in f and not cd:
                    cd = dict(key=k, iso="" if f in ("none", "cdrom") else f)
            else:
                disks.append(dict(key=k, file=f, path=f, bytes=_bytes(p.get("size")), rdm=f.startswith("/dev/"), cd=False, set=True))
    cur = "suspended" if st.get("qmpstatus") in ("paused", "suspended") or c.get("lock") == "suspended" else {"running": "powered_on", "stopped": "powered_off"}.get(st.get("status"), "unknown")
    act = next((s.get("parent") for s in sn if s["name"] == "current"), None)
    niv, l = {}, []
    by = {s["name"]: s for s in sn if s["name"] != "current"}

    def walk(parent, n):
        for s in sorted((y for y in by.values() if (y.get("parent") if y.get("parent") in by else None) == parent), key=lambda y: y.get("snaptime") or 0):
            niv[s["name"]] = n
            l.append(dict(id=s["name"], name=s["name"], description=(s.get("description") or "").strip(), when_text=s.get("snaptime"), memory=bool(s.get("vmstate")), level=n, parent=parent, current=s["name"] == act))
            walk(s["name"], n + 1)
    walk(None, 0)
    p = permissions(conn, token)
    return dict(type="proxmox", id=str(x["vmid"]), path=path, node=x["node"], kind=x["type"], name=c.get("name") or c.get("hostname") or str(x["vmid"]), state=cur, cpus=int(c.get("cores") or 1) * int(c.get("sockets") or 1),
                cores_per_socket=int(c.get("cores") or 1), ram_mb=int(str(c.get("memory") or 512).split(",")[0].removeprefix("current=")), so=c.get("ostype", ""), firmware="efi" if c.get("bios") == "ovmf" else "bios", tools=lxc or bool(st.get("agent")), ip=[], disks=disks, nics=nics, cd=cd,
                snapshots=l, question="", protected=bool(int(c.get("protection") or 0)), locked=c.get("lock") or "", template=bool(int(c.get("template") or 0)), permissions=dict(vm=p["vm"]), pending=bool(st.get("status") == "running" and _pending(conn, token, b)), _b=b, _c=c, _ha=x.get("hastate"))


def _pending(conn, token, b):
    return any("pending" in x or "delete" in x for x in api(conn, token, "GET", b + "/pending"))


def public(e):
    return {k: v for k, v in e.items() if not k.startswith("_")}


def view(conn, token, path):
    return public(read(conn, token, path))


def _storages(conn, token, n, what):
    return [x for x in api(conn, token, "GET", f"/nodes/{n}/storage", dict(content=what, enabled=1)) if x.get("active", 1)]


def options(conn, token, node=None):
    nodes = [x["node"] for x in api(conn, token, "GET", "/nodes") if x.get("status") == "online"]
    n = node if node in nodes else nodes[0]
    e = next(x for x in conn["inv"]["machines"] if x["name"] == n) if any(x["name"] == n for x in conn["inv"].get("machines", [])) else {}
    isos = []
    for a in _storages(conn, token, n, "iso"):
        isos += [dict(id=x["volid"], name=x["volid"]) for x in api(conn, token, "GET", f"/nodes/{n}/storage/{a['storage']}/content", dict(content="iso"), timeout=30)]
    return dict(nodes=nodes, node=n, networks=[dict(name=x["iface"], vlan=bool(int(x.get("bridge_vlan_aware") or 0))) for x in api(conn, token, "GET", f"/nodes/{n}/network") if x.get("type") in ("bridge", "OVSBridge")],
                storages=[dict(name=x["storage"], free_space=int(x.get("avail") or 0), total=int(x.get("total") or 0), type=x["type"]) for x in _storages(conn, token, n, "images") if x["type"] != "iscsi"], isos=isos,
                systems=[[k, v] for k, v in SYSTEMS.items()], threads=e.get("cores_per_socket", 0), ram_mb=e.get("ram_mb", 0), permissions=dict(vm=permissions(conn, token)["vm"]))


# ---------- validation ----------
def _name(v):
    v = str(v or "").strip()
    if len(v) > 63 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*", v):
        raise NotPossible("On Proxmox the name only accepts letters, numbers, dots and hyphens, without spaces or accents.")
    return v


def _size_text(d):
    return _integer(d.get("disk_gb"), 1, 64 * 1024, "The disk size")


def _network(o, d):
    r = next((x for x in o["networks"] if x["name"] == d.get("network")), None)
    if not r:
        raise NotPossible("That bridge does not exist on the node. Choose one from the list.")
    v = _integer(d.get("vlan") or 0, 0, 4094, "The VLAN")
    return f"bridge={r['name']}" + (f",tag={v}" if v else "")


def _sto(o, n, gb):
    a = next((x for x in o["storages"] if x["name"] == n), None)
    if not a:
        raise NotPossible("Choose a storage from the list.")
    return a, ([f"{n} has {size_text(a['free_space'])} free and you ask for {gb} GB. If it fills up, its VMs stop."] if gb * GB > a["free_space"] else [])


def _iso(o, v):
    if v not in [x["id"] for x in o["isos"]]:
        raise NotPossible("That ISO image no longer exists. Choose one from the list.")
    return v


def _cpu_ram(o, d):
    c, r = _integer(d.get("cpus"), 1, 512, "The number of vCPUs"), _integer(d.get("ram_mb"), 64, 8 * 2**20, "The memory")
    if o["threads"] and c > o["threads"]:
        raise NotPossible(f"This node has {o['threads']} threads: the VM cannot have more vCPUs.")
    if o["ram_mb"] and r > o["ram_mb"]:
        raise NotPossible("The VM cannot have more memory than the node.")
    return c, r


def _only_vm(e, what):
    if e["kind"] == "lxc":
        raise NotPossible(f"{what} on a container is done from Proxmox.")


def _s(*a, **k):
    return dict(_plan(*a, **k), no_undo=True)


def _confirms(e):
    return dict(text=e["name"], asks=f"To confirm, type the name of the VM: {e['name']}")


# ---------- power ----------
def _state(e, text, order, data=None, warnings=(), **k):
    if e["_ha"] and e["_ha"] not in ("ignored", "disabled"):
        warnings = [*warnings, "It is managed by Proxmox high availability: that will make the change and it may take a little longer."]
    return _s(f"{text} {e['name']}", [_call(text, "POST", f"{e['_b']}/status/{order}", data)], warnings, **k)


def vm_power_on(conn, t, e, d):
    if e["state"] == "powered_on":
        raise NotPossible("The VM is already powered on.")
    if e["template"]:
        raise NotPossible("It is a template: it cannot be powered on.")
    return _state(e, "Resume", "resume") if e["state"] == "suspended" and not e["locked"] else _state(e, "Power on", "start")


def _powered_on(e):
    if e["state"] != "powered_on":
        raise NotPossible("The VM is not powered on.")


def vm_shutdown(conn, t, e, d):
    _powered_on(e)
    return _state(e, "Shut down", "shutdown", dict(timeout=300, forceStop=0), [] if e["tools"] else ["It is asked through ACPI, like pressing the power button. If the system does not react in 5 minutes, it stays on."])


def vm_reboot(conn, t, e, d):
    _powered_on(e)
    return _state(e, "Restart", "reboot", dict(timeout=300), ["The system is asked to shut down and it is powered on again."])


def vm_power_off(conn, t, e, d):
    if e["state"] == "powered_off":
        raise NotPossible("The VM is already powered off.")
    return _state(e, "Cut the power of", "stop", None, ["It is like pulling the plug: whatever is not saved to disk is lost."], erases=True)


def vm_reset(conn, t, e, d):
    _powered_on(e)
    _only_vm(e, "Reset")
    return _state(e, "Reset", "reset", None, ["It is like pressing the reset button: whatever is not saved to disk is lost."], erases=True)


def vm_suspend(conn, t, e, d):
    _powered_on(e)
    _only_vm(e, "Suspend")
    return _state(e, "Suspend", "suspend", None, ["It stops serving until you resume it. The memory stays in use on the node."])


# ---------- snapshots ----------
def snap_create(conn, t, e, d):
    n = str(d.get("name") or "").strip()
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{1,39}", n) or n in ("current", "pending"):
        raise NotPossible("On Proxmox, the name starts with a letter and has only letters, numbers, hyphens and underscores (2 to 40).")
    if n in [s["id"] for s in e["snapshots"]]:
        raise NotPossible("There is already a snapshot with that name.")
    mem = bool(d.get("memory")) and e["state"] == "powered_on" and e["kind"] == "qemu"
    return dict(_s(f"Take a snapshot of {e['name']}", [_call(f"Create {n}" + (" with the memory" if mem else ""), "POST", e["_b"] + "/snapshot", dict(snapname=n, description=str(d.get("description") or "")[:200] or None, vmstate=1 if mem else None))],
                   ["It is not a backup: delete it when you no longer need it.", "If the storage of any disk does not support snapshots, Proxmox will say so and change nothing."]), limit=6 * 3600)


def _snap(e, d):
    x = next((y for y in e["snapshots"] if y["id"] == str(d.get("snapshot"))), None)
    if not x:
        raise NotPossible("That snapshot no longer exists.")
    return x


def snap_revert(conn, t, e, d):
    x = _snap(e, d)
    return dict(_s(f"Revert {e['name']} to the snapshot {x['name']}", [_call("Go back to that moment", "POST", f"{e['_b']}/snapshot/{x['id']}/rollback")],
                   ["Everything done in the VM since that snapshot is lost. If you want to keep it, take another one first.", "It will come back powered on, because it saved the memory." if x["memory"] else "It will be powered off, because that snapshot did not save the memory."], erases=True, confirm=_confirms(e)), limit=3600)


def snap_delete(conn, t, e, d):
    x = _snap(e, d)
    return dict(_s(f"Delete the snapshot {x['name']} of {e['name']}", [_call("Delete it", "DELETE", f"{e['_b']}/snapshot/{x['id']}")], ["The VM stays as it is: you only lose the option of going back to that moment."], erases=True), limit=12 * 3600)


# ---------- create ----------
def vm_create(conn, t, _, d):
    node = _node(conn, t, d.get("node"))
    o = options(conn, t, node)
    if o["node"] != node:
        raise NotPossible("That node is not powered on.")
    n, so = _name(d.get("name")), d.get("so")
    if so not in SYSTEMS:
        raise NotPossible("Choose an operating system from the list.")
    c, r = _cpu_ram(o, d)
    gb = _size_text(d)
    a, av = _sto(o, d.get("storage_name"), gb)
    s, win, efi = a["name"], so.startswith("win"), d.get("firmware") != "bios"
    if so == "win11" and not efi:
        raise NotPossible("Windows 11 and Server 2025 need UEFI.")
    disk = "sata0" if win else "scsi0"
    x = dict(vmid=int(api(conn, t, "GET", "/cluster/nextid")), name=n, ostype=so, cores=c, sockets=1, memory=r, cpu="x86-64-v2-AES", scsihw="virtio-scsi-single", agent=1)
    if efi:
        x |= dict(bios="ovmf", machine="q35", efidisk0=f"{s}:1,efitype=4m" + (",pre-enrolled-keys=1" if win else ""))
    if so == "win11":
        x["tpmstate0"] = f"{s}:1,version=v2.0"
    x[disk] = f"{s}:{gb}" + (",iothread=1" if disk == "scsi0" else "")
    x["ide2"] = f"{_iso(o, d['iso'])},media=cdrom" if d.get("iso") else "none,media=cdrom"
    if d.get("network"):
        x["net0"] = ("e1000e," if win else "virtio,") + _network(o, d) + ",firewall=1"
    x["boot"] = f"order={disk};ide2" + (";net0" if d.get("network") else "")
    p = _call(f"Create the VM {x['vmid']} on {node}, with a {gb} GB disk on {s}", "POST", f"/nodes/{node}/qemu", x)
    return dict(_s(f"Create the VM {n}", [p], av + (["The disk and the network use models Windows already knows. With the VirtIO drivers installed they would be faster."] if win else []) + ["It stays powered off. Power it on whenever you want" + (" and it will boot from the ISO." if d.get("iso") else "; without an ISO it will have nothing to boot from.")]), limit=3600)


# ---------- change ----------
def _cfg(e, text, data, after=()):
    return _call(text, "PUT", e["_b"] + "/config", {**data, "digest": e["_c"].get("digest")}, after)


def _later(e):
    return ["The VM is powered on: whatever cannot be changed while running will apply when it is shut down and powered on."] if e["state"] != "powered_off" else []


def vm_edit(conn, t, e, d):
    o = options(conn, t, e["node"])
    c, r = _cpu_ram(o, d)
    lxc = e["kind"] == "lxc"
    n = _name(d.get("name")) if d.get("name") != e["name"] else e["name"]
    x, y = {}, {}
    if n != e["name"]:
        k = "hostname" if lxc else "name"
        x[k], y[k] = n, e["name"]
    if c != e["cpus"]:
        x |= dict(cores=c) if lxc else dict(cores=c, sockets=1)
    if r != e["ram_mb"]:
        x["memory"] = r
    if not x:
        raise NotPossible("You have not changed anything.")
    return _s(f"Change {e['name']}", [_cfg(e, "Save the configuration", x)], _later(e))


def _nic(e, d):
    x = next((y for y in e["nics"] if y["key"] == d.get("key")), None)
    if not x:
        raise NotPossible("That network adapter no longer exists.")
    return x


def nic_network(conn, t, e, d):
    x, r = _nic(e, d), _network(options(conn, t, e["node"]), d)
    v = ",".join([p for p in x["text"].split(",") if not re.match(r"(bridge|tag|trunks)=", p)] + [r])
    if sorted(v.split(",")) == sorted(x["text"].split(",")):
        raise NotPossible("It is already on that network.")
    return _s(f"Change the network of {e['name']}", [_cfg(e, f"Move {x['key']} to {r.replace('bridge=', '').replace(',tag=', ', VLAN ')}", {x["key"]: v})], ["The VM may lose the network for a moment."] if e["state"] == "powered_on" else [])


def nic_add(conn, t, e, d):
    _only_vm(e, "Add a network adapter")
    r, u = _network(options(conn, t, e["node"]), d), {x["key"] for x in e["nics"]}
    k = next(f"net{i}" for i in range(32) if f"net{i}" not in u)
    return _s(f"Add a network adapter to {e['name']}", [_cfg(e, f"Add {k}", {k: f"{e['nics'][0]['model'] if e['nics'] else 'virtio'},{r},firewall=1"})], _later(e))


def nic_remove(conn, t, e, d):
    x = _nic(e, d)
    return _s(f"Remove a network adapter from {e['name']}", [_cfg(e, f"Remove {x['key']}, which is on {x['network']}", dict(delete=x["key"]))], ["If you add another one, it will have a different MAC address.", *_later(e)], erases=True)


def _disk(e, d):
    x = next((y for y in e["disks"] if y["key"] == d.get("key")), None)
    if not x:
        raise NotPossible("That disk no longer exists.")
    if x["rdm"]:
        raise NotPossible("It is a physical disk passed to the VM. Change it from Proxmox.")
    return x


def disk_add(conn, t, e, d):
    _only_vm(e, "Add a disk")
    gb = _size_text(d)
    a, av = _sto(options(conn, t, e["node"]), d.get("storage_name"), gb)
    bus = "sata" if e["so"].startswith("w") and any(x["key"].startswith("sata") for x in e["disks"]) else "scsi"
    k = next((f"{bus}{i}" for i in range(6 if bus == "sata" else 31) if f"{bus}{i}" not in e["_c"]), None)
    if not k:
        raise NotPossible("There is no room for more disks in the VM.")
    p = _call(f"Create {k}, {gb} GB, on {a['name']}", "POST", e["_b"] + "/config", {k: f"{a['name']}:{gb}" + (",iothread=1" if bus == "scsi" and e["_c"].get("scsihw") == "virtio-scsi-single" else ""), "digest": e["_c"].get("digest")})
    return dict(_s(f"Add a {gb} GB disk to {e['name']}", [p], av + _later(e) + ["It must be formatted from inside the system."]), limit=6 * 3600)


def disk_expand(conn, t, e, d):
    x, gb = _disk(e, d), _size_text(d)
    if not x["bytes"] or gb * GB <= x["bytes"]:
        raise NotPossible(f"The disk already has {x['bytes'] / GB:.0f} GB. It can only grow.")
    return dict(_s(f"Expand a disk of {e['name']} to {gb} GB", [_call(f"Expand {x['key']}", "PUT", e["_b"] + "/resize", dict(disk=x["key"], size=f"{gb}G", digest=e["_c"].get("digest")))],
                   ["It cannot be shrunk again.", "Proxmox also expands the file system." if e["kind"] == "lxc" else "Afterwards the partition must be extended inside the system."]), limit=3600)


def disk_remove(conn, t, e, d):
    _only_vm(e, "Remove a disk")
    x = _disk(e, d)
    return _s(f"Remove a disk from {e['name']}", [_cfg(e, f"Disconnect {x['key']}", dict(delete=x["key"]))], ["The data is not deleted: it stays in the VM as an \"unused disk\".", *(["It is its only disk: the VM will not be able to boot."] if len(e["disks"]) == 1 else []), *_later(e)], erases=True)


def cd_set(conn, t, e, d):
    _only_vm(e, "The CD")
    iso = _iso(options(conn, t, e["node"]), d["iso"]) if d.get("iso") else None
    k = e["cd"]["key"] if e["cd"] else next((f"ide{i}" for i in (2, 0, 1, 3) if f"ide{i}" not in e["_c"]), None)
    if not k:
        raise NotPossible("There is no room for a CD in the VM.")
    return _s(f"Insert an ISO into {e['name']}" if iso else f"Eject the ISO from {e['name']}", [_cfg(e, f"Connect {iso}" if iso else "Leave the CD empty", {k: f"{iso or 'none'},media=cdrom"})], [] if e["cd"] else _later(e))


# ---------- delete ----------
def vm_delete(conn, t, e, d):
    if e["state"] != "powered_off":
        raise NotPossible("Shut down the VM to delete it.")
    if e["protected"]:
        raise NotPossible("The VM is protected against deletion in Proxmox. Remove the protection there if you really want to delete it.")
    if e["_ha"]:
        raise NotPossible("The VM is in Proxmox high availability. Remove it from there first.")
    return dict(_s(f"Delete {e['name']} and its disks", [_call("Delete the VM", "DELETE", e["_b"], {"destroy-unreferenced-disks": 0})],
                   [f"Its disks ({len(e['disks'])}, {size_text(sum(x['bytes'] for x in e['disks']))} in total) and its snapshots ({len(e['snapshots'])}) are deleted forever. There is no recycle bin.", "Any backups you have in Proxmox are not touched."], erases=True, confirm=_confirms(e)), limit=3600)


OPS = {f.__name__: f for f in (vm_power_on, vm_shutdown, vm_reboot, vm_power_off, vm_reset, vm_suspend, snap_create, snap_revert, snap_delete, vm_create, vm_edit, nic_network, nic_add, nic_remove,
                               disk_add, disk_expand, disk_remove, cd_set, vm_delete)}


def plan_op(conn, token, op, d):
    if not permissions(conn, token)["vm"]:
        raise NotPossible("The panel cannot manage the VMs of this Proxmox. Press \"Permissions\" to allow it.")
    e = None if op == "vm_create" else read(conn, token, str(d.get("path")))
    if e and e["locked"] and not (op == "vm_power_on" and e["locked"] == "suspended"):
        raise NotPossible(f"Proxmox has the VM locked by another task ({e['locked']}). Wait for it to finish.")
    return OPS[op](conn, token, e, d)


# ---------- console ----------
def ticket(conn, token, path):
    x, b = _find(conn, token, path)
    if x.get("status") != "running":
        raise NotPossible("The VM is not powered on: there is no screen to see.")
    r = api(conn, token, "POST", b + "/vncproxy", dict(websocket=1), timeout=30)
    return dict(path=b + "/vncwebsocket", port=int(r["port"]), ticket=r["ticket"], password=r.get("password") or r["ticket"][:8], t=time.time())
