"""Creating, changing and deleting VMs on the platforms of this folder: what is the same on all of them. Each module only says how it is asked for.

A module that knows how has, besides:

LIVE                    what can be changed with the VM running. Everything else needs it powered off
VLAN                    True if the VLAN is chosen in the VM. On the others it belongs to the network
VM_NAME, VM_NAME_HELP   the names it accepts
DISK_REMOVE_DELETES     optional: True if a disk that is taken out of a VM is lost
SYSTEMS                 the systems to choose from when creating: {id: name}
options(conn, secret, node)  -> dict(nodes, node, networks [name, ...], storages [name, free_space, total, type, ...], isos [id, name], threads, ram_mb)

cannot(e)                    optional: why that VM is not changed from here at all, or ""
deleting(conn, secret, e)    optional: refuses to delete a VM, or says what will be left

Its order() receives "d" already checked, with the network, the storage and the ISO as the ones of options().
"""
import re

from ..esxi_config import NotPossible, _integer, size_text

OPS = ("vm_create", "vm_edit", "nic_network", "nic_add", "nic_remove", "disk_add", "disk_expand", "disk_remove", "cd_set", "vm_delete")
GB = 2**30
LINUX_WINDOWS = {"linux": "Linux", "win11": "Windows 11 or Server 2022/2025", "win10": "Windows 10 or Server 2016/2019", "other": "Another"}


def options(m, conn, secret, node=""):
    return dict(m.options(conn, secret, node or ""), systems=[[k, v] for k, v in m.SYSTEMS.items()], permissions=dict(vm=True))


def _name(m, conn, v, path=None):
    v = str(v or "").strip()
    if not re.fullmatch(m.VM_NAME, v):
        raise NotPossible(m.VM_NAME_HELP)
    if any(x["name"].lower() == v.lower() and x["path"] != path for x in conn["inv"].get("vms", [])):
        raise NotPossible(f"There is already a VM called {v}.")
    return v


def _cpu_ram(o, d):
    c, r = _integer(d.get("cpus"), 1, 512, "The number of vCPUs"), _integer(d.get("ram_mb"), 64, 8 * 2**20, "The memory")
    if o["threads"] and c > o["threads"]:
        raise NotPossible(f"The server has {o['threads']} threads: the VM cannot have more vCPUs.")
    if o["ram_mb"] and r > o["ram_mb"]:
        raise NotPossible("The VM cannot have more memory than the server.")
    return dict(cpus=c, ram_mb=r)


def _one(l, k, v, text):
    x = next((x for x in l if x[k] == v), None)
    if not x:
        raise NotPossible(text)
    return x


def _network(m, o, d):
    x = _one(o["networks"], "name", d.get("network"), "Choose a network from the list.")
    return dict(network=x, vlan=_integer(d.get("vlan") or 0, 0, 4094, "The VLAN") if m.VLAN else 0)


def _storage(o, d):
    gb = _integer(d.get("disk_gb"), 1, 64 * 1024, "The disk size")
    a = _one(o["storages"], "name", d.get("storage_name"), "Choose a storage from the list.")
    return dict(disk_gb=gb, storage=a), [f"{a['name']} has {size_text(a['free_space'])} free and you ask for {gb} GB. If it fills up, its VMs stop."] if a["total"] and gb * GB > a["free_space"] else []


def _iso(o, v):
    return _one(o["isos"], "id", v, "That ISO image no longer exists. Choose one from the list.") if v else None


def _part(e, what, d, text):
    x = next((x for x in e[what] if x["key"] == d.get("key")), None)
    if not x:
        raise NotPossible(text)
    return x


def plan(m, conn, secret, op, e, d):
    """-> (title, what order() needs, warnings, more for the plan, options)"""
    n, w, k = e["name"] if e else "", [], {}
    if e:
        if hasattr(m, "cannot") and (t := m.cannot(e)):
            raise NotPossible(t)
        if e["state"] not in ("powered_off", "powered_on"):
            raise NotPossible("The VM is suspended. Resume it, or power it off, before changing it." if e["state"] == "suspended" else "The VM is changing state right now. Try again in a moment.")
        if e["state"] == "powered_on" and op not in m.LIVE:
            raise NotPossible("Shut down the VM to delete it." if op == "vm_delete" else "Shut down the VM first: on this platform, that cannot be changed while it is running.")
        if e.get("template") and op != "vm_delete":
            raise NotPossible("It is a template. It is not changed from here.")
    o = options(m, conn, secret, str(d.get("node") or "") if op == "vm_create" else e.get("_place") or e.get("node") or "") if op in ("vm_create", "vm_edit", "nic_network", "nic_add", "disk_add", "cd_set") else {}
    if op == "vm_create":
        if d.get("node") and d["node"] != o["node"]:
            raise NotPossible("That machine is not available right now.")
        so, efi = d.get("so"), d.get("firmware") != "bios"
        if so not in m.SYSTEMS:
            raise NotPossible("Choose an operating system from the list.")
        if so == "win11" and not efi:
            raise NotPossible("Windows 11 and Server 2025 need UEFI.")
        disk, w = _storage(o, d)
        n = _name(m, conn, d.get("name"))
        x = dict(name=n, so=so, efi=efi, node=o["node"], **_cpu_ram(o, d), **disk, **(_network(m, o, d) if d.get("network") else dict(network=None, vlan=0)), iso=_iso(o, d.get("iso")))
        title = f"Create the VM {n}"
        w.append("It stays powered off. Power it on whenever you want" + (" and it will boot from the ISO." if d.get("iso") else "; without an ISO it will have nothing to boot from."))
    elif op == "vm_edit":
        x = dict(_cpu_ram(o, dict(cpus=d.get("cpus"), ram_mb=d.get("ram_mb"))), name=_name(m, conn, d.get("name"), e["path"]) if d.get("name") != n else n)
        x = {a: b for a, b in x.items() if b != e[a]}
        if not x:
            raise NotPossible("You have not changed anything.")
        title = f"Change {n}"
    elif op == "nic_add":
        x, title = _network(m, o, d), f"Add a network adapter to {n}"
    elif op == "nic_network":
        i, x = _part(e, "nics", d, "That network adapter no longer exists."), _network(m, o, d)
        if i["network"] == x["network"]["name"] and (not m.VLAN or i["vlan"] == x["vlan"]):
            raise NotPossible("It is already on that network.")
        x["nic"], title = i, f"Change the network of {n}"
        w += ["The VM may lose the network for a moment."] if e["state"] == "powered_on" else []
    elif op == "nic_remove":
        x, title = dict(nic=_part(e, "nics", d, "That network adapter no longer exists.")), f"Remove a network adapter from {n}"
        w.append("If you add another one, it will have a different MAC address.")
        k["erases"] = True
    elif op == "disk_add":
        x, w = _storage(o, d)
        title = f"Add a {x['disk_gb']} GB disk to {n}"
        w.append("It must be formatted from inside the system.")
    elif op in ("disk_expand", "disk_remove"):
        i = _part(e, "disks", d, "That disk no longer exists.")
        if i["rdm"]:
            raise NotPossible("It is a physical disk given to the VM. It is not changed from here.")
        x = dict(disk=i)
        if op == "disk_expand":
            x["disk_gb"] = gb = _integer(d.get("disk_gb"), 1, 64 * 1024, "The disk size")
            if not i["bytes"] or gb * GB <= i["bytes"]:
                raise NotPossible(f"The disk already has {i['bytes'] / GB:.0f} GB. It can only grow.")
            title = f"Expand a disk of {n} to {gb} GB"
            w += ["It cannot be shrunk again.", "Afterwards the partition must be extended inside the system."]
        else:
            title, k["erases"] = f"Remove a disk from {n}", True
            w += ["It is its only disk: the VM will not be able to boot."] if len(e["disks"]) == 1 else []
            if getattr(m, "DISK_REMOVE_DELETES", False):
                w.append("On this platform, removing a disk deletes it with all its data. There is no recycle bin.")
                k["confirm"] = dict(text=n, asks=f"To confirm, type the name of the VM: {n}")
    elif op == "cd_set":
        x = dict(iso=_iso(o, d.get("iso")))
        if not x["iso"] and not (e.get("cd") and e["cd"]["iso"]):
            raise NotPossible("The CD is already empty.")
        title = f"Insert an ISO into {n}" if x["iso"] else f"Eject the ISO from {n}"
    else:
        x, title = {}, f"Delete {n} and its disks"
        k |= dict(erases=True, confirm=dict(text=n, asks=f"To confirm, type the name of the VM: {n}"))
        w.append(f"Its disks ({len(e['disks'])}, {size_text(sum(i['bytes'] for i in e['disks']))} in total) and its snapshots ({len(e['snapshots'])}) are deleted forever. There is no recycle bin.")
    return title, x, w, k, o
