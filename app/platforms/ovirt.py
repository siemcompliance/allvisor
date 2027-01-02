"""oVirt, Oracle Linux Virtualization Manager and Red Hat Virtualization through the REST API of their engine, over HTTPS with the certificate pinned by its fingerprint.

One connection shows all the hosts that this engine manages.
"""
import base64
import calendar
import re
import time
from contextlib import contextmanager

from ..esxi_config import NotPossible
from ..proxmox import NoAnswer
from ..ssh import ConnectionFailure
from . import lans, machines, places
from .web import Line, Refused, follow

NAME, PORT, TRANSPORT, NODES = "oVirt or OLVM", 443, "tls", True
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete", *machines.OPS, *lans.OPS, *places.OPS)
LIVE, VLAN = {"nic_add", "nic_network", "disk_add", "disk_expand", "cd_set"}, False
VM_NAME, VM_NAME_HELP = r"[A-Za-z0-9_.-]{1,79}", "The name has only letters, numbers and . _ - (up to 79)."
SYSTEMS = machines.LINUX_WINDOWS
SNAPSHOT_MEMORY, SNAPSHOT_DESCRIPTION = "choice", False
SNAPSHOT_NAME, SNAPSHOT_HELP = r"[^\x00-\x1f]{1,80}", "The name has between 1 and 80 characters."
USER, USER_HELP = r"[^\s\x00-\x1f:][^\x00-\x1f:]{0,199}", "Enter the user with its domain, for example admin@internal."
STATE = {"up": "powered_on", "powering_up": "powered_on", "powering_down": "powered_on", "reboot_in_progress": "powered_on", "down": "powered_off", "suspended": "suspended", "paused": "suspended"}
ROOT = "/ovirt-engine/api"
SHUTDOWN = 300      # seconds for the system inside to shut down


def guide(key):
    return dict(intro="Nothing has to be installed. Give the address of the engine, not the one of a host. One connection shows all its hosts. It also works with Red Hat Virtualization.", command="",
                notes=["The user is written with its domain: admin@internal, or admin@ovirt@internalsso if the engine signs in with Keycloak.", "To power VMs and take snapshots, the role UserVmManager on them is enough; to create them, PowerUserRole and DiskCreator. To see the hosts and the storage, the user also needs a role of administrator, which can be the read-only one.",
                       "The password is stored encrypted on this computer."],
                where="On the engine itself, run: openssl x509 -in /etc/pki/ovirt-engine/certs/apache.cer -noout -fingerprint -sha256", user="admin@internal", user_help="")


def _reason(status, j):
    if status == 401:
        return ""
    if "fault" in j:
        j = j["fault"]
    d = re.sub(r"^\[|\]$", "", str(j.get("detail") or "")).strip()
    return d or str(j.get("reason") or "")


class _Session:
    def __init__(self, conn, password):
        self.line = Line(conn)
        self.head = {"Authorization": "Basic " + base64.b64encode(f"{conn['user']}:{password}".encode()).decode(), "Version": "4"}

    def get(self, path):
        return self.line.json("GET", ROOT + path, head=self.head, reason=_reason)[0]

    def list(self, path, kind):
        """In its JSON, the list is inside an object, and it is missing if it is empty."""
        return self.get(path).get(kind) or []

    def order(self, method, path, data=None):
        return self.line.json(method, ROOT + path, data, self.head, order=True, reason=_reason)[0]


@contextmanager
def session(conn, password):
    s = _Session(conn, password)
    try:
        yield s
    finally:
        s.line.close()


def _yes(x):       # its JSON writes booleans and numbers as texts
    return str(x).lower() == "true"


def _n(x):
    try:
        return int(x or 0)
    except (TypeError, ValueError):
        return 0


def _cpus(v):
    t = (v.get("cpu") or {}).get("topology") or {}
    return _n(t.get("sockets") or 1) * _n(t.get("cores") or 1) * _n(t.get("threads") or 1), _n(t.get("cores") or 1) * _n(t.get("threads") or 1)


def _in(x, kind, one):
    return (x.get(kind) or {}).get(one) or []


def _disk(a):
    return a.get("disk") or {}


def inventory(conn, secret):
    with session(conn, secret) as s:
        p = s.get("").get("product_info")
        if not p:
            raise ConnectionFailure(f"What answers at {conn['address']} is not an oVirt engine.")
        hosts, stores, nets, profiles = s.list("/hosts", "host"), s.list("/storagedomains", "storage_domain"), s.list("/networks", "network"), s.list("/vnicprofiles", "vnic_profile")
        vms = s.list("/vms?follow=disk_attachments.disk,nics", "vm")
    host, net = {h["id"]: h["name"] for h in hosts}, {n["id"]: n["name"] for n in nets}
    of, place = {p["id"]: net.get((p.get("network") or {}).get("id"), p.get("name", "")) for p in profiles}, {d["id"]: d["name"] for d in stores}
    l = []
    for v in vms:
        disks = [_disk(a) for a in sorted(_in(v, "disk_attachments", "disk_attachment"), key=lambda a: not _yes(a.get("bootable")))]
        l.append(dict(name=v["name"], ds=next((place[x["id"]] for d in disks for x in _in(d, "storage_domains", "storage_domain") if x.get("id") in place), ""), folder=v["id"], path=v["id"], uid=v["id"], node=host.get((v.get("host") or {}).get("id")), state=STATE.get(v.get("status"), "unknown"),
                      ram_mb=_n(v.get("memory")) // 2**20, cpus=_cpus(v)[0], so=(v.get("os") or {}).get("type", ""), separate_memory=False, networks=sorted({of[i] for n in _in(v, "nics", "nic") if (i := (n.get("vnic_profile") or {}).get("id")) in of}), disks=len(disks),
                      ha="Highly available" if _yes((v.get("high_availability") or {}).get("enabled")) else None))
    return dict(version=f"{p.get('name', 'oVirt')} {(p.get('version') or {}).get('full_version', '')}".strip(),
                machines=[dict(name=h["name"], cpu=(h.get("cpu") or {}).get("name", ""), cores_per_socket=_cpus(h)[0], signature=None, ram_mb=_n(h.get("memory")) // 2**20, is_powered_on=h.get("status") == "up") for h in hosts],
                datastores=[dict(name=d["name"], uuid=d["id"], type=(d.get("storage") or {}).get("type", ""), node=None, free_space=_n(d.get("available")), total=_n(d.get("available")) + _n(d.get("used"))) for d in stores if d.get("type") == "data" and "available" in d],
                networks=[dict(name=n["name"], vlan=_n((n.get("vlan") or {}).get("id")), switch="") for n in nets], vms=l)


def _seconds(t):
    """In JSON, milliseconds; in some versions, text."""
    if isinstance(t, (int, float)) or str(t).isdigit():
        return int(t) // 1000
    try:
        return calendar.timegm(time.strptime(str(t)[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None


def _find(s, path, more=""):
    if not re.fullmatch(r"[0-9a-f-]{36}", path):
        raise NotPossible("That VM is no longer on the server. Press \"Refresh\".")
    try:
        return s.get(f"/vms/{path}{more}")
    except Refused as e:
        if e.status == 404:
            raise NotPossible("That VM is no longer on the server. Press \"Refresh\".")
        raise


def _snapshots(s, path):
    return sorted(s.list(f"/vms/{path}/snapshots", "snapshot"), key=lambda x: _seconds(x.get("date")) or 0)


def read(conn, secret, path):
    with session(conn, secret) as s:
        v = _find(s, path, "?follow=disk_attachments.disk,nics,cdroms")
        i = (v.get("host") or {}).get("id")
        try:
            at = s.get(f"/hosts/{i}")["name"] if i else None
        except (Refused, KeyError):       # it may not be allowed to see the hosts
            at = None
        profiles, net = {p["id"]: p for p in s.list("/vnicprofiles", "vnic_profile")}, {n["id"]: n for n in s.list("/networks", "network")}
        place = {d["id"]: d["name"] for d in s.list("/storagedomains", "storage_domain")}
        snaps, devices = _snapshots(s, path), s.list(f"/vms/{path}/reporteddevices", "reported_device")
    disks, nics = [], []
    for a in sorted(_in(v, "disk_attachments", "disk_attachment"), key=lambda a: not _yes(a.get("bootable"))):
        d = _disk(a)
        disks.append(dict(key=a.get("interface", ""), _shareable=_yes(d.get("shareable")), file=f"{d.get('alias') or d.get('name') or d.get('id', '?')} ({', '.join(place.get(x.get('id'), '?') for x in _in(d, 'storage_domains', 'storage_domain')) or d.get('storage_type', '?')})", path=d.get("id", ""), bytes=_n(d.get("provisioned_size")), rdm=d.get("storage_type") == "lun", cd=False, set=True))
    for k, x in enumerate(disks):       # it does not number them
        if [y["key"] for y in disks].count(x["key"]) > 1:
            x["key"] += f" {k}"
    for n in _in(v, "nics", "nic"):
        p = profiles.get((n.get("vnic_profile") or {}).get("id")) or {}
        w = net.get((p.get("network") or {}).get("id")) or {}
        nics.append(dict(key=n.get("name", ""), _id=n.get("id"), network=w.get("name") or p.get("name", ""), vlan=_n((w.get("vlan") or {}).get("id")), model=n.get("interface", ""), mac=(n.get("mac") or {}).get("address", "")))
    cds, on, states = _in(v, "cdroms", "cdrom"), v.get("status"), {x.get("snapshot_status") for x in snaps}
    good, l = [x for x in snaps if x.get("snapshot_type") == "regular"], []
    for k, x in enumerate(good):       # one after another: in oVirt they do not branch
        l.append(dict(id=x["id"], name=x.get("description") or x["id"], description="", when_text=_seconds(x.get("date")), memory=_yes(x.get("persist_memorystate")), level=k, parent=good[k - 1]["id"] if k else None, current=k == len(good) - 1))
    guest = v.get("guest_operating_system") or {}
    return dict(id=v["id"], uid=v["id"], path=v["id"], node=at, name=v["name"], state=STATE.get(on, "unknown"), cpus=_cpus(v)[0], cores_per_socket=_cpus(v)[1], ram_mb=_n(v.get("memory")) // 2**20,
                so=" ".join(filter(None, (guest.get("distribution"), (guest.get("version") or {}).get("full_version")))) or (v.get("os") or {}).get("type", ""), firmware="efi" if (v.get("bios") or {}).get("type") in ("q35_ovmf", "q35_secure_boot") else "bios",
                tools=bool(guest), ip=sorted({i["address"] for d in devices for i in _in(d, "ips", "ip") if i.get("address") and not i["address"].startswith("fe80")}), disks=disks, nics=nics, cd=dict(key=cds[0].get("id", ""), iso=(cds[0].get("file") or {}).get("id", "")) if cds else None, snapshots=l,
                locked="one of its snapshots is being worked on" if "locked" in states else "its disks are being worked on" if on == "image_locked" else "a snapshot is being previewed" if "in_preview" in states else "", pending=_yes(v.get("next_run_configuration_exists")),
                _engine=v.get("origin") in ("hosted_engine", "managed_hosted_engine"), _ha=_yes((v.get("high_availability") or {}).get("enabled")), _raw=on, _place=(v.get("cluster") or {}).get("id"), _protected=_yes(v.get("delete_protected")), _shareable=any(x["_shareable"] for x in disks),
                _topology=[_n(((v.get("cpu") or {}).get("topology") or {}).get(k) or 1) for k in ("cores", "threads")], _memory=[_n((v.get("memory_policy") or {}).get(k)) for k in ("guaranteed", "max")])


# ---------- creating and changing VMs ----------
GUEST = {"linux": "other_linux", "win11": "windows_11", "win10": "windows_10x64", "other": "other"}


def options(conn, secret, node=""):
    """node: a cluster, or one of its hosts."""
    with session(conn, secret) as s:
        clusters, hosts, profiles, nets = {c["id"]: c for c in s.list("/clusters", "cluster")}, s.list("/hosts", "host"), s.list("/vnicprofiles", "vnic_profile"), {n["id"]: n for n in s.list("/networks", "network")}
        of = lambda x, kind: (x.get(kind) or {}).get("id")
        k = node if node in clusters else next((k for k, c in clusters.items() if c["name"] == node), None) or next((of(h, "cluster") for h in hosts if h["name"] == node and of(h, "cluster") in clusters), None) or next(iter(sorted((k for k in clusters if any(of(h, "cluster") == k and h.get("status") == "up" for h in hosts)), key=lambda k: clusters[k]["name"])), None)
        if not k:
            raise NotPossible("There is no cluster with a host up, or this user does not see them.")
        dc = of(clusters[k], "data_center")
        if not dc:
            raise NotPossible("That cluster is not in any data center.")
        stores, isos = [], []
        for d in s.list(f"/datacenters/{dc}/storagedomains", "storage_domain"):
            if d.get("status") != "active":
                continue
            if d.get("type") == "data":
                stores.append(dict(name=d["name"], id=d["id"], type=(d.get("storage") or {}).get("type", ""), block=(d.get("storage") or {}).get("type") in ("iscsi", "fcp"), free_space=_n(d.get("available")), total=_n(d.get("available")) + _n(d.get("used"))))
                isos += [dict(id=x["id"], name=x.get("alias") or x.get("name") or x["id"]) for x in s.list(f"/storagedomains/{d['id']}/disks", "disk") if x.get("content_type") == "iso"]
            elif d.get("type") == "iso":
                isos += [dict(id=x["id"], name=x.get("name") or x["id"]) for x in s.list(f"/storagedomains/{d['id']}/files", "file") if str(x.get("name") or x["id"]).lower().endswith(".iso")]
    mine = [p for p in profiles if of(nets.get(of(p, "network")) or {}, "data_center") == dc and (p.get("pass_through") or {}).get("mode", "disabled") == "disabled"]
    name = lambda p: nets[of(p, "network")]["name"] + ("" if [of(x, "network") for x in mine].count(of(p, "network")) == 1 else f" / {p['name']}")
    up = [h for h in hosts if of(h, "cluster") == k]
    return dict(nodes=sorted(c["name"] for c in clusters.values()), node=clusters[k]["name"], node_label="Cluster", cluster=k, networks=sorted((dict(name=name(p), id=p["id"]) for p in mine), key=lambda x: x["name"]), storages=stores, isos=sorted(isos, key=lambda x: x["name"]),
                threads=max((_cpus(h)[0] for h in up), default=0), ram_mb=max((_n(h.get("memory")) for h in up), default=0) // 2**20)


def _new_disk(d, name, bus, boot=False):
    a = d["storage"]
    return dict(bootable=boot, active=True, interface=bus, disk=dict(alias=name, name=name, provisioned_size=d["disk_gb"] * 2**30, format="cow" if a["block"] else "raw", sparse=True, storage_domains=dict(storage_domain=[dict(id=a["id"])])))


def _configure(e, op, d, o):
    if op == "vm_create":
        win = d["so"].startswith("win")
        v = dict(name=d["name"], cluster=dict(id=o["cluster"]), template=dict(name="Blank"), type="server", cpu=dict(topology=dict(sockets=d["cpus"], cores=1, threads=1)), memory=d["ram_mb"] * 2**20, memory_policy=dict(guaranteed=d["ram_mb"] * 2**20, max=d["ram_mb"] * 2**20),
                 os=dict(type=GUEST[d["so"]], boot=dict(devices=dict(device=["hd", "cdrom"]))), bios=dict(type="q35_ovmf" if d["efi"] else "q35_sea_bios"), **(dict(tpm_enabled=True) if d["so"] == "win11" else {}))
        return f"Create it on {d['node']}, with a {d['disk_gb']} GB disk on {d['storage']['name']}", dict(do="create", data=v, disk=_new_disk(d, d["name"] + "_Disk1", "sata" if win else "virtio_scsi", True), nic=dict(name="nic1", interface="e1000e" if win else "virtio", vnic_profile=dict(id=d["network"]["id"])) if d["network"] else None, iso=d["iso"]["id"] if d["iso"] else ""), f"POST {ROOT}/vms"
    at, k = f"{ROOT}/vms/{e['path']}", d.get("nic") or d.get("disk") or {}
    if op == "vm_edit":
        x = dict(name=d["name"]) if "name" in d else {}
        if "cpus" in d:
            x["cpu"] = dict(topology=dict(sockets=d["cpus"] // e["cores_per_socket"], cores=e["_topology"][0], threads=e["_topology"][1]) if d["cpus"] % e["cores_per_socket"] == 0 else dict(sockets=d["cpus"], cores=1, threads=1))
        if "ram_mb" in d:
            b = d["ram_mb"] * 2**20
            x |= dict(memory=b, memory_policy=dict(guaranteed=min(e["_memory"][0] or b, b), max=max(e["_memory"][1], b)))
        return "Save the configuration", dict(do="put", at="", data=x), f"PUT {at}"
    if op == "nic_add":
        n = next(f"nic{i}" for i in range(1, 99) if f"nic{i}" not in [x["key"] for x in e["nics"]])
        return f"Add it, on {d['network']['name']}", dict(do="post", at="/nics", data=dict(name=n, interface=e["nics"][0]["model"] or "virtio" if e["nics"] else "virtio", vnic_profile=dict(id=d["network"]["id"]))), f"POST {at}/nics"
    if op == "nic_network":
        return f"Move {k['key']} to {d['network']['name']}", dict(do="put", at=f"/nics/{k['_id']}", data=dict(vnic_profile=dict(id=d["network"]["id"]))), f"PUT {at}/nics/{k['_id']}"
    if op == "nic_remove":
        return f"Remove {k['key']}" + (f", which is on {k['network']}" if k["network"] else ""), dict(do="remove", at=f"/nics/{k['_id']}"), f"DELETE {at}/nics/{k['_id']}"
    if op == "disk_add":
        bus = "sata" if e["disks"] and all(x["key"].startswith("sata") for x in e["disks"]) else "virtio_scsi"
        if bus == "sata" and e["state"] == "powered_on":
            raise NotPossible("The disks of this VM are SATA, and those can only be added with the VM powered off.")
        return f"Create it, {d['disk_gb']} GB, on {d['storage']['name']}", dict(do="post", at="/diskattachments", data=_new_disk(d, f"{e['name']}_Disk{len(e['disks']) + 1}", bus)), f"POST {at}/diskattachments"
    if op == "disk_expand":
        return f"Expand {k['file']}", dict(do="put", at=f"/diskattachments/{k['path']}", data=dict(disk=dict(provisioned_size=d["disk_gb"] * 2**30)), grown=[k["path"], d["disk_gb"] * 2**30]), f"PUT {at}/diskattachments/{k['path']}"
    if op == "disk_remove":
        return f"Disconnect {k['file']}", dict(do="remove", at=f"/diskattachments/{k['path']}"), f"DELETE {at}/diskattachments/{k['path']}"
    if op == "cd_set":
        return f"Connect {d['iso']['name']}" if d["iso"] else "Leave the CD empty", dict(do="cd", iso=d["iso"]["id"] if d["iso"] else ""), f"PUT {at}/cdroms/…"
    if e["_protected"]:
        raise NotPossible("The VM is protected against deletion in the engine. Remove the protection there if you really want to delete it.")
    if e["_shareable"]:
        raise NotPossible("The VM has a disk that can be shared with others. Remove that disk from it first.")
    return "Delete the VM, its snapshots and its disks", dict(do="delete"), f"DELETE {at}"


def _quiet(s, at, limit):
    """Until the engine has finished with the VM and its disks."""
    def look():
        v = s.get(at + "?follow=disk_attachments.disk")
        l = [_disk(a).get("status") for a in _in(v, "disk_attachments", "disk_attachment")]
        return "One of its disks is not well. The events of the engine say why." if "illegal" in l else "" if v.get("status") != "image_locked" and "locked" not in l else None
    r = follow(look, limit, "The engine has not finished in time. It goes on with it.")
    if r:
        raise ConnectionFailure(r)


def _delete(s, at, limit):
    s.order("DELETE", at)

    def gone():
        try:
            s.get(at)
        except Refused as e:
            if e.status == 404:
                return True
            raise
    follow(gone, limit, "Deleting it has not finished in time. The engine goes on with it.")


def _insert(s, at, iso, running=False):
    for c in s.list(at + "/cdroms", "cdrom")[:1]:
        for now in ("?current=true", "") if running else ("",):       # what it has now, and what it will have the next time it starts
            s.order("PUT", f"{at}/cdroms/{c['id']}{now}", dict(file=dict(id=iso)))
        return
    raise NotPossible("The VM has no CD drive.")


def _change(s, o, limit):
    if o["do"] == "create":
        at = "/vms/" + s.order("POST", "/vms", o["data"])["id"]
        try:
            _quiet(s, at, limit)
            if o["nic"]:
                s.order("POST", at + "/nics", o["nic"])
            if o["iso"]:
                _insert(s, at, o["iso"])
            s.order("POST", at + "/diskattachments", o["disk"])
            _quiet(s, at, limit)
        except NoAnswer:
            raise
        except (ConnectionFailure, NotPossible) as e:       # nothing is left halfway
            try:
                _quiet(s, at, 60)
                _delete(s, at, 300)
            except ConnectionFailure as x:
                raise ConnectionFailure(f"{e} The VM that had been created could not be removed: {x}")
            raise ConnectionFailure(str(e))
        return ""
    at = f"/vms/{o['vm']}"
    if STATE.get(_find(s, o["vm"]).get("status")) != o["state"]:
        raise NotPossible("The VM was powered on or off in the meantime. Nothing was done: prepare the change again.")
    if o["do"] == "delete":
        _delete(s, at, limit)
        return ""
    if o["do"] == "cd":
        _insert(s, at, o["iso"], o["state"] == "powered_on")
        return ""
    s.order({"put": "PUT", "post": "POST", "remove": "DELETE"}[o["do"]], at + o["at"], o.get("data"))
    _quiet(s, at, limit)
    if o.get("grown") and _n(s.get(f"/disks/{o['grown'][0]}").get("provisioned_size")) < o["grown"][1]:
        raise ConnectionFailure("The disk was not expanded. The events of the engine say why.")
    return ""


# ---------- networks ----------
def _attached(s, hosts):
    """-> {network: {host: NIC}}"""
    r = {}
    for h in hosts:
        for x in s.list(f"/hosts/{h['id']}/networkattachments", "network_attachment"):
            r.setdefault((x.get("network") or {}).get("id"), {})[h["id"]] = (x.get("host_nic") or {}).get("id")
    return r


def networks(conn, secret):
    with session(conn, secret) as s:
        nets, hosts, clusters = s.list("/networks", "network"), s.list("/hosts", "host"), {c["id"]: c for c in s.list("/clusters", "cluster")}
        up = [h for h in hosts if h.get("status") == "up"]
        at = _attached(s, up)
        own = {}
        for k in clusters:
            for n in s.list(f"/clusters/{k}/networks", "network"):
                own.setdefault(n["id"], set()).update(u for u in _in(n, "usages", "usage") if u not in ("vm", "default_route"))
    name = {h["id"]: h["name"] for h in hosts}
    dc = lambda n: (n.get("data_center") or {}).get("id")
    sizes = [n["name"] for n in nets]
    on = [dict(id=n["id"], name=f"The same NICs as {n['name']}" + (f" ({n['id'][:8]})" if sizes.count(n["name"]) > 1 else ""), vlan=True, least=1, _dc=dc(n), _hosts=at[n["id"]], _names=sorted(name[h] for h in at[n["id"]]), _clusters=sorted({(h.get("cluster") or {}).get("id") for h in up if h["id"] in at[n["id"]]} - {None})) for n in nets if at.get(n["id"]) and dc(n)]
    return dict(on=on, networks=[dict(id=n["id"], name=n["name"], vlan=_n((n.get("vlan") or {}).get("id")), on=", ".join(sorted(name[h] for h in at.get(n["id"], {}))) or "No host has it", keep="the engine uses it itself (" + ", ".join(sorted(own[n["id"]])) + ")" if own.get(n["id"]) else "it comes from an external provider" if n.get("external_provider") else "", _hosts=sorted(at.get(n["id"], {}))) for n in nets],
                name=(r"[A-Za-z0-9_-]{1,15}", "The name has only letters, numbers, _ and - (up to 15)."), note="" if on else "None of the hosts that are up has a network to go next to, or this user does not see them.")


def network_order(op, d):
    if op == "net_delete":
        n = d["network"]
        return ("Take it out of its hosts and delete it" if n["_hosts"] else "Delete it"), dict(uid=n["id"], hosts=n["_hosts"]), f"DELETE {ROOT}/networks/{n['id']}", []
    x = d["on"]
    return f"Create it with the VLAN {d['vlan']}, and put it on {', '.join(x['_names'])}, on {x['name'][0].lower()}{x['name'][1:]}", dict(name=d["name"], vlan=d["vlan"], dc=x["_dc"], clusters=x["_clusters"], hosts=x["_hosts"]), f"POST {ROOT}/networks ; POST {ROOT}/hosts/…/setupnetworks", ["The hosts that are not up now do not get it. Add it to them from the engine when they come back."]


def _setup(s, h, **k):
    """If the host cannot be reached afterwards, it goes back by itself."""
    s.order("POST", f"/hosts/{h}/setupnetworks", dict(k, check_connectivity=True, connectivity_timeout=60))
    s.order("POST", f"/hosts/{h}/commitnetconfig", {})


def _take_out(s, uid, hosts):
    for h in hosts:
        a = [dict(id=x["id"]) for x in s.list(f"/hosts/{h}/networkattachments", "network_attachment") if (x.get("network") or {}).get("id") == uid]
        if a:
            _setup(s, h, removed_network_attachments=dict(network_attachment=a))
    s.order("DELETE", f"/networks/{uid}")


def network_perform(conn, secret, o, limit):
    with session(conn, secret) as s:
        if o["lan"] == "net_delete":
            _take_out(s, o["uid"], o["hosts"])
            return ""
        i, done = s.order("POST", "/networks", dict(name=o["name"], data_center=dict(id=o["dc"]), vlan=dict(id=o["vlan"]), usages=dict(usage=["vm"])))["id"], []
        try:
            for k in o["clusters"]:
                s.order("POST", f"/clusters/{k}/networks", dict(id=i, required=False))
            for h, nic in o["hosts"].items():
                done.append(h)
                _setup(s, h, modified_network_attachments=dict(network_attachment=[dict(network=dict(id=i), host_nic=dict(id=nic))]))
        except NoAnswer:
            raise
        except ConnectionFailure as e:       # nothing is left halfway
            try:
                _take_out(s, i, done)
            except ConnectionFailure as x:
                raise ConnectionFailure(f"{e} The network that had been created could not be removed: {x}")
            raise
    return ""


# ---------- moving it, and high availability ----------
MOVES = ("powered_on",)


def moves(conn, secret, e, others):
    if e["_raw"] != "up":
        raise NotPossible("The VM is still starting or stopping. Try again in a moment.")
    with session(conn, secret) as s:
        v, hosts = _find(s, e["path"]), s.list("/hosts", "host")
    p = v.get("placement_policy") or {}
    if p.get("affinity") == "pinned":
        raise NotPossible("The engine has it pinned to its host. Change that there first.")
    only, now = {h.get("id") for h in _in(p, "hosts", "host")}, (v.get("host") or {}).get("id")
    l = [dict(id=h["id"], name=h["name"], storages=None, why="That host is not up." if h.get("status") != "up" else "The engine does not let this VM run on that host." if only and h["id"] not in only else "")
         for h in hosts if (h.get("cluster") or {}).get("id") == e["_place"] and h["id"] != now]
    return dict(hosts=sorted(l, key=lambda h: h["name"]), note="" if l else "Its cluster has no other host, or this user does not see it.")


def move_order(conn, e, to, storage, way):
    return "Move it", dict(vm=e["path"], host=to["id"]), f"POST {ROOT}/vms/{e['path']}/migrate", []


PRIORITY = [("100", "Start it on another host, among the first"), ("50", "Start it on another host"), ("1", "Start it on another host, among the last"), ("", "Leave it stopped")]


def ha(conn, secret, e):
    if e["_engine"]:
        raise NotPossible("It is the VM of the engine itself, which has its own high availability.")
    with session(conn, secret) as s:
        h = _find(s, e["path"]).get("high_availability") or {}
    n = _n(h.get("priority"))
    return dict(value=("100" if n > 66 else "50" if n > 33 else "1") if _yes(h.get("enabled")) else "", choices=PRIORITY, on=True, note="")


def ha_order(e, value, h):
    return "Save it in the engine", dict(vm=e["path"], priority=value), f"PUT {ROOT}/vms/{e['path']}", ["For this to work, the hosts need their power management set up in the engine: it has to be able to turn a host off to be sure that the VM does not run there any more."] if value else []


SETTLE = 20      # seconds before believing that a VM that is still in the same host is not going to leave it


def place_perform(conn, secret, o, limit, others):
    with session(conn, secret) as s:
        at = f"/vms/{o['vm']}"
        v = _find(s, o["vm"])
        if o["place"] == "vm_ha":
            s.order("PUT", at, dict(high_availability=dict(enabled=bool(o["priority"]), **(dict(priority=int(o["priority"])) if o["priority"] else {}))))
            return ""
        if v.get("status") != "up":
            raise NotPossible("The VM is no longer running.")
        s.order("POST", f"{at}/migrate", dict(host=dict(id=o["host"])))
        t0 = time.time()

        def there():
            x = s.get(at)
            if x.get("status") == "up" and (x.get("host") or {}).get("id") == o["host"]:
                return ""
            if x.get("status") in ("down", "paused", "unknown", "not_responding"):
                raise NoAnswer(f"The engine says that the VM is {x['status'].replace('_', ' ')}. Look at its events before doing anything else.")
            return "It was not moved, and it keeps running where it was. The events of the engine say why." if x.get("status") == "up" and time.time() - t0 > SETTLE else None
        r = follow(there, limit, "The move has not finished in time. The engine goes on with it.")
        if r:
            raise ConnectionFailure(r)
    return ""


def order(e, op, d, o=None):
    if op == "vm_create":
        return _configure(None, op, d, o)
    s = d.get("snapshot") or {}
    if e["_engine"]:
        raise NotPossible("This VM is the engine itself. Powering it off from here would leave you without it: use hosted-engine on one of its hosts.")
    if e["locked"] and op != "vm_power_off":
        raise NotPossible(f"The engine is doing something else with this VM ({e['locked']}). Wait for it to finish.")
    if op in machines.OPS:
        text, x, show = _configure(e, op, d, o)
        return text, dict(x, vm=e["path"], state=e["state"]), show
    if op == "snap_revert" and e["state"] != "powered_off":
        raise NotPossible("oVirt only goes back to a snapshot with the VM powered off. Shut it down first.")
    text = {"vm_power_on": "Resume it, with the memory it kept" if e["state"] == "suspended" else "Start it", "vm_shutdown": "Ask the system to shut down, and wait up to 5 minutes", "vm_reboot": "Ask the system to restart", "vm_suspend": "Save its memory to the storage and stop it", "vm_power_off": "Cut its power", "vm_reset": "Reset it",
            "snap_create": f"Create {d.get('name')}{' with the memory' if d.get('memory') else ''}", "snap_revert": "Go back to that moment", "snap_delete": "Delete it and join its changes to the disk"}[op]
    do = {"vm_power_on": "start", "vm_shutdown": "shutdown", "vm_reboot": "reboot", "vm_suspend": "suspend", "vm_power_off": "stop", "vm_reset": "reset"}.get(op, op)
    o, at = dict(do=do, vm=e["path"]), f"{ROOT}/vms/{e['path']}"
    if op == "snap_create":
        return text, dict(o, name=d["name"], memory=d["memory"]), f"POST {at}/snapshots"
    if s:
        return text, dict(o, snapshot=s["id"], memory=s["memory"]), f"POST {at}/snapshots/{s['id']}/restore" if op == "snap_revert" else f"DELETE {at}/snapshots/{s['id']}"
    return text, o, f"POST {at}/{do}"


def remarks(e, op, d):
    if op == "vm_create":
        if d["so"].startswith("win"):
            yield "The disk and the network use models that Windows already knows. With the VirtIO drivers installed they would be faster."
        return
    if op == "disk_remove":
        yield f"The data is not deleted: the disk stays in the engine as {d['disk']['file']}."
    if op == "vm_suspend":
        yield "It stops serving until you resume it. Its memory is saved to the storage, which needs that much free space."
    if op == "snap_create" and d["memory"]:
        yield "The VM stops for a moment while its memory is saved."
    if op == "snap_revert":
        newer = len(e["snapshots"]) - 1 - next(k for k, x in enumerate(e["snapshots"]) if x["id"] == d["snapshot"]["id"])
        if newer:
            yield f"oVirt also deletes the {'snapshot' if newer == 1 else f'{newer} snapshots'} taken after that one."
        yield "It does not start by itself." + (" When you power it on, it goes on from that moment, with the memory it had." if d["snapshot"]["memory"] else "")
    if op == "snap_delete" and e["state"] == "powered_on":
        yield "Joining the changes with the VM running can take long."
    if e["_ha"] and op in ("vm_shutdown", "vm_power_off", "vm_suspend"):
        yield "It is highly available: the engine starts it again if it stops by itself, but not if you stop it like this."


def perform(conn, secret, o, limit):
    with session(conn, secret) as s:
        if o["do"] == "create" or "state" in o:
            return _change(s, o, limit)
        at = f"/vms/{o['vm']}"
        was = _find(s, o["vm"])["status"]
        status = lambda: s.get(at).get("status")

        def reach(*good, failed=lambda x: None, late, wait=limit):
            def look():
                x = status()
                return "" if x in good else failed(x)
            r = follow(look, wait, late)
            if r:
                raise ConnectionFailure(r)
            return ""
        if o["do"] in ("start", "stop", "suspend", "shutdown", "reboot", "reset"):
            s.order("POST", f"{at}/{o['do']}", {})
            t0 = time.time()
            if o["do"] == "start":
                return reach("up", "powering_up", failed=lambda x: "It did not start. The events of the engine say why." if x == was and time.time() - t0 > 20 else None, late="It was asked to start, but it is not up yet. Look at the events of the engine.")
            if o["do"] == "stop":
                return reach("down", late="It was asked to stop, but it is not down yet.")
            if o["do"] == "suspend":
                return reach("suspended", failed=lambda x: "It could not be suspended. The events of the engine say why." if x == "up" and time.time() - t0 > 20 else None, late="It is still saving its memory.")
            if o["do"] == "shutdown":
                wait = min(limit, SHUTDOWN)
                return reach("down", failed=lambda x: "The system was asked to shut down, but it is still on. Look at its screen: it may be waiting for something. If it does not react, cut its power." if time.time() - t0 > wait else None, late="", wait=wait + 60)
            return "The system was asked to restart." if o["do"] == "reboot" else ""
        if o["do"] == "snap_create":
            i = s.order("POST", f"{at}/snapshots", dict(description=o["name"], persist_memorystate=bool(o["memory"])))["id"]

            def ready():
                try:
                    x = s.get(f"{at}/snapshots/{i}")
                except Refused as e:
                    if e.status == 404:       # the engine takes it back when it fails
                        return "The snapshot could not be taken. The events of the engine say why."
                    raise
                return "" if x.get("snapshot_status") == "ok" else None
            r = follow(ready, limit, "The snapshot has not finished in time. The engine goes on with it.")
            if r:
                raise ConnectionFailure(r)
            return ""
        if o["snapshot"] not in [x["id"] for x in _snapshots(s, o["vm"]) if x.get("snapshot_type") == "regular"]:
            raise NotPossible("That snapshot no longer exists.")
        if o["do"] == "snap_revert":
            s.order("POST", f"{at}/snapshots/{o['snapshot']}/restore", dict(restore_memory=bool(o["memory"])))
            follow(lambda: True if status() in ("down", "suspended") and all(x.get("snapshot_status") == "ok" for x in _snapshots(s, o["vm"])) else None, limit, "Going back has not finished in time. The engine goes on with it: do not start the VM until it ends.")
            return ""
        s.order("DELETE", f"{at}/snapshots/{o['snapshot']}")
        t0 = time.time()

        def gone():
            x = next((x for x in _snapshots(s, o["vm"]) if x["id"] == o["snapshot"]), None)
            return "" if x is None else "The snapshot could not be deleted. The events of the engine say why." if x.get("snapshot_status") == "ok" and time.time() - t0 > 20 else None
        r = follow(gone, limit, "Deleting it has not finished in time. The engine goes on with it.")
        if r:
            raise ConnectionFailure(r)
        return ""
