"""oVirt, Oracle Linux Virtualization Manager and Red Hat Virtualization through the REST API of their engine, over HTTPS with the certificate pinned by its fingerprint.

One connection shows all the hosts that this engine manages.
"""
import base64
import calendar
import re
import time
from contextlib import contextmanager

from ..esxi_config import NotPossible
from ..ssh import ConnectionFailure
from .web import Line, Refused, follow

NAME, PORT, TRANSPORT, NODES = "oVirt or OLVM", 443, "tls", True
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete")
SNAPSHOT_MEMORY, SNAPSHOT_DESCRIPTION = "choice", False
SNAPSHOT_NAME, SNAPSHOT_HELP = r"[^\x00-\x1f]{1,80}", "The name has between 1 and 80 characters."
USER, USER_HELP = r"[^\s\x00-\x1f:][^\x00-\x1f:]{0,199}", "Enter the user with its domain, for example admin@internal."
STATE = {"up": "powered_on", "powering_up": "powered_on", "powering_down": "powered_on", "reboot_in_progress": "powered_on", "down": "powered_off", "suspended": "suspended", "paused": "suspended"}
ROOT = "/ovirt-engine/api"
SHUTDOWN = 300      # seconds for the system inside to shut down


def guide(key):
    return dict(intro="Nothing has to be installed. Give the address of the engine, not the one of a host. One connection shows all its hosts. It also works with Red Hat Virtualization.", command="",
                notes=["The user is written with its domain: admin@internal, or admin@ovirt@internalsso if the engine signs in with Keycloak.", "To power VMs and take snapshots, the role UserVmManager on them is enough. To see the hosts and the storage, the user also needs a role of administrator, which can be the read-only one.",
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
        disks.append(dict(key=a.get("interface", ""), file=f"{d.get('alias') or d.get('name') or d.get('id', '?')} ({', '.join(place.get(x.get('id'), '?') for x in _in(d, 'storage_domains', 'storage_domain')) or d.get('storage_type', '?')})", path=d.get("id", ""), bytes=_n(d.get("provisioned_size")), rdm=d.get("storage_type") == "lun", cd=False, set=True))
    for n in _in(v, "nics", "nic"):
        p = profiles.get((n.get("vnic_profile") or {}).get("id")) or {}
        w = net.get((p.get("network") or {}).get("id")) or {}
        nics.append(dict(key=n.get("name", ""), network=w.get("name") or p.get("name", ""), vlan=_n((w.get("vlan") or {}).get("id")), model=n.get("interface", ""), mac=(n.get("mac") or {}).get("address", "")))
    cds, on, states = _in(v, "cdroms", "cdrom"), v.get("status"), {x.get("snapshot_status") for x in snaps}
    good, l = [x for x in snaps if x.get("snapshot_type") == "regular"], []
    for k, x in enumerate(good):       # one after another: in oVirt they do not branch
        l.append(dict(id=x["id"], name=x.get("description") or x["id"], description="", when_text=_seconds(x.get("date")), memory=_yes(x.get("persist_memorystate")), level=k, parent=good[k - 1]["id"] if k else None, current=k == len(good) - 1))
    guest = v.get("guest_operating_system") or {}
    return dict(id=v["id"], uid=v["id"], path=v["id"], node=at, name=v["name"], state=STATE.get(on, "unknown"), cpus=_cpus(v)[0], cores_per_socket=_cpus(v)[1], ram_mb=_n(v.get("memory")) // 2**20,
                so=" ".join(filter(None, (guest.get("distribution"), (guest.get("version") or {}).get("full_version")))) or (v.get("os") or {}).get("type", ""), firmware="efi" if (v.get("bios") or {}).get("type") in ("q35_ovmf", "q35_secure_boot") else "bios",
                tools=bool(guest), ip=sorted({i["address"] for d in devices for i in _in(d, "ips", "ip") if i.get("address") and not i["address"].startswith("fe80")}), disks=disks, nics=nics, cd=dict(key=cds[0].get("id", ""), iso=(cds[0].get("file") or {}).get("id", "")) if cds else None, snapshots=l,
                locked="one of its snapshots is being worked on" if "locked" in states else "its disks are being worked on" if on == "image_locked" else "a snapshot is being previewed" if "in_preview" in states else "", pending=_yes(v.get("next_run_configuration_exists")),
                _engine=v.get("origin") in ("hosted_engine", "managed_hosted_engine"), _ha=_yes((v.get("high_availability") or {}).get("enabled")), _raw=on)


def order(e, op, d):
    s = d.get("snapshot") or {}
    if e["_engine"]:
        raise NotPossible("This VM is the engine itself. Powering it off from here would leave you without it: use hosted-engine on one of its hosts.")
    if e["locked"] and op != "vm_power_off":
        raise NotPossible(f"The engine is doing something else with this VM ({e['locked']}). Wait for it to finish.")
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
