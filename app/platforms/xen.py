"""XCP-ng and XenServer through their own API (XAPI), over HTTPS with the certificate pinned by its fingerprint.

The panel talks to the master of the pool, which knows all its machines: one connection shows the whole pool.
"""
import calendar
import http.client
import time
import xmlrpc.client
from contextlib import contextmanager
from xml.parsers.expat import ExpatError

from ..config import APP_NAME
from ..esxi_config import NotPossible
from ..proxmox import NoAnswer, _open
from ..ssh import ConnectionFailure

NAME, PORT, TRANSPORT, NODES = "XCP-ng or XenServer", 443, "tls", True
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete")
SNAPSHOT_MEMORY = "choice"
SNAPSHOT_NAME, SNAPSHOT_HELP = r"[^\x00-\x1f]{1,80}", "The name has between 1 and 80 characters."
USER, USER_HELP = r"[^\s\x00-\x1f][^\x00-\x1f]{0,199}", "Enter the user, for example root."
STATE = {"Running": "powered_on", "Halted": "powered_off", "Suspended": "suspended", "Paused": "suspended"}
NULL = "OpaqueRef:NULL"
LARGEST = 256 * 2**20
WORDS = {
    "SESSION_AUTHENTICATION_FAILED": "It rejected the user or the password.",
    "VM_MISSING_PV_DRIVERS": "The system inside does not have the guest tools, and without them it cannot be asked.",
    "VM_LACKS_FEATURE": "The system inside does not offer this. Its guest tools are missing or too old.",
    "VM_LACKS_FEATURE_SHUTDOWN": "The system inside does not offer an orderly shutdown. Its guest tools are missing or too old.",
    "VM_LACKS_FEATURE_SUSPEND": "The system inside does not support being suspended. Its guest tools are missing or too old.",
    "NO_HOSTS_AVAILABLE": "No machine of the pool can run it now: look at the free memory and at the storage and networks each one sees.",
    "HOST_NOT_ENOUGH_FREE_MEMORY": "There is not enough free memory.",
    "SR_BACKEND_FAILURE_44": "There is not enough space in the storage.",
    "SR_FULL": "There is not enough space in the storage.",
    "SR_BACKEND_FAILURE_109": "The chain of snapshots is too long. Delete some and give the server time to clean up.",
    "LICENCE_RESTRICTION": "The license of this XenServer does not include it.",
    "OTHER_OPERATION_IN_PROGRESS": "Another operation is under way with this VM.",
    "RBAC_PERMISSION_DENIED": "The user has no permission for this. It needs the role of VM Power Admin or a higher one.",
}


def guide(key):
    return dict(intro="Nothing has to be installed. The panel uses the same port as XCP-ng Center and Xen Orchestra. If there is a pool, give the address of its master.", command="",
                notes=["The user root always works. With users of a directory, the role VM Power Admin or a higher one is needed.", "The password is stored encrypted on this computer."],
                where="On the server itself, run: openssl x509 -in /etc/xensource/xapi-ssl.pem -noout -fingerprint -sha256", user="root", user_help="")


class _Failure(ConnectionFailure):
    """The server says no."""
    def __init__(self, e):
        self.code, self.more = e[0], e[1:]
        super().__init__(WORDS.get(self.code) or " ".join([self.code.replace("_", " ").capitalize() + ".", *(str(x) for x in self.more if x and not str(x).startswith("OpaqueRef:"))])[:400])


class _Session:
    def __init__(self, conn, password):
        self.conn, self.address, self.key = conn, conn["address"], None
        self._connect()
        try:
            self.key = self.call("session.login_with_password", conn["user"], password, "1.0", APP_NAME)
        except _Failure as e:
            self.close()
            if e.code == "HOST_IS_SLAVE":
                raise ConnectionFailure(f"{self.address} is not the master of its pool. Add the master instead: {(e.more or ['?'])[0]}")
            raise ConnectionFailure(f"Could not sign in to {self.address}: {e}")
        except BaseException:
            self.close()
            raise

    def _connect(self):
        """Always checked: http.client would open another one by itself, to whoever answers, after the server closes the first."""
        self.k, h = _open(self.address, self.conn["port"], 60)
        self.k.auto_open = 0
        if h != self.conn["fingerprint"]:
            self.k.close()
            raise ConnectionFailure("The certificate of the server has changed since you added it. If you renewed it, remove the connection and add it again.")

    def call(self, method, *args, order=False):
        """order: it changes something, so if the answer does not arrive it is not known whether it was done."""
        body = xmlrpc.client.dumps(tuple(args if self.key is None else (self.key, *args)), method, allow_none=True).encode()
        if self.k.sock is None:
            self._connect()
        try:
            self.k.request("POST", "/", body, {"Content-Type": "text/xml", "User-Agent": APP_NAME, "Connection": "keep-alive"})
            r = self.k.getresponse()
            b = r.read(LARGEST + 1)
        except (OSError, http.client.HTTPException) as e:
            raise (NoAnswer if order else ConnectionFailure)(f"The connection with {self.address} was cut: {str(e) or type(e).__name__}")
        try:
            if r.status != 200 or len(b) > LARGEST or b"<!DOCTYPE" in b[:1000]:
                raise ValueError
            v = xmlrpc.client.loads(b)[0][0]
            good = v["Status"] == "Success"
            v = v["Value"] if good else [str(x) for x in v["ErrorDescription"]]
        except (ValueError, KeyError, IndexError, TypeError, ExpatError, xmlrpc.client.Error):
            raise (NoAnswer if order else ConnectionFailure)(f"What answers at {self.address} is not XCP-ng or XenServer (HTTP {r.status}).")
        if not good:
            raise _Failure(v or ["UNKNOWN_ERROR"])
        return v

    def do(self, limit, method, *args):
        """An operation that takes a while: the server does it as a task, and it is followed until it ends."""
        t, until = self.call("Async." + method, *args, order=True), time.time() + limit
        wait = .2
        while True:
            try:
                r = self.call("task.get_record", t)
            except ConnectionFailure as e:
                raise NoAnswer(f"It was started, but it is not known how it ended: {e}")
            if r["status"] not in ("pending", "cancelling"):
                break
            if time.time() > until:
                raise NoAnswer("It has not finished in time. It is still among the tasks of the server.")
            time.sleep(wait)
            wait = min(wait * 1.5, 3)
        try:
            self.call("task.destroy", t)
        except ConnectionFailure:
            pass
        if r["status"] != "success":
            raise _Failure([str(x) for x in r["error_info"]] or ["The server cancelled it"])

    def close(self):
        self.k.close()


@contextmanager
def session(conn, password):
    s = _Session(conn, password)
    try:
        yield s
    finally:
        try:
            s.call("session.logout")
        except ConnectionFailure:
            pass
        s.close()


def _all(s, kind):
    return s.call(kind + ".get_all_records")


def _real(v):
    return not (v["is_a_template"] or v["is_a_snapshot"] or v["is_control_domain"])


def _seconds(t):
    """XAPI writes its dates in universal time: 20261230T10:15:00Z, or with hyphens in the newest versions."""
    try:
        return calendar.timegm(time.strptime(str(t).replace("-", "")[:17], "%Y%m%dT%H:%M:%S"))
    except ValueError:
        return None


def _ha(pool, v):
    return {"restart": "Restart", "best-effort": "Best effort"}.get(v.get("ha_restart_priority")) if pool.get("ha_enabled") else None


def inventory(conn, secret):
    with session(conn, secret) as s:
        pool = next(iter(_all(s, "pool").values()))
        hosts, hm, vms, srs, pbds, nets, pifs, vifs, vbds, vdis = (_all(s, k) for k in ("host", "host_metrics", "VM", "SR", "PBD", "network", "PIF", "VIF", "VBD", "VDI"))
    first = hosts.get(pool["master"]) or next(iter(hosts.values()))
    soft = first["software_version"]
    seen = {k: [hosts[p["host"]]["name_label"] for p in pbds.values() if p["SR"] == k and p["currently_attached"] and p["host"] in hosts] for k in srs}
    use = [k for k, x in srs.items() if x["content_type"] != "iso" and x["type"] != "udev" and int(x["physical_size"]) > 0]
    same = [srs[k]["name_label"] for k in use]
    place = {k: srs[k]["name_label"] + (f" ({', '.join(seen[k]) or srs[k]['uuid'][:8]})" if same.count(srs[k]["name_label"]) > 1 else "") for k in use}
    l = []
    for v in vms.values():
        if not _real(v):
            continue
        disks = [vdis[b["VDI"]] for b in sorted((vbds[b] for b in v["VBDs"] if b in vbds), key=lambda b: (not b["bootable"], b["userdevice"])) if b["type"] == "Disk" and b["VDI"] in vdis]
        at = hosts.get(v["resident_on"]) if v["power_state"] in ("Running", "Paused") else None
        l.append(dict(name=v["name_label"], ds=next((place[d["SR"]] for d in disks if d["SR"] in place), ""), folder=v["uuid"], path=v["uuid"], uid=v["uuid"], node=at["name_label"] if at else None, state=STATE.get(v["power_state"], "unknown"),
                      ram_mb=int(v["memory_dynamic_max"]) // 2**20, cpus=int(v["VCPUs_at_startup"]), so="", separate_memory=False, networks=[nets[vifs[n]["network"]]["name_label"] for n in v["VIFs"] if n in vifs and vifs[n]["network"] in nets], disks=len(disks), ha=_ha(pool, v)))
    vlan = {}
    for p in pifs.values():
        vlan[p["network"]] = max(vlan.get(p["network"], 0), int(p["VLAN"]))
    return dict(version=f"{soft.get('product_brand', 'XenServer')} {soft.get('product_version_text_short') or soft.get('product_version', '')}".strip(),
                machines=[dict(name=x["name_label"], cpu=x["cpu_info"].get("modelname", "").strip(), cores_per_socket=int(x["cpu_info"].get("cpu_count") or 0), signature=None, ram_mb=int(hm.get(x["metrics"], {}).get("memory_total") or 0) // 2**20, is_powered_on=bool(hm.get(x["metrics"], {}).get("live"))) for x in hosts.values()],
                datastores=[dict(name=place[k], uuid=srs[k]["uuid"], type=srs[k]["type"], node=None if len(seen[k]) != 1 else seen[k][0], free_space=max(0, int(srs[k]["physical_size"]) - int(srs[k]["physical_utilisation"])), total=int(srs[k]["physical_size"])) for k in use],
                networks=[dict(name=x["name_label"], vlan=max(0, vlan.get(k, 0)), switch=x["bridge"]) for k, x in nets.items() if x.get("other_config", {}).get("is_host_internal_management_network") != "true"], vms=l)


def _get(s, kind, ref):
    """A record, or nothing if it is an empty reference or has just gone."""
    if not ref or ref == NULL:
        return None
    try:
        return s.call(kind + ".get_record", ref)
    except _Failure as e:
        if e.code in ("HANDLE_INVALID", "UUID_INVALID"):
            return None
        raise


def _find(s, path):
    try:
        ref = s.call("VM.get_by_uuid", path)
    except _Failure as e:
        if e.code in ("UUID_INVALID", "HANDLE_INVALID"):
            raise NotPossible("That VM is no longer on the server. Press \"Refresh\".")
        raise
    v = s.call("VM.get_record", ref)
    if not _real(v):
        raise NotPossible("That is not a VM that can be managed.")
    return ref, v


def read(conn, secret, path):
    with session(conn, secret) as s:
        ref, v = _find(s, path)
        pool, at, g = next(iter(_all(s, "pool").values())), _get(s, "host", v["resident_on"]), _get(s, "VM_guest_metrics", v["guest_metrics"]) or {}
        disks, cd, nics = [], None, []
        for b in sorted(filter(None, (_get(s, "VBD", b) for b in v["VBDs"])), key=lambda b: (len(b["userdevice"]), b["userdevice"])):
            d = _get(s, "VDI", b["VDI"])
            if b["type"] == "CD":
                cd = cd or dict(key=b["userdevice"], iso=d["name_label"] if d else "")
            elif d:
                r = _get(s, "SR", d["SR"])
                disks.append(dict(key=b["device"] or b["userdevice"], file=f"{d['name_label'] or d['uuid']} ({r['name_label'] if r else '?'})", path=d["uuid"], bytes=int(d["virtual_size"]), rdm=bool(r) and r["type"] == "udev", cd=False, set=True))
        for n in sorted(filter(None, (_get(s, "VIF", n) for n in v["VIFs"])), key=lambda n: int(n["device"])):
            r = _get(s, "network", n["network"])
            nics.append(dict(key=f"eth{n['device']}", network=r["name_label"] if r else "", vlan=0, model="paravirtual", mac=n["MAC"]))
        snaps = {k: x for k in v["snapshots"] if (x := _get(s, "VM", k))}
    l = []

    def walk(parent, n):
        for k, x in sorted(((k, x) for k, x in snaps.items() if (x["parent"] if x["parent"] in snaps else None) == parent), key=lambda y: str(y[1]["snapshot_time"])):
            l.append(dict(id=x["uuid"], name=x["name_label"], description=x["name_description"].strip(), when_text=_seconds(x["snapshot_time"]), memory=x["power_state"] == "Suspended", level=n, parent=snaps[parent]["uuid"] if parent else None, current=v["parent"] == k))
            walk(k, n + 1)
    walk(None, 0)
    boot = (v.get("HVM_boot_params") or {}).get("firmware", "bios")
    return dict(id=v["uuid"], uid=v["uuid"], path=v["uuid"], node=at["name_label"] if at else None, name=v["name_label"], state=STATE.get(v["power_state"], "unknown") if not v["current_operations"] else "unknown", cpus=int(v["VCPUs_at_startup"]), ram_mb=int(v["memory_dynamic_max"]) // 2**20,
                so=(g.get("os_version") or {}).get("name", "").split("|")[0], firmware="efi" if boot == "uefi" else "bios", tools=bool(g.get("PV_drivers_detected")), ip=sorted({i for k, i in (g.get("networks") or {}).items() if k.endswith("/ip") or "/ipv4/" in k}), disks=disks, nics=nics, cd=cd, snapshots=l,
                locked=", ".join(sorted(set(v["current_operations"].values()))), _raw=v["power_state"], _ha=_ha(pool, v), _snaps={x["uuid"]: k for k, x in snaps.items()})


def order(e, op, d):
    s = d.get("snapshot") or {}
    if e["locked"]:
        raise NotPossible(f"The server is doing something else with this VM ({e['locked']}). Wait for it to finish.")
    m, text, xe = {
        "vm_power_on": {"Halted": ("start", "Start it", "vm-start"), "Paused": ("unpause", "Resume it", "vm-unpause")}.get(e["_raw"], ("resume", "Resume it, with the memory it kept", "vm-resume")),
        "vm_shutdown": ("clean_shutdown", "Ask the system to shut down", "vm-shutdown"), "vm_reboot": ("clean_reboot", "Ask the system to restart", "vm-reboot"), "vm_suspend": ("suspend", "Save its memory to the storage and stop it", "vm-suspend"),
        "vm_power_off": ("hard_shutdown", "Cut its power", "vm-shutdown force=true"), "vm_reset": ("hard_reboot", "Reset it", "vm-reboot force=true"),
        "snap_create": ("checkpoint", f"Create {d.get('name')} with the memory", "vm-checkpoint") if d.get("memory") else ("snapshot", f"Create {d.get('name')}", "vm-snapshot"),
        "snap_revert": ("revert", "Go back to that moment", "snapshot-revert"), "snap_delete": ("destroy", "Delete it with its disks", "snapshot-uninstall force=true")}[op]
    o = dict(do=m, uid=e["uid"])
    show = f"xe {xe} " + (f"snapshot-uuid={s['id']}" if s else f"uuid={e['uid']}")
    if op == "snap_create":
        o |= dict(name=d["name"], description=d["description"])
        show = f"xe {xe} uuid={e['uid']} new-name-label=\"{d['name']}\""
    if s:
        o["snapshot"] = s["id"]
    return text, o, show


def remarks(e, op, d):
    if op == "vm_suspend":
        yield "It stops serving until you resume it. Its memory is saved to the storage, which needs that much free space."
    if op == "snap_create" and d["memory"]:
        yield "The VM stops for a moment while its memory is saved, and it needs the guest tools."
    if op == "snap_revert":
        yield "It will come back suspended, with the memory it had: resume it to go on from that moment." if d["snapshot"]["memory"] else "It will come back powered off, because that snapshot did not save the memory."
    if e["_ha"] and op in ("vm_shutdown", "vm_power_off", "vm_suspend", "snap_revert"):
        yield "It is protected by the high availability of its pool. If that starts it again, change its protection there."


def perform(conn, secret, o, limit):
    with session(conn, secret) as s:
        ref, v = _find(s, o["uid"])
        if not o.get("snapshot"):
            s.do(limit, "VM." + o["do"], ref, *{"start": (False, False), "resume": (False, False), "snapshot": (o.get("name"),), "checkpoint": (o.get("name"),)}.get(o["do"], ()))
            if o.get("description"):
                try:       # the server answers with the task, not with the snapshot: it is the one with that name
                    for k in s.call("VM.get_record", ref)["snapshots"]:
                        if (x := _get(s, "VM", k)) and x["name_label"] == o["name"] and not x["name_description"]:
                            s.call("VM.set_name_description", k, o["description"])
                except ConnectionFailure:
                    return "The snapshot was taken, but its description could not be saved."
            return ""
        snap = next((k for k in v["snapshots"] if (x := _get(s, "VM", k)) and x["uuid"] == o["snapshot"]), None)
        if not snap:
            raise NotPossible("That snapshot no longer exists.")
        if o["do"] == "revert":
            s.do(limit, "VM.revert", snap)
            return ""
        x, disks = s.call("VM.get_record", snap), []
        if not x["is_a_snapshot"]:       # never the VM itself
            raise NotPossible("That is not a snapshot.")
        for b in filter(None, (_get(s, "VBD", b) for b in x["VBDs"])):
            z = _get(s, "VDI", b["VDI"])
            if b["type"] == "Disk" and z and z["is_a_snapshot"] and len(z["VBDs"]) == 1:      # only the copies that belong to this snapshot
                disks.append(b["VDI"])
        if _get(s, "VDI", x["suspend_VDI"]):
            disks.append(x["suspend_VDI"])
        s.do(limit, "VM.destroy", snap)
        left = 0
        for z in disks:
            try:
                s.do(limit, "VDI.destroy", z)
            except ConnectionFailure:
                left += 1
        return f"The snapshot was deleted, but {left} of its disks could not be. They are in its storage." if left else ""
