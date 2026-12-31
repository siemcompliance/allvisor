"""XCP-ng and XenServer through their own API (XAPI), over HTTPS with the certificate pinned by its fingerprint.

The panel talks to the master of the pool, which knows all its machines: one connection shows the whole pool.
"""
import calendar
import http.client
import re
import time
import xmlrpc.client
from contextlib import contextmanager
from xml.parsers.expat import ExpatError

from ..config import APP_NAME
from ..esxi_config import NotPossible
from ..proxmox import NoAnswer, _open
from ..ssh import ConnectionFailure
from . import lans, machines, places

NAME, PORT, TRANSPORT, NODES = "XCP-ng or XenServer", 443, "tls", True
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete", *machines.OPS, *lans.OPS, *places.OPS)
LIVE, VLAN = {"nic_add", "nic_network", "disk_add", "cd_set"}, False
VM_NAME, VM_NAME_HELP = r"[^\x00-\x1f\"\\]{1,79}", "The name has between 1 and 79 characters, without quotes or backslashes."
SYSTEMS = machines.LINUX_WINDOWS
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
    "VM_LACKS_FEATURE_MIGRATE": "The system inside does not support being moved while it runs. Its guest tools are missing or too old.",
    "VM_REQUIRES_SR": "It uses a storage that is not seen from there.",
    "VM_REQUIRES_NETWORK": "It uses a network that is not there.",
    "VM_INCOMPATIBLE_WITH_THIS_HOST": "The processor of that machine lacks something that the VM is using.",
    "VM_HVM_REQUIRED": "The hardware virtualization of its processor is off. Turn it on in its BIOS.",
    "HOST_DISABLED": "That machine does not take VMs now: it is in maintenance, or still starting.",
    "SR_HAS_NO_PBDS": "No machine has that storage connected right now.",
    "HOST_OFFLINE": "That machine is off or does not respond.",
    "HA_OPERATION_WOULD_BREAK_FAILOVER_PLAN": "The pool does not have enough free memory to guarantee it if a machine fails.",
    "HA_CONSTRAINT_VIOLATION_SR_NOT_SHARED": "Its disks are in a storage of only one machine, so no other one could start it.",
    "HA_CONSTRAINT_VIOLATION_NETWORK_NOT_SHARED": "One of its networks is only on one machine, so no other one could start it.",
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
        """An operation that takes a while: the server does it as a task, and it is followed until it ends. -> what it created, if it did"""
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
        m = re.search(r"OpaqueRef:[0-9A-Za-z-]+", str(r.get("result", "")))
        return m[0] if m else ""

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


def _places(srs, pbds, hosts):
    """The storages for disks, with a name that tells apart the ones that are called the same. -> ({reference: name}, {reference: machines that see it})"""
    seen = {k: [hosts[p["host"]]["name_label"] for p in pbds.values() if p["SR"] == k and p["currently_attached"] and p["host"] in hosts] for k in srs}
    use = [k for k, x in srs.items() if x["content_type"] != "iso" and x["type"] != "udev" and int(x["physical_size"]) > 0]
    same = [srs[k]["name_label"] for k in use]
    return {k: srs[k]["name_label"] + (f" ({', '.join(seen[k]) or srs[k]['uuid'][:8]})" if same.count(srs[k]["name_label"]) > 1 else "") for k in use}, seen


def inventory(conn, secret):
    with session(conn, secret) as s:
        pool = next(iter(_all(s, "pool").values()))
        hosts, hm, vms, srs, pbds, nets, pifs, vifs, vbds, vdis = (_all(s, k) for k in ("host", "host_metrics", "VM", "SR", "PBD", "network", "PIF", "VIF", "VBD", "VDI"))
    first = hosts.get(pool["master"]) or next(iter(hosts.values()))
    soft = first["software_version"]
    place, seen = _places(srs, pbds, hosts)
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
                datastores=[dict(name=place[k], uuid=srs[k]["uuid"], type=srs[k]["type"], node=None if len(seen[k]) != 1 else seen[k][0], free_space=max(0, int(srs[k]["physical_size"]) - int(srs[k]["physical_utilisation"])), total=int(srs[k]["physical_size"])) for k in place],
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


def _drive(b):
    """Its name inside the VM. The server only fills it in once the VM has been started: it comes from the position."""
    n = b["userdevice"]
    return b["device"] or (f"xvd{chr(97 + int(n))}" if n.isdecimal() and int(n) < 26 else n)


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
                disks.append(dict(key=_drive(b), file=f"{d['name_label'] or d['uuid']} ({r['name_label'] if r else '?'})", path=d["uuid"], _vbd=b["uuid"], bytes=int(d["virtual_size"]), rdm=bool(r) and r["type"] == "udev", cd=False, set=True))
        for n in sorted(filter(None, (_get(s, "VIF", n) for n in v["VIFs"])), key=lambda n: int(n["device"])):
            r = _get(s, "network", n["network"])
            nics.append(dict(key=f"eth{n['device']}", _uuid=n["uuid"], network=r["name_label"] if r else "", vlan=0, model="paravirtual", mac=n["MAC"]))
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
                locked=", ".join(sorted(set(v["current_operations"].values()))), _raw=v["power_state"], _ha=_ha(pool, v), _blocked="destroy" in v.get("blocked_operations", {}), _snaps={x["uuid"]: k for k, x in snaps.items()})


# ---------- creating and changing VMs ----------
TEMPLATES = {"win11": ("Windows 11", "Windows Server 2022 (64-bit)", "Windows Server 2025 (64-bit)"), "win10": ("Windows 10 (64-bit)", "Windows Server 2019 (64-bit)", "Windows Server 2016 (64-bit)")}
GENERIC = "Other install media"


def options(conn, secret, node=""):
    with session(conn, secret) as s:
        hosts, hm, srs, pbds, nets, vdis, vms = (_all(s, k) for k in ("host", "host_metrics", "SR", "PBD", "network", "VDI", "VM"))
        place, _ = _places(srs, pbds, hosts)
        names = [x["name_label"] for x in nets.values()]
        return dict(nodes=[], node="", networks=[dict(name=x["name_label"] if names.count(x["name_label"]) == 1 else f"{x['name_label']} ({x['bridge']})", uuid=x["uuid"]) for x in nets.values() if x.get("other_config", {}).get("is_host_internal_management_network") != "true"],
                    storages=[dict(name=n, type=srs[k]["type"], free_space=max(0, int(srs[k]["physical_size"]) - int(srs[k]["physical_utilisation"])), total=int(srs[k]["physical_size"]), uuid=srs[k]["uuid"]) for k, n in place.items()],
                    isos=sorted((dict(id=x["uuid"], name=x["name_label"]) for x in vdis.values() if x["SR"] in srs and srs[x["SR"]]["content_type"] == "iso" and srs[x["SR"]]["type"] != "udev" and not x.get("missing")), key=lambda x: x["name"]),
                    threads=max((int(x["cpu_info"].get("cpu_count") or 0) for x in hosts.values()), default=0), ram_mb=max((int(hm.get(x["metrics"], {}).get("memory_total") or 0) // 2**20 for x in hosts.values()), default=0),
                    templates={x["name_label"]: x["uuid"] for x in vms.values() if x["is_a_template"] and not x["is_a_snapshot"]})


def _configure(e, op, d, o):
    u, n, live = e["uid"] if e else "", d.get("network"), bool(e) and e["state"] == "powered_on"
    if op == "vm_create":
        t = next((t for t in (*TEMPLATES.get(d["so"], ()), GENERIC) if t in o["templates"]), None)
        if not t:
            raise NotPossible(f"The template \"{GENERIC}\", which comes with every XCP-ng and XenServer, is not on this server. Without it VMs cannot be created.")
        return f"Create it from \"{t}\", with a {d['disk_gb']} GB disk on {d['storage']['name']}", dict(do="create", template=o["templates"][t], name=d["name"], cpus=d["cpus"], ram_mb=d["ram_mb"], efi=d["efi"], tpm=d["so"] == "win11", windows=d["so"].startswith("win"), gb=d["disk_gb"], sr=d["storage"]["uuid"], network=n["uuid"] if n else "", iso=d["iso"]["id"] if d["iso"] else ""), \
            f"xe vm-install template=\"{t}\" new-name-label=\"{d['name']}\" sr-uuid={d['storage']['uuid']}"
    if op == "vm_edit":
        return "Save the configuration", dict(do="edit", **d), f"xe vm-param-set uuid={u} " + " ".join(f"{a}={d[k]}{b}" for k, a, b in (("name", "name-label", ""), ("cpus", "VCPUs-max", ""), ("ram_mb", "memory-static-max", "MiB")) if k in d)
    if op == "nic_add":
        return f"Add it, on {n['name']}", dict(do="nic_add", network=n["uuid"], live=live), f"xe vif-create vm-uuid={u} network-uuid={n['uuid']} device=…"
    if op == "nic_network":
        return f"Move {d['nic']['key']} to {n['name']}", dict(do="nic_network", device=d["nic"]["key"][3:], network=n["uuid"]), f"xe vif-move uuid={d['nic']['_uuid']} network-uuid={n['uuid']}"
    if op == "nic_remove":
        return f"Remove {d['nic']['key']}" + (f", which is on {d['nic']['network']}" if d["nic"]["network"] else ""), dict(do="nic_remove", device=d["nic"]["key"][3:]), f"xe vif-destroy uuid={d['nic']['_uuid']}"
    if op == "disk_add":
        return f"Create it, {d['disk_gb']} GB, on {d['storage']['name']}", dict(do="disk_add", sr=d["storage"]["uuid"], gb=d["disk_gb"], live=live), f"xe vm-disk-add uuid={u} sr-uuid={d['storage']['uuid']} disk-size={d['disk_gb']}GiB device=…"
    if op == "disk_expand":
        return f"Expand {d['disk']['key']}", dict(do="disk_expand", vdi=d["disk"]["path"], gb=d["disk_gb"]), f"xe vdi-resize uuid={d['disk']['path']} disk-size={d['disk_gb']}GiB"
    if op == "disk_remove":
        return f"Disconnect {d['disk']['key']}", dict(do="disk_remove", vdi=d["disk"]["path"]), f"xe vbd-destroy uuid={d['disk']['_vbd']}"
    if op == "cd_set":
        return f"Connect {d['iso']['name']}" if d["iso"] else "Leave the CD empty", dict(do="cd_set", iso=d["iso"]["id"] if d["iso"] else ""), f"xe vm-cd-insert uuid={u} cd-name=\"{d['iso']['name']}\"" if d["iso"] else f"xe vm-cd-eject uuid={u}"
    if e["_blocked"]:
        raise NotPossible("The VM is protected against deletion on its server. Remove the protection there if you really want to delete it.")
    return "Delete the VM, its snapshots and its disks", dict(do="delete"), f"xe vm-uninstall uuid={u}"


def _by(s, kind, uuid, what):
    try:
        return s.call(kind + ".get_by_uuid", uuid)
    except _Failure as e:
        if e.code in ("UUID_INVALID", "HANDLE_INVALID"):
            raise NotPossible(f"That {what} is no longer on the server.")
        raise


def _set(s, method, *a):
    return s.call(method, *a, order=True)


def _new_disk(s, limit, name, sr, gb):
    return s.do(limit, "VDI.create", dict(name_label=name, name_description="", SR=_by(s, "SR", sr, "storage"), virtual_size=str(gb * 2**30), type="user", sharable=False, read_only=False, other_config={}, xenstore_data={}, sm_config={}, tags=[]))


def _connect(s, vm, vdi, device, kind="Disk", boot=False):
    return _set(s, "VBD.create", dict(VM=vm, VDI=vdi, userdevice=device, bootable=boot, mode="RO" if kind == "CD" else "RW", type=kind, unpluggable=True, empty=vdi == NULL, other_config={}, qos_algorithm_type="", qos_algorithm_params={}))


def _new_nic(s, vm, network, device):
    return _set(s, "VIF.create", dict(VM=vm, network=_by(s, "network", network, "network"), device=device, MAC="", MTU="1500", other_config={}, qos_algorithm_type="", qos_algorithm_params={}))


def _resources(s, ref, v, cpus=None, ram_mb=None):
    if cpus:
        for m in ("VCPUs_max", "VCPUs_at_startup") if cpus >= int(v["VCPUs_max"]) else ("VCPUs_at_startup", "VCPUs_max"):       # the first can never be the smaller one
            _set(s, "VM.set_" + m, ref, str(cpus))
        k = (v.get("platform") or {}).get("cores-per-socket")
        if k and cpus % int(k):
            _set(s, "VM.remove_from_platform", ref, "cores-per-socket")
            _set(s, "VM.add_to_platform", ref, "cores-per-socket", str(cpus))
    if ram_mb:
        m = str(ram_mb * 2**20)
        _set(s, "VM.set_memory_limits", ref, str(min(int(v["memory_static_min"]), int(m))), m, m, m)


def _create(s, o, limit):
    ref, vdi = None, None
    try:
        ref = s.do(limit, "VM.clone", _by(s, "VM", o["template"], "template"), o["name"])
        v = s.call("VM.get_record", ref)
        _set(s, "VM.remove_from_other_config", ref, "disks")       # its own disk goes where the person says
        s.do(limit, "VM.provision", ref)
        _set(s, "VM.set_name_description", ref, "")
        _resources(s, ref, v, o["cpus"], o["ram_mb"])
        _set(s, "VM.set_HVM_boot_policy", ref, "BIOS order")
        _set(s, "VM.set_HVM_boot_params", ref, {**{k: x for k, x in (v.get("HVM_boot_params") or {}).items() if k not in ("order", "firmware")}, "order": "cdn", "firmware": "uefi" if o["efi"] else "bios"})
        p = {k: x for k, x in (v.get("platform") or {}).items() if k not in ("device-model", "cores-per-socket", "secureboot")}
        _set(s, "VM.set_platform", ref, {**p, "device-model": "qemu-upstream-" + ("uefi" if o["efi"] else "compat"), **({"cores-per-socket": str(o["cpus"])} if o["windows"] else {}), **({"secureboot": "false"} if o["efi"] else {})})
        if o["tpm"]:
            try:
                _set(s, "VTPM.create", ref, False)
            except _Failure as e:
                raise ConnectionFailure(f"Windows 11 and Server 2025 need a TPM, and this server did not make one: it exists from XCP-ng 8.3 and XenServer 8 on. ({e})")
        vdi = _new_disk(s, limit, f"{o['name']} 0", o["sr"], o["gb"])
        _connect(s, ref, vdi, "0", boot=True)
        _connect(s, ref, _by(s, "VDI", o["iso"], "ISO image") if o["iso"] else NULL, "3", "CD", True)
        if o["network"]:
            _new_nic(s, ref, o["network"], "0")
    except NoAnswer:
        raise
    except (ConnectionFailure, NotPossible) as e:       # nothing is left halfway
        left = []
        for m, r in (("VM.destroy", ref), ("VDI.destroy", vdi)):
            try:
                if r:
                    s.do(limit, m, r)
            except ConnectionFailure as x:
                left.append(str(x))
        raise ConnectionFailure(f"{e}" + (f" What had been created could not be removed: {' '.join(left)} Look for \"{o['name']}\" on the server." if left else ""))
    return ""


def _drives(s, v):
    """-> [(reference, record, record of what is in it)]"""
    return [(b, x, _get(s, "VDI", x["VDI"])) for b in v["VBDs"] if (x := _get(s, "VBD", b))]


def _own(s, v, snapshot=False):
    """The disks that go away with a VM, or with a snapshot. -> (references, names of those that somebody else uses)"""
    mine, left = [], []
    for b, x, z in _drives(s, v):
        if x["type"] == "Disk" and z:
            r = _get(s, "SR", z["SR"])
            if len(z["VBDs"]) == 1 and not z.get("sharable") and not (r and r["type"] == "udev") and (z["is_a_snapshot"] or not snapshot):
                mine.append(x["VDI"])
            else:
                left.append(z["name_label"] or z["uuid"])
    if _get(s, "VDI", v["suspend_VDI"]):
        mine.append(v["suspend_VDI"])
    return mine, left


def _destroy(s, limit, ref, disks):
    """-> how many disks could not be deleted"""
    s.do(limit, "VM.destroy", ref)
    left = 0
    for z in disks:
        try:
            s.do(limit, "VDI.destroy", z)
        except ConnectionFailure:
            left += 1
    return left


def deleting(conn, secret, e):
    with session(conn, secret) as s:
        left = _own(s, _find(s, e["uid"])[1])[1]
    return [f"These disks are shared or physical, so they are not deleted: {', '.join(left)}."] if left else []


def _nic(s, v, device):
    r = next((n for n in v["VIFs"] if (x := _get(s, "VIF", n)) and x["device"] == device), None)
    if not r:
        raise NotPossible("That network adapter no longer exists.")
    return r


def _change(s, o, limit):
    ref, v = _find(s, o["uid"])
    if STATE.get(v["power_state"]) != o["state"] or v["current_operations"]:
        raise NotPossible("The VM was powered on or off in the meantime. Nothing was done: prepare the change again.")
    do = o["do"]
    if do == "edit":
        if "name" in o:
            _set(s, "VM.set_name_label", ref, o["name"])
        _resources(s, ref, v, o.get("cpus"), o.get("ram_mb"))
    elif do == "nic_add":
        free = s.call("VM.get_allowed_VIF_devices", ref)
        if not free:
            raise NotPossible("There is no room for more adapters in the VM.")
        n = _new_nic(s, ref, o["network"], min(free, key=int))
        if o["live"]:
            try:
                s.do(limit, "VIF.plug", n)
            except _Failure as e:
                return f"It was added, but the system inside will not see it until the VM is powered off and on: {e}"
    elif do == "nic_network":
        s.do(limit, "VIF.move", _nic(s, v, o["device"]), _by(s, "network", o["network"], "network"))
    elif do == "nic_remove":
        _set(s, "VIF.destroy", _nic(s, v, o["device"]))
    elif do == "disk_add":
        free = [x for x in s.call("VM.get_allowed_VBD_devices", ref) if x != "3"]       # that is the place of the CD
        if not free:
            raise NotPossible("There is no room for more disks in the VM.")
        n = min(free, key=int)
        z = _new_disk(s, limit, f"{v['name_label']} {n}", o["sr"], o["gb"])
        try:
            b = _connect(s, ref, z, n)
        except _Failure:
            s.do(limit, "VDI.destroy", z)
            raise
        if o["live"]:
            try:
                s.do(limit, "VBD.plug", b)
            except _Failure as e:
                return f"It was added, but the system inside will not see it until the VM is powered off and on: {e}"
    elif do in ("disk_expand", "disk_remove"):
        b = next(((b, x, z) for b, x, z in _drives(s, v) if z and z["uuid"] == o["vdi"] and x["type"] == "Disk"), None)
        if not b:
            raise NotPossible("That disk no longer exists.")
        if do == "disk_remove":
            _set(s, "VBD.destroy", b[0])
        else:
            s.do(limit, "VDI.resize", b[1]["VDI"], str(o["gb"] * 2**30))
    elif do == "cd_set":
        cd, iso = next(((b, z) for b, x, z in _drives(s, v) if x["type"] == "CD"), None), _by(s, "VDI", o["iso"], "ISO image") if o["iso"] else None
        if not cd:
            free = s.call("VM.get_allowed_VBD_devices", ref)
            if o["state"] == "powered_on" or not free:
                raise NotPossible("The VM has no CD drive, and it can only be added with the VM powered off.")
            _connect(s, ref, iso or NULL, "3" if "3" in free else min(free, key=int), "CD", True)
            return ""
        if cd[1]:
            s.do(limit, "VBD.eject", cd[0])
        if iso:
            s.do(limit, "VBD.insert", cd[0], iso)
    elif do == "delete":
        if "destroy" in v.get("blocked_operations", {}):
            raise NotPossible("The VM is protected against deletion on its server.")
        disks, left = _own(s, v)[0], 0
        for k in v["snapshots"]:
            if (x := _get(s, "VM", k)) and x["is_a_snapshot"]:
                left += _destroy(s, limit, k, _own(s, x, True)[0])
        left += _destroy(s, limit, ref, disks)
        return f"The VM was deleted, but {left} of its disks could not be. They are in its storage." if left else ""
    return ""


# ---------- networks ----------
def networks(conn, secret):
    with session(conn, secret) as s:
        nets, pifs, hosts, bonds = (_all(s, k) for k in ("network", "PIF", "host", "Bond"))
    slaves, on, l = {p for b in bonds.values() for p in b["slaves"]}, [], []
    for k, n in nets.items():
        if n.get("other_config", {}).get("is_host_internal_management_network") == "true":
            continue
        mine = [p for p in pifs.values() if p["network"] == k]
        real = [p for p in mine if p["physical"] or p["bond_master_of"]]
        if real and not all(r in slaves for r, p in pifs.items() if p["network"] == k):
            on.append(dict(id=n["uuid"], name=f"The {'bond' if any(p['bond_master_of'] for p in real) else 'NIC'} of {n['name_label']} ({', '.join(sorted({p['device'] for p in real}))})", vlan=True, least=1))
        keep = "it is the network of a NIC of the servers" if real else "the servers themselves have an IP on it" if any(p["management"] or p["ip_configuration_mode"] != "None" for p in mine) else "it is not a VLAN, and it was made with another tool" if any(p["VLAN_master_of"] in ("", NULL) for p in mine) else ""
        vlan = max([int(p["VLAN"]) for p in mine] + [0])
        l.append(dict(id=n["uuid"], name=n["name_label"], vlan=vlan, on=", ".join(sorted({p["device"] for p in mine})) or "Only between the VMs", keep=keep))
    return dict(on=sorted(on, key=lambda x: x["name"]) + [dict(id="only", name="Only between the VMs of the same server")], networks=l, name=(r"[^\x00-\x1f\"\\]{1,79}", "The name has between 1 and 79 characters, without quotes or backslashes."))


def network_order(op, d):
    if op == "net_delete":
        return "Delete it from every server of the pool", dict(uid=d["network"]["id"]), f"xe network-destroy uuid={d['network']['id']}", []
    k = d["on"]["id"]
    return ("Create it" if k == "only" else f"Create it on every server of the pool: VLAN {d['vlan']}, {d['on']['name'][0].lower()}{d['on']['name'][1:]}"), dict(name=d["name"], over="" if k == "only" else k, vlan=d["vlan"]), f"xe network-create name-label=\"{d['name']}\"" + ("" if k == "only" else f" ; xe pool-vlan-create vlan={d['vlan']} …"), []


def network_perform(conn, secret, o, limit):
    with session(conn, secret) as s:
        if o["lan"] == "net_delete":
            ref = _by(s, "network", o["uid"], "network")
            n = s.call("network.get_record", ref)
            if n["VIFs"] and any(_get(s, "VIF", v) for v in n["VIFs"]):
                raise NotPossible("There are VMs, templates or snapshots that use it. Move them to another network first.")
            for p in n["PIFs"]:
                if x := _get(s, "PIF", p):
                    if x["physical"] or x["management"] or x["ip_configuration_mode"] != "None" or x["VLAN_master_of"] in ("", NULL):
                        raise NotPossible("The servers themselves use that network.")
                    s.do(limit, "VLAN.destroy", x["VLAN_master_of"])
            s.do(limit, "network.destroy", ref)
            return ""
        over = None
        if o["over"]:
            n = s.call("network.get_record", _by(s, "network", o["over"], "network"))
            over = next((p for p in n["PIFs"] if (x := _get(s, "PIF", p)) and (x["physical"] or x["bond_master_of"])), None)
            if not over:
                raise NotPossible("That network no longer has a NIC.")
        ref = s.call("network.create", dict(name_label=o["name"], name_description="", MTU="1500", other_config={}, bridge="", managed=True, tags=[]), order=True)
        if over:
            try:
                s.do(limit, "pool.create_VLAN_from_PIF", over, ref, str(o["vlan"]))
            except NoAnswer:
                raise
            except ConnectionFailure as e:
                try:
                    s.do(limit, "network.destroy", ref)
                except ConnectionFailure as x:
                    raise ConnectionFailure(f"{e} The network that had been created could not be removed: {x}")
                raise
    return ""


# ---------- moving it, and high availability ----------
MOVES = ("powered_on",)


def moves(conn, secret, e, others):
    with session(conn, secret) as s:
        ref, v = _find(s, e["path"])
        hosts, hm, srs, pbds, vdis = (_all(s, k) for k in ("host", "host_metrics", "SR", "PBD", "VDI"))
        vbds = [b for b in (_get(s, "VBD", b) for b in v["VBDs"]) if b and b["VDI"] in vdis]
        mine, cds = {vdis[b["VDI"]]["SR"] for b in vbds if b["type"] == "Disk"}, {vdis[b["VDI"]]["SR"] for b in vbds if b["type"] == "CD"}
        place, _ = _places(srs, pbds, hosts)
        l = []
        for k, x in sorted(hosts.items(), key=lambda y: y[1]["name_label"]):
            if k == v["resident_on"]:
                continue
            h = dict(id=x["uuid"], name=x["name_label"], why="", storages=None)
            l.append(h)
            sees = {p["SR"] for p in pbds.values() if p["host"] == k and p["currently_attached"]}
            if not hm.get(x["metrics"], {}).get("live") or not x["enabled"]:
                h["why"] = WORDS["HOST_DISABLED" if hm.get(x["metrics"], {}).get("live") else "HOST_OFFLINE"]
            elif cds - sees:
                h["why"] = "The ISO in its CD is not seen from there. Eject it first."
            elif mine - sees:
                h["storages"] = [dict(id=srs[r]["uuid"], name=n, free_space=max(0, int(srs[r]["physical_size"]) - int(srs[r]["physical_utilisation"]))) for r, n in place.items() if r in sees]
                if not h["storages"]:
                    h["why"] = "It has no storage for its disks."
            else:
                try:
                    s.call("VM.assert_can_boot_here", ref, k)
                except _Failure as x:
                    h["why"] = str(x)
    return dict(hosts=l, note="" if l else "This server is on its own. To move VMs between XCP-ng or XenServer servers, join them in a pool.")


def move_order(conn, e, to, storage, way):
    show = f"xe vm-migrate uuid={e['uid']} host-uuid={to['id']} live=true"
    return "Move it" + (f", and take its disks to {storage['name']}" if storage else ""), dict(uid=e["uid"], host=to["id"], sr=storage["id"] if storage else ""), show + (f" destination-sr-uuid={storage['id']}" if storage else ""), []


PRIORITY = [("restart", "Start it on another machine"), ("best-effort", "Start it on another one if there is room"), ("", "Leave it stopped")]


def ha(conn, secret, e):
    with session(conn, secret) as s:
        _, v = _find(s, e["path"])
        pool = next(iter(_all(s, "pool").values()))
    return dict(value=v.get("ha_restart_priority", ""), choices=PRIORITY, on=bool(pool.get("ha_enabled")), note="" if pool.get("ha_enabled") else "High availability is off in this pool, so this has no effect yet. It is turned on once, with a shared storage: xe pool-ha-enable heartbeat-sr-uuids=…")


def ha_order(e, value, h):
    return "Save it in the pool", dict(uid=e["uid"], priority=value), f"xe vm-param-set uuid={e['uid']} ha-restart-priority={value}", ["If a machine fails, the pool waits until it is sure that it is off, and only then starts its VMs on another one."] if value else []


def place_perform(conn, secret, o, limit, others):
    with session(conn, secret) as s:
        ref, v = _find(s, o["uid"])
        if o["place"] == "vm_ha":
            _set(s, "VM.set_ha_restart_priority", ref, o["priority"])
            return ""
        if v["power_state"] != "Running":
            raise NotPossible("The VM is no longer running.")
        host = _by(s, "host", o["host"], "machine")
        if not o["sr"]:
            s.do(limit, "VM.pool_migrate", ref, host, {"live": "true"})
            return ""
        h, sr = s.call("host.get_record", host), _by(s, "SR", o["sr"], "storage")
        sees = {p["SR"] for p in filter(None, (_get(s, "PBD", p) for p in h["PBDs"])) if p["currently_attached"]}
        network = next((p["network"] for p in filter(None, (_get(s, "PIF", p) for p in h["PIFs"])) if p["management"]), None)
        if not network:
            raise NotPossible("That machine does not say through which network it is managed.")
        disks = {b["VDI"]: sr for b in filter(None, (_get(s, "VBD", b) for b in v["VBDs"])) if b["type"] == "Disk" and (d := _get(s, "VDI", b["VDI"])) and d["SR"] not in sees}
        dest = s.call("host.migrate_receive", host, network, {}, order=True)
        s.do(limit, "VM.migrate_send", ref, dest, True, disks, {}, {})
    return ""


def order(e, op, d, o=None):
    if op in machines.OPS:
        text, x, show = _configure(e, op, d, o)
        return text, dict(x, uid=e["uid"] if e else "", state=e["state"] if e else ""), show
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
    if op == "vm_create":
        if d["so"].startswith("win"):
            yield "With the XenServer VM Tools installed inside, its disk and its network are faster."
        return
    if op == "disk_remove":
        yield f"The data is not deleted: the disk stays in its storage as {d['disk']['file']}."
    if op == "vm_suspend":
        yield "It stops serving until you resume it. Its memory is saved to the storage, which needs that much free space."
    if op == "snap_create" and d["memory"]:
        yield "The VM stops for a moment while its memory is saved, and it needs the guest tools."
    if op == "snap_revert":
        yield "It will come back suspended, with the memory it had: resume it to go on from that moment." if d["snapshot"]["memory"] else "It will come back powered off, because that snapshot did not save the memory."
    if e["_ha"] and op in ("vm_delete", "vm_shutdown", "vm_power_off", "vm_suspend", "snap_revert"):
        yield "It is protected by the high availability of its pool. If that starts it again, change its protection there."


def _why_not(s, ref):
    """What each machine says when none can start a VM: the pool only answers that there is none."""
    l = []
    for h, x in _all(s, "host").items():
        try:
            s.call("VM.assert_can_boot_here", ref, h)
        except _Failure as e:
            l.append(f"{x['name_label']}: {e}")
        except ConnectionFailure:
            break
    return " ".join(l[:4])


def perform(conn, secret, o, limit):
    with session(conn, secret) as s:
        if o["do"] == "create":
            return _create(s, o, limit)
        if "state" in o:
            return _change(s, o, limit)
        ref, v = _find(s, o["uid"])
        if not o.get("snapshot"):
            try:
                s.do(limit, "VM." + o["do"], ref, *{"start": (False, False), "resume": (False, False), "snapshot": (o.get("name"),), "checkpoint": (o.get("name"),)}.get(o["do"], ()))
            except _Failure as x:
                why = _why_not(s, ref) if x.code == "NO_HOSTS_AVAILABLE" else ""
                raise ConnectionFailure(f"No machine of the pool can run it now. {why}") if why else x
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
        x = s.call("VM.get_record", snap)
        if not x["is_a_snapshot"]:       # never the VM itself
            raise NotPossible("That is not a snapshot.")
        left = _destroy(s, limit, snap, _own(s, x, True)[0])      # only the copies that belong to this snapshot
        return f"The snapshot was deleted, but {left} of its disks could not be. They are in its storage." if left else ""
