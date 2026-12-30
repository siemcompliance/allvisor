"""vCenter Server through its own API (SOAP, the one every version has), over HTTPS with the certificate pinned by its fingerprint.

One connection shows all the hosts that this vCenter manages.
"""
import calendar
import time
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from xml.sax.saxutils import escape

from ..esxi_config import NotPossible
from ..proxmox import NoAnswer
from ..ssh import ConnectionFailure
from .web import Line, Refused

NAME, PORT, TRANSPORT, NODES = "vCenter", 443, "tls", True
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete")
SNAPSHOT_MEMORY = "choice"
SNAPSHOT_NAME, SNAPSHOT_HELP = r"[^\x00-\x1f]{1,80}", "The name has between 1 and 80 characters."
USER, USER_HELP = r"[^\s\x00-\x1f][^\x00-\x1f]{0,199}", "Enter the user with its domain, for example administrator@vsphere.local."
API = "6.7"
STATE = {"poweredOn": "powered_on", "poweredOff": "powered_off", "suspended": "suspended"}
SHUTDOWN = 300      # seconds for the system inside to shut down
XSI = "{http://www.w3.org/2001/XMLSchema-instance}type"
WORDS = {
    "InvalidLogin": "It rejected the user or the password.",
    "NoPermission": "The user has no permission for this on the vCenter.",
    "ToolsUnavailable": "The system inside does not have VMware Tools running, and without them it cannot be asked.",
    "RestrictedVersion": "The license of that host does not allow it.",
    "InvalidPowerState": "The VM is no longer in the state it was in. Press \"Refresh\".",
    "TaskInProgress": "Another operation is under way with this VM.",
}


def guide(key):
    return dict(intro="Nothing has to be installed. The panel uses the same port as the vSphere Client, and one connection shows all the hosts of that vCenter.", command="",
                notes=["To only look, the role Read-only is enough. To power VMs and take snapshots, the user needs those permissions on them: the role Virtual Machine Power User has them, except going back to a snapshot in some versions.",
                       "Add each host only once: through its vCenter, or on its own as ESXi. The panel does not compare one with the other.", "The password is stored encrypted on this computer."],
                where="On the vCenter itself, run: openssl s_client -connect localhost:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256", user="administrator@vsphere.local", user_help="")


class _Failure(ConnectionFailure):
    """The server says no."""
    def __init__(self, code, text):
        self.code = code
        text = (text or "").strip()
        super().__init__(" ".join(x for x in (WORDS.get(code), text if code not in ("InvalidLogin", "NoPermission", "ToolsUnavailable") else "") if x)[:400] or f"{code}.")


def _bare(x):
    return x.tag.rpartition("}")[2]


def _t(x, path, default=""):
    """The text of what is under that path, whatever its namespace."""
    for n in path.split("."):
        x = next((y for y in x if _bare(y) == n), None) if x is not None else None
    return default if x is None else x.text or ""


def _each(x, *names):
    return [y for y in x if not names or _bare(y) in names] if x is not None else []


def _kind(x):
    return (x.get(XSI) or "").rpartition(":")[2]


def _ref(type, id, tag="_this"):
    return f'<{tag} type="{escape(type, {chr(34): "&quot;"})}">{escape(id)}</{tag}>'


class _Session:
    def __init__(self, conn, password):
        self.line, self.cookie = Line(conn), None
        try:
            try:
                c = _each(self.call("RetrieveServiceContent", _ref("ServiceInstance", "ServiceInstance")))[0]
            except (Refused, IndexError):
                raise ConnectionFailure(f"What answers at {conn['address']} is not a vCenter.")
            self.version, self.api, self.root, self.views, self.props, self.sessions = (_t(c, x) for x in ("about.fullName", "about.apiType", "rootFolder", "viewManager", "propertyCollector", "sessionManager"))
            if self.api != "VirtualCenter":
                raise ConnectionFailure(f"{conn['address']} is an ESXi host, not a vCenter. Add it as ESXi.")
            self.call("Login", _ref("SessionManager", self.sessions) + f"<userName>{escape(conn['user'])}</userName><password>{escape(password)}</password>")
        except _Failure as e:
            self.line.close()
            raise ConnectionFailure(f"Could not sign in to {conn['address']}: {e}")
        except BaseException:
            self.line.close()
            raise

    def call(self, method, body, order=False):
        """-> the answer. order: it changes something."""
        b = ('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>'
             f'<{method} xmlns="urn:vim25">{body}</{method}></soapenv:Body></soapenv:Envelope>').encode()
        s, h, b = self.line.send("POST", "/sdk", b, {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f'"urn:vim25/{API}"', **({"Cookie": self.cookie} if self.cookie else {})}, order)
        self.cookie = self.cookie or next((x.split(";")[0] for x in h.get_all("Set-Cookie", []) if x.startswith("vmware_soap_session")), None)
        try:
            if b"<!DOCTYPE" in b[:1000]:
                raise ValueError
            r = next(x for x in ET.fromstring(b) if _bare(x) == "Body")[0]
        except (ET.ParseError, ValueError, StopIteration, IndexError):
            if order and (s < 400 or s >= 500):
                raise NoAnswer(f"The server answered with an error (HTTP {s}), and it is not known whether it did it.")
            raise Refused(s, f"What answers at {self.line.conn['address']} is not a vCenter (HTTP {s}).")
        if _bare(r) == "Fault":
            d = next(iter(_each(next((x for x in r if _bare(x) == "detail"), None))), None)
            raise _Failure(_kind(d) or _bare(d).removesuffix("Fault") if d is not None else "", _t(r, "faultstring"))
        return r

    def get(self, wanted, objects):
        """wanted: {type: properties}. -> {id: {property: element}}, only with what each object has and the user can see."""
        spec = "".join(f"<propSet><type>{t}</type>{''.join(f'<pathSet>{p}</pathSet>' for p in l)}</propSet>" for t, l in wanted.items())
        r = self.call("RetrievePropertiesEx", _ref("PropertyCollector", self.props) + f"<specSet>{spec}{objects}</specSet><options/>")
        out = {}
        while True:
            a = next(iter(_each(r, "returnval")), None)
            for o in _each(a, "objects"):
                i = next(iter(_each(o, "obj")))
                out.setdefault(i.text, {"type": i.get("type")}).update({_t(p, "name"): next(iter(_each(p, "val"))) for p in _each(o, "propSet")})
            token = _t(a, "token") if a is not None else ""
            if not token:
                return out
            r = self.call("ContinueRetrievePropertiesEx", _ref("PropertyCollector", self.props) + f"<token>{escape(token)}</token>")

    def all(self, wanted):
        v = _each(self.call("CreateContainerView", _ref("ViewManager", self.views) + _ref("Folder", self.root, "container") + "".join(f"<type>{t}</type>" for t in wanted) + "<recursive>true</recursive>"))[0].text
        return self.get(wanted, f'<objectSet>{_ref("ContainerView", v, "obj")}<skip>true</skip><selectSet xsi:type="TraversalSpec"><name>v</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet></objectSet>')

    def one(self, type, id, *props, ref=None):
        try:
            return self.get({type: props}, f"<objectSet>{_ref(ref or type, id, 'obj')}</objectSet>").get(id)
        except _Failure as e:
            if e.code == "ManagedObjectNotFound":
                return None
            raise

    def do(self, limit, method, body):
        """An operation that the server does as a task: it is followed until it ends."""
        t, until, wait = _each(self.call(method, body, order=True))[0].text, time.time() + limit, .2
        while True:
            try:
                i = (self.one("Task", t, "info") or {}).get("info")
            except ConnectionFailure as e:
                raise NoAnswer(f"It was started, but it is not known how it ended: {e}")
            if i is None:
                raise NoAnswer("It was started, but the server no longer says how it ended.")
            if _t(i, "state") == "success":
                return
            if _t(i, "state") == "error":
                e = next(iter(_each(i, "error")))
                raise _Failure(_kind(next(iter(_each(e, "fault")), e)), _t(e, "localizedMessage"))
            if time.time() > until:
                raise NoAnswer("It has not finished in time. It is still among the tasks of the vCenter.")
            time.sleep(wait)
            wait = min(wait * 1.5, 3)

    def close(self):
        try:
            self.call("Logout", _ref("SessionManager", self.sessions))
        except ConnectionFailure:
            pass
        self.line.close()


@contextmanager
def session(conn, password):
    s = _Session(conn, password)
    try:
        yield s
    finally:
        s.close()


def _v(o, name, default=""):
    return default if o.get(name) is None else o[name].text or default


def _n(o, name):
    try:
        return int(_v(o, name, "0"))
    except ValueError:
        return 0


def _refs(o, name):
    return [x.text for x in _each(o.get(name))]


def inventory(conn, secret):
    with session(conn, secret) as s:
        a = s.all({"VirtualMachine": ("name", "runtime.powerState", "runtime.host", "config.instanceUuid", "config.template", "config.guestFullName", "config.hardware.numCPU", "config.hardware.memoryMB", "network", "datastore", "summary.config.numVirtualDisks", "summary.config.vmPathName"),
                   "HostSystem": ("name", "summary.hardware.cpuModel", "summary.hardware.numCpuCores", "summary.hardware.memorySize", "runtime.connectionState"),
                   "Datastore": ("name", "summary.type", "summary.capacity", "summary.freeSpace", "summary.accessible", "summary.url", "host"), "Network": ("name", "tag")})
        ports = s.all({"DistributedVirtualPortgroup": ("config.defaultPortConfig",)})
    kind = lambda *t: {k: o for k, o in a.items() if o["type"] in t and "name" in o}
    hosts, stores, nets, vms = kind("HostSystem"), kind("Datastore"), kind("Network", "DistributedVirtualPortgroup", "OpaqueNetwork"), kind("VirtualMachine")
    seen = {k: [_v(hosts[x], "name") for x in dict.fromkeys(_t(m, "key") for m in _each(o.get("host"))) if x in hosts] for k, o in stores.items()}
    same = [_v(o, "name") for o in stores.values()]
    place = {k: _v(o, "name") + (f" ({seen[k][0] if len(seen[k]) == 1 else k})" if same.count(_v(o, "name")) > 1 else "") for k, o in stores.items()}
    l = []
    for k, v in vms.items():
        if _v(v, "config.template") == "true":
            continue
        h, on = hosts.get(_v(v, "runtime.host")), _v(v, "runtime.powerState")
        there = h is not None and _v(h, "runtime.connectionState") == "connected"
        home = _v(v, "summary.config.vmPathName").partition("]")[0].lstrip("[")
        ds = [place[x] for x in _refs(v, "datastore") if x in place]
        l.append(dict(name=_v(v, "name"), ds=next((place[x] for x in _refs(v, "datastore") if x in place and _v(stores[x], "name") == home), ds[0] if ds else ""), folder=k, path=k, uid=_v(v, "config.instanceUuid"), node=_v(h, "name") if h else None,
                      state=STATE.get(on, "unknown") if there else "unknown", ram_mb=_n(v, "config.hardware.memoryMB"), cpus=_n(v, "config.hardware.numCPU"), so=_v(v, "config.guestFullName"), separate_memory=False,
                      networks=[_v(nets[x], "name") for x in _refs(v, "network") if x in nets], disks=_n(v, "summary.config.numVirtualDisks"), ha=None))
    vlan = {}
    for k, o in ports.items():
        x = next(iter(_each(o.get("config.defaultPortConfig"), "vlan")), None)
        vlan[k] = int(_t(x, "vlanId")) if x is not None and _kind(x) == "VmwareDistributedVirtualSwitchVlanIdSpec" and _t(x, "vlanId").isdigit() else 0
    uplink = {k for k, o in nets.items() if "-DVUplinks-" in _v(o, "name") or any(_t(t, "key") == "SYSTEM/DVS.UPLINKPG" for t in _each(o.get("tag")))}
    return dict(version=s.version,
                machines=[dict(name=_v(o, "name"), cpu=" ".join(_v(o, "summary.hardware.cpuModel").split()), cores_per_socket=_n(o, "summary.hardware.numCpuCores"), signature=None, ram_mb=_n(o, "summary.hardware.memorySize") // 2**20, is_powered_on=_v(o, "runtime.connectionState") == "connected") for o in hosts.values()],
                datastores=[dict(name=place[k], uuid=_v(o, "summary.url") or k, type=_v(o, "summary.type"), node=seen[k][0] if len(seen[k]) == 1 else None, free_space=_n(o, "summary.freeSpace"), total=_n(o, "summary.capacity")) for k, o in stores.items() if _v(o, "summary.accessible") == "true"],
                networks=[dict(name=_v(o, "name"), vlan=vlan.get(k, 0), switch="") for k, o in nets.items() if k not in uplink], vms=l)


def _seconds(t):
    try:
        return calendar.timegm(time.strptime(t[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None


def _find(s, path, *props):
    v = s.one("VirtualMachine", path, "name", "runtime", *props)
    if not v or "name" not in v:
        raise NotPossible("That VM is no longer on the server. Press \"Refresh\".")
    return v


def _snapshots(v):
    """-> (the list for the panel, the references by id)"""
    root, l = v.get("snapshot"), []
    now = _t(root, "currentSnapshot") if root is not None else ""

    def walk(x, parent, n):
        i = _t(x, "snapshot")
        l.append(dict(id=i, name=_t(x, "name"), description=_t(x, "description").strip(), when_text=_seconds(_t(x, "createTime")), memory=_t(x, "state") == "poweredOn", level=n, parent=parent, current=i == now))
        for y in _each(x, "childSnapshotList"):
            walk(y, i, n + 1)
    for x in _each(root, "rootSnapshotList"):
        walk(x, None, 0)
    return l


def read(conn, secret, path):
    with session(conn, secret) as s:
        v = _find(s, path, "config", "guest.toolsRunningStatus", "guest.guestFullName", "guest.net", "guest.ipAddress", "snapshot", "network")
        c, run = v.get("config"), v["runtime"]
        if c is None:
            raise NotPossible("The vCenter cannot read the configuration of this VM. Its storage may not respond.")
        host = s.one("HostSystem", _t(run, "host"), "name", "runtime.connectionState") or {}
        nets = {x.text: _v(s.one("Network", x.text, "name", ref=x.get("type")) or {}, "name") for x in _each(v.get("network"))}
    disks, nics, cd = [], [], None
    for d in _each(next(iter(_each(c, "hardware")), None), "device"):
        b, key = next(iter(_each(d, "backing")), None), _t(d, "key")
        if _kind(d) == "VirtualDisk":
            disks.append(dict(key=key, file=_t(b, "fileName"), path=_t(b, "fileName"), bytes=int(_t(d, "capacityInBytes", "0") or 0) or int(_t(d, "capacityInKB", "0") or 0) * 1024, rdm="RawDiskMapping" in _kind(b) if b is not None else False, cd=False, set=True))
        elif _kind(d) == "VirtualCdrom":
            cd = cd or dict(key=key, iso=_t(b, "fileName") if b is not None and "Iso" in _kind(b) and _t(d, "connectable.connected" if _t(run, "powerState") == "poweredOn" else "connectable.startConnected") == "true" else "")
        elif _t(d, "macAddress"):
            net = nets.get(_t(b, "port.portgroupKey")) or nets.get(_t(b, "network")) or _t(b, "deviceName") or _t(b, "opaqueNetworkId")
            nics.append(dict(key=_t(d, "deviceInfo.label") or key, network=net, vlan=0, model=_kind(d).removeprefix("Virtual").lower(), mac=_t(d, "macAddress")))
    ips = {y.text for x in _each(v.get("guest.net")) for y in _each(x, "ipAddress") if y.text} | {_v(v, "guest.ipAddress")} - {""}
    q, by = _t(run, "question.text"), _t(c, "managedBy.extensionKey")
    return dict(id=path, uid=_t(c, "instanceUuid"), path=path, node=_v(host, "name") or None, name=_v(v, "name"), state=STATE.get(_t(run, "powerState"), "unknown") if _v(host, "runtime.connectionState") == "connected" else "unknown",
                cpus=int(_t(c, "hardware.numCPU", "0") or 0), cores_per_socket=int(_t(c, "hardware.numCoresPerSocket", "1") or 1), ram_mb=int(_t(c, "hardware.memoryMB", "0") or 0), so=_v(v, "guest.guestFullName") or _t(c, "guestFullName"), firmware=_t(c, "firmware") or "bios",
                tools=_v(v, "guest.toolsRunningStatus") == "guestToolsRunning", ip=sorted(i for i in ips if i and not i.startswith("fe80")), disks=disks, nics=nics, cd=cd, snapshots=_snapshots(v), question=q, locked="", template=_t(c, "template") == "true", _by=by)


def order(e, op, d):
    s = d.get("snapshot") or {}
    if e["template"]:
        raise NotPossible("It is a template: it cannot be powered on nor changed from here.")
    if e["_by"].startswith("com.vmware.vim.eam") or e["_by"] == "VirtualCenter":
        raise NotPossible("This VM belongs to vCenter itself, which looks after it on its own.")
    if e["question"]:
        raise NotPossible("The VM is waiting for an answer. Answer it in vCenter first.")
    m, text, how = {
        "vm_power_on": ("PowerOnVM_Task", "Resume it, with the memory it kept" if e["state"] == "suspended" else "Start it", "Start-VM"), "vm_shutdown": ("ShutdownGuest", "Ask the system to shut down, and wait up to 5 minutes", "Stop-VMGuest"), "vm_reboot": ("RebootGuest", "Ask the system to restart", "Restart-VMGuest"),
        "vm_suspend": ("SuspendVM_Task", "Save its memory to the datastore and stop it", "Suspend-VM"), "vm_power_off": ("PowerOffVM_Task", "Cut its power", "Stop-VM"), "vm_reset": ("ResetVM_Task", "Reset it", "Restart-VM"),
        "snap_create": ("CreateSnapshot_Task", f"Create {d.get('name')}{' with the memory' if d.get('memory') else ''}", "New-Snapshot"), "snap_revert": ("RevertToSnapshot_Task", "Go back to that moment", "Set-VM -Snapshot"), "snap_delete": ("RemoveSnapshot_Task", "Delete it and join its changes to the disk", "Remove-Snapshot")}[op]
    if op in ("vm_shutdown", "vm_reboot") and not e["tools"]:
        raise NotPossible(WORDS["ToolsUnavailable"])
    o = dict(do=m, vm=e["path"], uid=e["uid"])
    if op == "snap_create":
        o |= dict(name=d["name"], description=d["description"], memory=d["memory"])
    if s:
        o["snapshot"] = s["id"]
    return text, o, f"{m} {s.get('id') or e['path']}   (PowerCLI: {how})"


def remarks(e, op, d):
    if op == "vm_suspend":
        yield "It stops serving until you resume it. Its memory is saved to the datastore, which needs that much free space."
    if op == "snap_create" and d["memory"]:
        yield "The VM may stop for a moment while its memory is saved."
    if op == "snap_revert":
        yield "It will come back running, with the memory it had." if d["snapshot"]["memory"] else "It will come back powered off, because that snapshot did not save the memory."
    if op == "snap_delete":
        yield "Joining the changes can take long and slow the VM down in the meantime."


def perform(conn, secret, o, limit):
    with session(conn, secret) as s:
        v = _find(s, o["vm"], "config.instanceUuid", "snapshot")
        if _v(v, "config.instanceUuid") != o["uid"]:
            raise NotPossible("That VM is no longer the one it was. Press \"Refresh\".")
        vm = _ref("VirtualMachine", o["vm"])
        if o.get("snapshot"):
            if o["snapshot"] not in [x["id"] for x in _snapshots(v)]:
                raise NotPossible("That snapshot no longer exists.")
            s.do(limit, o["do"], _ref("VirtualMachineSnapshot", o["snapshot"]) + ("<removeChildren>false</removeChildren>" if o["do"] == "RemoveSnapshot_Task" else ""))
        elif o["do"] == "CreateSnapshot_Task":
            s.do(limit, o["do"], vm + f"<name>{escape(o['name'])}</name><description>{escape(o['description'])}</description><memory>{str(bool(o['memory'])).lower()}</memory><quiesce>false</quiesce>")
        elif o["do"] in ("ShutdownGuest", "RebootGuest"):       # it only passes the request on
            s.call(o["do"], vm, order=True)
            if o["do"] == "RebootGuest":
                return "The system was asked to restart."
            until = time.time() + min(limit, SHUTDOWN)
            while _t(_find(s, o["vm"])["runtime"], "powerState") != "poweredOff":
                if time.time() > until:
                    raise ConnectionFailure("The system was asked to shut down, but it is still on. Look at its screen: it may be waiting for something. If it does not react, cut its power.")
                time.sleep(2)
        else:
            s.do(limit, o["do"], vm)
        return ""
