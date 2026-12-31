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
from . import lans, machines, places
from .web import Line, Refused

NAME, PORT, TRANSPORT, NODES = "vCenter", 443, "tls", True
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete", *machines.OPS, *lans.OPS, *places.OPS)
LIVE, VLAN = {"nic_add", "nic_network", "disk_add", "disk_expand", "cd_set"}, False
VM_NAME, VM_NAME_HELP = r"[^\x00-\x1f/\\%]{1,79}", "The name has between 1 and 79 characters, without / \\ or %."
SYSTEMS = {"linux": "Linux", "winserver": "Windows Server 2016 or newer", "win10": "Windows 10", "other": "Another"}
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
                notes=["To only look, the role Read-only is enough. To create and delete VMs it needs the role Administrator, or one with those permissions. To power VMs and take snapshots, the user needs those permissions on them: the role Virtual Machine Power User has them, except going back to a snapshot in some versions.",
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
        """An operation that the server does as a task: it is followed until it ends. -> its result"""
        t, until, wait = _each(self.call(method, body, order=True))[0].text, time.time() + limit, .2
        while True:
            try:
                i = (self.one("Task", t, "info") or {}).get("info")
            except ConnectionFailure as e:
                raise NoAnswer(f"It was started, but it is not known how it ended: {e}")
            if i is None:
                raise NoAnswer("It was started, but the server no longer says how it ended.")
            if _t(i, "state") == "success":
                return next(iter(_each(i, "result")), None)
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
    disks, nics, cd, used, scsi, sata = [], [], None, [], [], 0
    for d in _each(next(iter(_each(c, "hardware")), None), "device"):
        b, key, at = next(iter(_each(d, "backing")), None), _t(d, "key"), (_t(d, "controllerKey"), int(_t(d, "unitNumber", "0") or 0))
        used.append(at)
        if "SCSI" in _kind(d) or "LsiLogic" in _kind(d) or "BusLogic" in _kind(d):
            scsi.append(key)
        sata += _kind(d) == "VirtualAHCIController"
        if _kind(d) == "VirtualDisk":
            disks.append(dict(key=key, file=_t(b, "fileName"), path=_t(b, "fileName"), bytes=int(_t(d, "capacityInBytes", "0") or 0) or int(_t(d, "capacityInKB", "0") or 0) * 1024, rdm="RawDiskMapping" in _kind(b) if b is not None else False, _at=at, _backing=_kind(b), _mode=_t(b, "diskMode") or "persistent", cd=False, set=True))
        elif _kind(d) == "VirtualCdrom":
            cd = cd or dict(key=key, _at=at, iso=_t(b, "fileName") if b is not None and "Iso" in _kind(b) and _t(d, "connectable.connected" if _t(run, "powerState") == "poweredOn" else "connectable.startConnected") == "true" else "")
        elif _t(d, "macAddress"):
            net = nets.get(_t(b, "port.portgroupKey")) or nets.get(_t(b, "network")) or _t(b, "deviceName") or _t(b, "opaqueNetworkId")
            nics.append(dict(key=_t(d, "deviceInfo.label") or key, _key=key, _kind=_kind(d), _type=_t(d, "addressType") or "generated", network=net, vlan=0, model=_kind(d).removeprefix("Virtual").lower(), mac=_t(d, "macAddress")))
    ips = {y.text for x in _each(v.get("guest.net")) for y in _each(x, "ipAddress") if y.text} | {_v(v, "guest.ipAddress")} - {""}
    q, by = _t(run, "question.text"), _t(c, "managedBy.extensionKey")
    return dict(id=path, uid=_t(c, "instanceUuid"), path=path, node=_v(host, "name") or None, name=_v(v, "name"), state=STATE.get(_t(run, "powerState"), "unknown") if _v(host, "runtime.connectionState") == "connected" else "unknown",
                cpus=int(_t(c, "hardware.numCPU", "0") or 0), cores_per_socket=int(_t(c, "hardware.numCoresPerSocket", "1") or 1), ram_mb=int(_t(c, "hardware.memoryMB", "0") or 0), so=_v(v, "guest.guestFullName") or _t(c, "guestFullName"), firmware=_t(c, "firmware") or "bios",
                tools=_v(v, "guest.toolsRunningStatus") == "guestToolsRunning", ip=sorted(i for i in ips if i and not i.startswith("fe80")), disks=disks, nics=nics, cd=cd, snapshots=_snapshots(v), question=q, locked="", template=_t(c, "template") == "true", _by=by, _used=used, _scsi=scsi, _sata=sata)


# ---------- creating and changing VMs ----------
GUEST = {"linux": "otherLinux64Guest", "winserver": "windows9Server64Guest", "win10": "windows9_64Guest", "other": "otherGuest64"}
NEW_CONTROLLER, NEW_SATA = -101, -102


def _up(s, id, type, wanted):
    """The nearest object of that type above."""
    for _ in range(50):
        o = s.one("ManagedEntity", id, "parent", ref=type)
        p = next(iter([o["parent"]] if o and o.get("parent") is not None else []), None)
        if p is None:
            break
        id, type = p.text, p.get("type")
        if type in wanted:
            return id, type
    raise ConnectionFailure("The vCenter does not say where that host is. The user may lack permission to see it.")


def options(conn, secret, node=""):
    with session(conn, secret) as s:
        a = s.all({"HostSystem": ("name", "summary.hardware.numCpuThreads", "summary.hardware.memorySize", "runtime.connectionState", "runtime.inMaintenanceMode", "datastore", "network"), "Datastore": ("name", "summary.type", "summary.capacity", "summary.freeSpace", "summary.accessible", "summary.maintenanceMode", "browser"), "Network": ("name", "tag")})
        hosts = {k: o for k, o in a.items() if o["type"] == "HostSystem" and _v(o, "runtime.connectionState") == "connected" and _v(o, "runtime.inMaintenanceMode") != "true"}
        k = next((k for k, o in hosts.items() if _v(o, "name") == node), None) or next(iter(sorted(hosts, key=lambda k: _v(hosts[k], "name"))), None)
        if not k:
            raise NotPossible("None of its hosts can take VMs right now.")
        h, nets, stores, isos = hosts[k], [], [], []
        for i in _refs(h, "network"):
            o = a.get(i, {})
            if o.get("type") == "Network":
                nets.append(dict(name=_v(o, "name"), ref=i, switch="", key=""))
            elif o.get("type") == "DistributedVirtualPortgroup" and not any(_t(t, "key") == "SYSTEM/DVS.UPLINKPG" for t in _each(o.get("tag"))) and "-DVUplinks-" not in _v(o, "name"):
                g = s.one("DistributedVirtualPortgroup", i, "config.distributedVirtualSwitch", "key") or {}
                w = s.one("DistributedVirtualSwitch", _v(g, "config.distributedVirtualSwitch"), "uuid", ref=g["config.distributedVirtualSwitch"].get("type")) if "config.distributedVirtualSwitch" in g else None
                if w and _v(w, "uuid"):
                    nets.append(dict(name=_v(o, "name"), ref=i, switch=_v(w, "uuid"), key=_v(g, "key") or i))
        for i in _refs(h, "datastore"):
            o = a.get(i, {})
            if _v(o, "summary.accessible") == "true" and _v(o, "summary.maintenanceMode", "normal") == "normal":
                stores.append(dict(name=_v(o, "name"), type=_v(o, "summary.type"), free_space=_n(o, "summary.freeSpace"), total=_n(o, "summary.capacity"), ref=i))
                try:
                    r = s.do(40, "SearchDatastoreSubFolders_Task", _ref("HostDatastoreBrowser", _v(o, "browser")) + f"<datastorePath>{escape('[' + _v(o, 'name') + ']')}</datastorePath><searchSpec><matchPattern>*.iso</matchPattern></searchSpec>")
                except (ConnectionFailure, NoAnswer):       # without permission to browse it, or too big: the VM can still be created
                    continue
                for x in _each(r):
                    p = _t(x, "folderPath")
                    isos += [dict(id=q, name=q) for f in _each(x, "file") if (q := p + ("" if p.endswith(("/", " ")) else " " if p.endswith("]") else "/") + _t(f, "path"))]
    return dict(nodes=sorted(_v(o, "name") for o in hosts.values()), node=_v(h, "name"), networks=sorted(nets, key=lambda x: x["name"]), storages=sorted(stores, key=lambda x: x["name"]), isos=sorted(isos, key=lambda x: x["name"]), threads=_n(h, "summary.hardware.numCpuThreads"), ram_mb=_n(h, "summary.hardware.memorySize") // 2**20, host=k)


def _lan(n):
    if n["switch"]:
        return f'<backing xsi:type="VirtualEthernetCardDistributedVirtualPortBackingInfo"><port><switchUuid>{escape(n["switch"])}</switchUuid><portgroupKey>{escape(n["key"])}</portgroupKey></port></backing>'
    return f'<backing xsi:type="VirtualEthernetCardNetworkBackingInfo"><deviceName>{escape(n["name"])}</deviceName>{_ref("Network", n["ref"], "network")}</backing>'


def _iso_backing(iso, on):
    return (f'<backing xsi:type="VirtualCdromIsoBackingInfo"><fileName>{escape(iso)}</fileName></backing>' if iso else '<backing xsi:type="VirtualCdromRemotePassthroughBackingInfo"><deviceName></deviceName><exclusive>false</exclusive></backing>') + _plug(bool(iso), bool(iso) and on)


def _plug(start, now):
    return f"<connectable><startConnected>{str(start).lower()}</startConnected><allowGuestControl>true</allowGuestControl><connected>{str(now).lower()}</connected></connectable>"


def _device(kind, body, how="add", file=""):
    """The order of the elements is the one of the schema: the server rejects any other."""
    return f"<deviceChange><operation>{how}</operation>{f'<fileOperation>{file}</fileOperation>' if file else ''}<device xsi:type=\"{kind}\">{body}</device></deviceChange>"


def _new_disk(store, gb, controller, unit, key=-1):
    return _device("VirtualDisk", f'<key>{key}</key><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>{escape("[" + store["name"] + "]")}</fileName>{_ref("Datastore", store["ref"], "datastore")}<diskMode>persistent</diskMode><thinProvisioned>true</thinProvisioned></backing>'
                   f"<controllerKey>{controller}</controllerKey><unitNumber>{unit}</unitNumber><capacityInKB>{gb * 2**20}</capacityInKB><capacityInBytes>{gb * 2**30}</capacityInBytes>", file="create")


def _new_nic(n, model, on, key=-2):
    return _device("Virtual" + model, f"<key>{key}</key>{_lan(n)}{_plug(True, on)}<addressType>generated</addressType>")


def _config(e, op, d, o):
    """-> (text, what to do, equivalent in PowerCLI)"""
    on = bool(e) and e["state"] == "powered_on"
    if d.get("ram_mb", 0) % 4:
        raise NotPossible("On vSphere the memory has to be a multiple of 4 MB.")
    if op == "vm_create":
        win, a = d["so"].startswith("win"), d["storage"]
        spec = (f"<name>{escape(d['name'])}</name><guestId>{GUEST[d['so']]}</guestId><files><vmPathName>{escape('[' + a['name'] + ']')}</vmPathName></files><numCPUs>{d['cpus']}</numCPUs><memoryMB>{d['ram_mb']}</memoryMB>"
                + _device("VirtualLsiLogicSASController" if win else "ParaVirtualSCSIController", f"<key>{NEW_CONTROLLER}</key><busNumber>0</busNumber><sharedBus>noSharing</sharedBus>") + _device("VirtualAHCIController", f"<key>{NEW_SATA}</key><busNumber>0</busNumber>")
                + _new_disk(a, d["disk_gb"], NEW_CONTROLLER, 0) + _device("VirtualCdrom", f"<key>-3</key>{_iso_backing(d['iso']['id'] if d['iso'] else '', False)}<controllerKey>{NEW_SATA}</controllerKey><unitNumber>0</unitNumber>")
                + (_new_nic(d["network"], "E1000e" if win else "Vmxnet3", False) if d["network"] else "") + f"<firmware>{'efi' if d['efi'] else 'bios'}</firmware>")
        return f"Create it on {d['node']}, with a {d['disk_gb']} GB disk on {a['name']}", dict(do="create", host=o["host"], config=spec), f"CreateVM_Task   (PowerCLI: New-VM -Name \"{d['name']}\" -VMHost {d['node']} -Datastore \"{a['name']}\" -DiskGB {d['disk_gb']})"
    vm, change = e["path"], None
    if op == "vm_edit":
        spec = (f"<name>{escape(d['name'])}</name>" if "name" in d else "") + (f"<numCPUs>{d['cpus']}</numCPUs>" + ("<numCoresPerSocket>1</numCoresPerSocket>" if d["cpus"] % e["cores_per_socket"] else "") if "cpus" in d else "") + (f"<memoryMB>{d['ram_mb']}</memoryMB>" if "ram_mb" in d else "")
        return "Save the configuration", dict(do="change", vm=vm, spec=spec), f"ReconfigVM_Task {vm}   (PowerCLI: Set-VM)"
    if op == "nic_add":
        change, text, cli = _new_nic(d["network"], {"vmxnet3": "Vmxnet3", "e1000": "E1000", "e1000e": "E1000e"}.get(e["nics"][0]["model"] if e["nics"] else "", "Vmxnet3"), on), f"Add it, on {d['network']['name']}", "New-NetworkAdapter"
    elif op == "nic_network":
        n = d["nic"]
        change, text, cli = _device(n["_kind"], f"<key>{n['_key']}</key>{_lan(d['network'])}{_plug(True, on)}<addressType>{escape(n['_type'])}</addressType><macAddress>{escape(n['mac'])}</macAddress>", "edit"), f"Move {n['key']} to {d['network']['name']}", "Set-NetworkAdapter"
    elif op == "nic_remove":
        n = d["nic"]
        change, text, cli = _device(n["_kind"], f"<key>{n['_key']}</key>", "remove"), f"Remove {n['key']}" + (f", which is on {n['network']}" if n["network"] else ""), "Remove-NetworkAdapter"
    elif op == "disk_add":
        c, used = next(((c, {u for k, u in e["_used"] if k == c} | {7}) for c in e["_scsi"] if len({u for k, u in e["_used"] if k == c} | {7}) < 16), (None, set()))
        extra = ""
        if c is None:
            if on or e["_scsi"]:
                raise NotPossible("There is no free place on the SCSI controllers of this VM. Add another controller in vCenter first." if e["_scsi"] else "The VM has no SCSI controller, and one can only be added with the VM powered off.")
            c, extra = NEW_CONTROLLER, _device("ParaVirtualSCSIController", f"<key>{NEW_CONTROLLER}</key><busNumber>0</busNumber><sharedBus>noSharing</sharedBus>")
        change, text, cli = extra + _new_disk(d["storage"], d["disk_gb"], c, next(u for u in range(16) if u not in used | {7})), f"Create it, {d['disk_gb']} GB, on {d['storage']['name']}", "New-HardDisk"
    elif op == "disk_expand":
        x = d["disk"]
        if e["snapshots"]:
            raise NotPossible("The VM has snapshots, and vSphere does not expand its disks until they are deleted.")
        change, text, cli = _device("VirtualDisk", f"<key>{x['key']}</key><backing xsi:type=\"{x['_backing']}\"><fileName>{escape(x['path'])}</fileName><diskMode>{x['_mode']}</diskMode></backing><controllerKey>{x['_at'][0]}</controllerKey><unitNumber>{x['_at'][1]}</unitNumber><capacityInKB>{d['disk_gb'] * 2**20}</capacityInKB><capacityInBytes>{d['disk_gb'] * 2**30}</capacityInBytes>", "edit"), f"Expand {x['file']}", "Set-HardDisk -CapacityGB"
    elif op == "disk_remove":
        change, text, cli = _device("VirtualDisk", f"<key>{d['disk']['key']}</key><capacityInKB>{d['disk']['bytes'] // 1024}</capacityInKB>", "remove"), f"Disconnect {d['disk']['file']}", "Remove-HardDisk"
    elif op == "cd_set":
        iso = d["iso"]["id"] if d["iso"] else ""
        if e["cd"]:
            at = e["cd"]["_at"]
            change = _device("VirtualCdrom", f"<key>{e['cd']['key']}</key>{_iso_backing(iso, on)}<controllerKey>{at[0]}</controllerKey><unitNumber>{at[1]}</unitNumber>", "edit")
        elif on:
            raise NotPossible("The VM has no CD drive, and it can only be added with the VM powered off.")
        else:
            change = _device("VirtualAHCIController", f"<key>{NEW_SATA}</key><busNumber>{e['_sata']}</busNumber>") + _device("VirtualCdrom", f"<key>-3</key>{_iso_backing(iso, False)}<controllerKey>{NEW_SATA}</controllerKey><unitNumber>0</unitNumber>")
        text, cli = f"Connect {iso}" if iso else "Leave the CD empty", "Set-CDDrive"
    else:
        return "Delete the VM, its snapshots and its disks", dict(do="delete", vm=vm), f"Destroy_Task {vm}   (PowerCLI: Remove-VM -DeletePermanently)"
    return text, dict(do="change", vm=vm, spec=change, short=op == "cd_set"), f"ReconfigVM_Task {vm}   (PowerCLI: {cli})"


def _files(o):
    """The disks of a VM, with the ones they are built on."""
    return {f.text for x in _each(o.get("layout.disk")) for f in _each(x, "diskFile")}


def _only_its_own(s, vm):
    """vCenter deletes the disks of a VM without looking at who else has them."""
    v = _find(s, vm, "layout.disk", "datastore", "config.hardware.device")
    d = [x for x in _each(v.get("config.hardware.device")) if _kind(x) == "VirtualDisk"]
    if any(_t(next(iter(_each(x, "backing")), None), "sharing") == "sharingMultiWriter" for x in d):
        raise NotPossible("The VM has a disk shared with others. Remove that disk from it first.")
    mine, theirs = _files(v) | {_t(next(iter(_each(x, "backing")), None), "fileName") for x in d}, set()
    for k in _refs(v, "datastore"):
        theirs |= set(_refs(s.one("Datastore", k, "vm") or {}, "vm"))
    theirs.discard(vm)
    if theirs:
        for o in s.get({"VirtualMachine": ("name", "layout.disk")}, "".join(f"<objectSet>{_ref('VirtualMachine', k, 'obj')}</objectSet>" for k in sorted(theirs))).values():
            if used := mine & _files(o) - {""}:
                raise NotPossible(f"The VM {_v(o, 'name')} also uses {sorted(used)[0]}, and deleting this one would ruin it.")


def deleting(conn, secret, e):
    with session(conn, secret) as s:
        _only_its_own(s, e["path"])
    return []


def _configure(s, o, limit):
    if o["do"] == "create":
        c = _up(s, o["host"], "HostSystem", ("ComputeResource", "ClusterComputeResource"))
        pool = _v(s.one("ComputeResource", c[0], "resourcePool", ref=c[1]) or {}, "resourcePool")
        folder = _v(s.one("Datacenter", _up(s, *c, ("Datacenter",))[0], "vmFolder") or {}, "vmFolder")
        s.do(limit, "CreateVM_Task", _ref("Folder", folder) + f"<config>{o['config']}</config>" + _ref("ResourcePool", pool, "pool") + _ref("HostSystem", o["host"], "host"))
        return ""
    v = _find(s, o["vm"], "config.instanceUuid")
    if _v(v, "config.instanceUuid") != o["uid"]:
        raise NotPossible("That VM is no longer the one it was. Press \"Refresh\".")
    if STATE.get(_t(v["runtime"], "powerState")) != o["state"]:
        raise NotPossible("The VM was powered on or off in the meantime. Nothing was done: prepare the change again.")
    vm = _ref("VirtualMachine", o["vm"])
    if o["do"] == "delete":
        _only_its_own(s, o["vm"])
        s.do(limit, "Destroy_Task", vm)
    else:
        s.do(120 if o.get("short") else limit, "ReconfigVM_Task", vm + f"<spec>{o['spec']}</spec>")       # a CD that the system inside does not let go makes the VM ask, and wait for an answer
    return ""


# ---------- networks ----------
def networks(conn, secret):
    with session(conn, secret) as s:
        a = s.all({"HostSystem": ("name", "runtime.connectionState", "configManager.networkSystem", "config.network.vnic"), "DistributedVirtualPortgroup": ("name", "tag", "config.distributedVirtualSwitch", "config.defaultPortConfig"), "DistributedVirtualSwitch": ("name",)})
        for o in a.values():
            if o["type"] == "HostSystem" and _v(o, "runtime.connectionState") == "connected" and _v(o, "configManager.networkSystem"):
                o["net"] = (s.one("HostNetworkSystem", _v(o, "configManager.networkSystem"), "networkInfo.vswitch", "networkInfo.portgroup") or {})
    kind = lambda t: {k: o for k, o in a.items() if o["type"] == t and "name" in o}
    dvs, switches, groups = {k: o for k, o in a.items() if o["type"].endswith("DistributedVirtualSwitch") and "name" in o}, {}, {}
    for h in kind("HostSystem").values():
        if "net" not in h:
            continue
        n, at = _v(h, "name"), _v(h, "configManager.networkSystem")
        busy = {_t(x, "portgroup") for x in _each(h.get("config.network.vnic"))}
        for x in _each(h["net"].get("networkInfo.vswitch")):
            switches.setdefault(_t(x, "name"), {})[n] = at
        for x in _each(h["net"].get("networkInfo.portgroup")):
            g = groups.setdefault(_t(x, "spec.name"), dict(vlan=int(_t(x, "spec.vlanId", "0") or 0), on={}, hosts={}, busy=[]))
            g["hosts"][n] = at
            g["on"].setdefault(_t(x, "spec.vswitchName"), []).append(n)
            g["busy"] += [n] if _t(x, "spec.name") in busy else []
    on = [dict(id="dvs:" + k, name=f"{_v(o, 'name')}, the distributed switch", vlan=True, _ref=[o["type"], k]) for k, o in dvs.items()]
    for w, hosts in switches.items():
        if len(hosts) > 1:
            on.append(dict(id=f"all:{w}", name=f"{w}, on the {len(hosts)} hosts that have it", vlan=True, _hosts=hosts, _switch=w))
        on += [dict(id=f"one:{n}:{w}", name=f"{w} of {n}", vlan=True, _hosts={n: at}, _switch=w) for n, at in hosts.items()]
    l = [dict(id="std:" + n, name=n, vlan=g["vlan"], on="; ".join(f"{w} of {', '.join(h)}" for w, h in g["on"].items()), keep=f"{', '.join(g['busy'])} has an IP of its own on it" if g["busy"] else "", _hosts=g["hosts"]) for n, g in groups.items()]
    for k, o in kind("DistributedVirtualPortgroup").items():
        if any(_t(t, "key") == "SYSTEM/DVS.UPLINKPG" for t in _each(o.get("tag"))) or "-DVUplinks-" in _v(o, "name"):
            continue
        x = next(iter(_each(o.get("config.defaultPortConfig"), "vlan")), None)
        l.append(dict(id="dvp:" + k, name=_v(o, "name"), vlan=int(_t(x, "vlanId")) if x is not None and _t(x, "vlanId").isdigit() else 0, on=_v(dvs.get(_v(o, "config.distributedVirtualSwitch"), {}), "name"), keep="", _ref=k))
    return dict(on=on, networks=l, name=(r"[^\x00-\x1f/\\%]{1,79}", "The name has between 1 and 79 characters, without / \\ or %."))


def network_order(op, d):
    if op == "net_delete":
        n = d["network"]
        if "_ref" in n:
            return f"Delete it from {n['on'] or 'the distributed switch'}", dict(ref=n["_ref"]), f"Destroy_Task {n['_ref']}", []
        return f"Delete it from {', '.join(n['_hosts'])}", dict(name=n["name"], hosts=n["_hosts"]), f"esxcli network vswitch standard portgroup remove -p \"{n['name']}\"", []
    x = d["on"]
    if "_ref" in x:
        return f"Create it on {x['name']}" + (f", with the VLAN {d['vlan']}" if d["vlan"] else ""), dict(name=d["name"], vlan=d["vlan"], dvs=x["_ref"]), f"AddDVPortgroup_Task {x['_ref'][1]}", []
    return f"Create it on {x['_switch']} of {', '.join(x['_hosts'])}" + (f", with the VLAN {d['vlan']}" if d["vlan"] else ""), dict(name=d["name"], vlan=d["vlan"], hosts=x["_hosts"], switch=x["_switch"]), f"esxcli network vswitch standard portgroup add -p \"{d['name']}\" -v {x['_switch']}", ["To move running VMs from one host to another, both need the network with the same name."] if len(x["_hosts"]) == 1 else []


def network_perform(conn, secret, o, limit):
    n = escape(o.get("name", ""))
    with session(conn, secret) as s:
        if "ref" in o:
            s.do(limit, "Destroy_Task", _ref("DistributedVirtualPortgroup", o["ref"]))
        elif "dvs" in o:
            s.do(limit, "AddDVPortgroup_Task", _ref(*o["dvs"]) + f'<spec><name>{n}</name><numPorts>8</numPorts><defaultPortConfig xsi:type="VMwareDVSPortSetting"><vlan xsi:type="VmwareDistributedVirtualSwitchVlanIdSpec"><inherited>false</inherited><vlanId>{o["vlan"]}</vlanId></vlan></defaultPortConfig><type>earlyBinding</type><autoExpand>true</autoExpand></spec>')
        else:
            add, done = o["lan"] == "net_create", []
            for h, at in o["hosts"].items():       # one by one: they are orders to each host
                try:
                    s.call("AddPortGroup" if add else "RemovePortGroup", _ref("HostNetworkSystem", at) + (f"<portgrp><name>{n}</name><vlanId>{o['vlan']}</vlanId><vswitchName>{escape(o['switch'])}</vswitchName><policy/></portgrp>" if add else f"<pgName>{n}</pgName>"), order=True)
                except NoAnswer:
                    raise
                except ConnectionFailure as e:
                    if not add:
                        raise ConnectionFailure(f"{h}: {e}" + (f" It was already deleted from {', '.join(d for d, _ in done)}." if done else ""))
                    left = []
                    for d, x in done:
                        try:
                            s.call("RemovePortGroup", _ref("HostNetworkSystem", x) + f"<pgName>{n}</pgName>", order=True)
                        except (ConnectionFailure, NoAnswer):
                            left.append(d)
                    raise ConnectionFailure(f"{h}: {e}" + (f" It could not be removed again from {', '.join(left)}." if left else ""))
                done.append((h, at))
    return ""


# ---------- moving it, and high availability ----------
MOVES = ("powered_on", "powered_off")


def moves(conn, secret, e, others):
    with session(conn, secret) as s:
        a = s.all({"HostSystem": ("name", "parent", "runtime.connectionState", "runtime.inMaintenanceMode", "datastore", "network"), "Datastore": ("name", "summary.accessible", "summary.freeSpace"), "Network": ("name",), "ComputeResource": ("resourcePool",)})
        v = _find(s, e["path"], "runtime.host", "datastore", "network")
    now, mine, nets, l = _v(v, "runtime.host"), set(_refs(v, "datastore")), _refs(v, "network"), []
    parent = lambda k: _v(a.get(k, {}), "parent")
    for k, x in sorted(((k, x) for k, x in a.items() if x["type"] == "HostSystem" and k != now), key=lambda y: _v(y[1], "name")):
        h = dict(id=k, name=_v(x, "name"), why="", storages=None, _pool="" if parent(k) == parent(now) else _v(a.get(parent(k), {}), "resourcePool"))
        l.append(h)
        lacks = [_v(a.get(n, {}), "name", n) for n in nets if n not in _refs(x, "network")]
        if _v(x, "runtime.connectionState") != "connected":
            h["why"] = "The vCenter does not reach that host now."
        elif _v(x, "runtime.inMaintenanceMode") == "true":
            h["why"] = "That host is in maintenance."
        elif lacks:
            h["why"] = f"It does not have the network {', '.join(lacks)}."
        elif parent(k) != parent(now) and not h["_pool"]:
            h["why"] = "The vCenter does not say where that host is. The user may lack permission to see it."
        elif mine - set(_refs(x, "datastore")):
            h["storages"] = [dict(id=d, name=_v(a[d], "name"), free_space=_n(a[d], "summary.freeSpace")) for d in _refs(x, "datastore") if d in a and _v(a[d], "summary.accessible") == "true"]
            if not h["storages"]:
                h["why"] = "It has no datastore for its disks."
    return dict(hosts=l, note="" if l else "This vCenter only has one host.")


def move_order(conn, e, to, storage, way):
    return "Move it" + (f", and take its disks to {storage['name']}" if storage else ""), dict(vm=e["path"], uid=e["uid"], state=e["state"], host=to["id"], pool=to["_pool"], ds=storage["id"] if storage else ""), f"RelocateVM_Task {e['path']}   (PowerCLI: Move-VM{' -Datastore …' if storage else ''} -Destination {to['name']})", ["The hosts need a network for vMotion."] if e["state"] == "powered_on" else []


PRIORITY = [("high", "Start it on another host, among the first"), ("medium", "Start it on another host"), ("low", "Start it on another host, among the last"), ("disabled", "Leave it stopped")]


def _cluster(s, e):
    """-> (the cluster of the VM, its settings, the ones of this VM or None)"""
    v = _find(s, e["path"], "runtime.host")
    k, t = _up(s, _v(v, "runtime.host"), "HostSystem", ("ClusterComputeResource", "ComputeResource"))
    if t != "ClusterComputeResource":
        raise NotPossible("Its host is not in a cluster, and high availability is a function of clusters.")
    c = (s.one("ClusterComputeResource", k, "configurationEx") or {}).get("configurationEx")
    if c is None:
        raise NotPossible("The user has no permission to see the settings of the cluster.")
    return k, c, next((x for x in _each(c, "dasVmConfig") if _t(x, "key") == e["path"]), None)


def ha(conn, secret, e):
    with session(conn, secret) as s:
        _, c, mine = _cluster(s, e)
    usual = _t(c, "dasConfig.defaultVmSettings.restartPriority") or "medium"
    p = _t(mine, "dasSettings.restartPriority") or _t(mine, "restartPriority")
    on, words = _t(c, "dasConfig.enabled") == "true", dict(PRIORITY)
    return dict(value=p or "clusterRestartPriority", choices=[("clusterRestartPriority", f"What the cluster says ({words.get(usual, usual).lower()})"), *PRIORITY], on=on, note="" if on else "vSphere HA is off in this cluster, so this has no effect yet. It is turned on in the vSphere Client.")


def ha_order(e, value, h):
    return "Save it in the cluster", dict(vm=e["path"], uid=e["uid"], priority=value), f"ReconfigureComputeResource_Task   (PowerCLI: Set-VM {e['name']} -HARestartPriority …)", []


def _again(x, skip=()):
    """The same, to send it back. The settings that there are here do not have types of their own."""
    return "".join(f"<{_bare(y)}>{_again(y) if len(y) else escape(y.text or '')}</{_bare(y)}>" for y in _each(x) if _bare(y) not in skip)


def place_perform(conn, secret, o, limit, others):
    with session(conn, secret) as s:
        v = _find(s, o["vm"], "config.instanceUuid")
        if _v(v, "config.instanceUuid") != o["uid"]:
            raise NotPossible("That VM is no longer the one it was. Press \"Refresh\".")
        if o["place"] == "vm_ha":
            k, _, mine = _cluster(s, dict(path=o["vm"]))
            more = _again(next(iter(_each(mine, "dasSettings")), None), ("restartPriority",))
            s.do(limit, "ReconfigureComputeResource_Task", _ref("ClusterComputeResource", k) + f'<spec xsi:type="ClusterConfigSpecEx"><dasVmConfigSpec><operation>{"add" if mine is None else "edit"}</operation><info>{_ref("VirtualMachine", o["vm"], "key")}<dasSettings><restartPriority>{o["priority"]}</restartPriority>{more}</dasSettings></info></dasVmConfigSpec></spec><modify>true</modify>')
            return ""
        if STATE.get(_t(v["runtime"], "powerState")) != o["state"]:
            raise NotPossible("The VM was powered on or off in the meantime. Prepare the change again.")
        s.do(limit, "RelocateVM_Task", _ref("VirtualMachine", o["vm"]) + "<spec>" + (_ref("Datastore", o["ds"], "datastore") if o["ds"] else "") + (_ref("ResourcePool", o["pool"], "pool") if o["pool"] else "") + _ref("HostSystem", o["host"], "host") + "</spec>")
    return ""


def order(e, op, d, o=None):
    if op == "vm_create":
        return _config(None, op, d, o)
    s = d.get("snapshot") or {}
    if e["template"]:
        raise NotPossible("It is a template: it cannot be powered on nor changed from here.")
    if e["_by"].startswith("com.vmware.vim.eam") or e["_by"] == "VirtualCenter":
        raise NotPossible("This VM belongs to vCenter itself, which looks after it on its own.")
    if e["question"]:
        raise NotPossible("The VM is waiting for an answer. Answer it in vCenter first.")
    if op in machines.OPS:
        text, x, show = _config(e, op, d, o)
        return text, dict(x, uid=e["uid"], state=e["state"]), show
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
    if op == "disk_remove":
        yield f"The data is not deleted: it stays in {d['disk']['path']}."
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
        if o["do"] in ("create", "change", "delete"):
            return _configure(s, o, limit)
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
