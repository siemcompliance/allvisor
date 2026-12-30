"""Nutanix AHV through the v4 API of Prism Central, over HTTPS with the certificate pinned by its fingerprint.

The older versions of the API are being withdrawn, and the v4 is only in Prism Central. One connection shows all its clusters.
"""
import base64
import calendar
import re
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlencode

from ..esxi_config import NotPossible
from ..ssh import ConnectionFailure
from .web import Line, Refused, follow

NAME, PORT, TRANSPORT, NODES = "Nutanix AHV", 9440, "tls", True
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete")
SNAPSHOT_MEMORY, SNAPSHOT_DESCRIPTION = "never", False
SNAPSHOT_NAME, SNAPSHOT_HELP = r"[^\x00-\x1f]{1,64}", "The name has between 1 and 64 characters."
USER, USER_HELP = r"[^\s\x00-\x1f:][^\x00-\x1f:]{0,199}", "Enter a user of Prism Central, for example admin."
STATE = {"ON": "powered_on", "OFF": "powered_off", "PAUSED": "suspended"}
VMS, POINTS, TASKS, CLUSTERS = "/api/vmm/v4.0/ahv/config/vms", "/api/dataprotection/v4.0/config/recovery-points", "/api/prism/v4.0/config/tasks", "/api/clustermgmt/v4.0"
SHUTDOWN = 300      # seconds for the system inside to shut down


def guide(key):
    return dict(intro="Nothing has to be installed. Give the address of Prism Central, version 2024.3 or newer: Prism Element, the one of each cluster, does not have this API. One connection shows all its clusters.", command="",
                notes=["A local user of Prism Central or one of its directory. It needs a role that can manage VMs and recovery points, and to see the hosts, the storage and the networks, one that can view the clusters and the subnets.", "What Nutanix calls recovery points are the snapshots here.", "The password is stored encrypted on this computer."],
                where="On Prism Central itself, run: openssl s_client -connect localhost:9440 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256", user="admin", user_help="")


def _reason(status, j):
    if status == 401:
        return ""
    if status in (409, 412, 428):
        return "The VM has changed in the meantime. Press \"Refresh\" and try again."
    e = (j.get("data") or {}).get("error") or {}
    l = e if isinstance(e, list) else e.get("validationErrorMessages") or []
    return " ".join(str(x.get("message", "")) for x in l if isinstance(x, dict)).strip()


class _Session:
    def __init__(self, conn, password):
        self.line = Line(conn)
        self.head = {"Authorization": "Basic " + base64.b64encode(f"{conn['user']}:{password}".encode()).decode()}

    def get(self, path, **q):
        j, h = self.line.json("GET", path + ("?" + urlencode(q, quote_via=quote) if q else ""), head=self.head, reason=_reason)
        return j, h.get("ETag")

    def list(self, path, pages=200, **q):
        l = []
        for p in range(pages):
            j = self.get(path, **{"$page": p, "$limit": 100, **q})[0]
            d = j.get("data") or []
            l += d
            if len(d) < 100 or len(l) >= ((j.get("metadata") or {}).get("totalAvailableResults") or 1e9):
                break
        return l

    def order(self, limit, method, path, data=None, tag=None):
        """An order, followed until its task ends."""
        j, _ = self.line.json(method, path, data, {**self.head, "NTNX-Request-Id": str(uuid.uuid4()), **({"If-Match": tag} if tag else {})}, order=True, reason=_reason)
        t = (j.get("data") or {}).get("extId")
        if not t:
            return

        def ended():
            x = self.get(f"{TASKS}/{quote(t, safe='')}")[0].get("data") or {}
            return x if x.get("status") in ("SUCCEEDED", "FAILED", "CANCELED") else None
        x = follow(ended, limit, "It has not finished in time. It is still among the tasks of Prism Central.", .4)
        if x["status"] != "SUCCEEDED":
            raise ConnectionFailure(" ".join(str(m.get("message", "")) for m in x.get("errorMessages") or []).strip()[:400] or str(x.get("legacyErrorMessage") or "Prism Central could not do it.")[:400])


@contextmanager
def session(conn, password):
    s = _Session(conn, password)
    try:
        yield s
    finally:
        s.line.close()


def _id(x, name):
    return (x.get(name) or {}).get("extId")


def _disk(d):
    """-> (the disk, whether it is a volume of a volume group)"""
    b = d.get("backingInfo") or {}
    return b, "volumeGroupExtId" in b


def _net(n):
    """The newest versions have the same in another place."""
    return n.get("networkInfo") or n.get("nicNetworkInfo") or {}


def _optional(f, *a, **k):
    """What a user with fewer permissions may not see."""
    try:
        return f(*a, **k)
    except Refused as e:
        if e.status in (403, 404):
            return []
        raise


def _stores(s):
    l, now = [], datetime.now(timezone.utc)
    for c in _optional(s.list, CLUSTERS + "/config/storage-containers"):
        if c.get("isInternal") or c.get("isMarkedForRemoval"):
            continue
        free = total = 0
        try:
            x = s.get(f"{CLUSTERS}/stats/storage-containers/{c['containerExtId']}", **{"$startTime": (now - timedelta(minutes=10)).isoformat(timespec="seconds").replace("+00:00", "Z"), "$endTime": now.isoformat(timespec="seconds").replace("+00:00", "Z"), "$statType": "LAST", "$samplingInterval": 60})[0].get("data") or {}
            free, total = (int(max(v, key=lambda y: str(y.get("timestamp")))["value"]) if (v := x.get(k)) else 0 for k in ("storageFreeBytes", "storageCapacityBytes"))
        except Refused:
            pass
        l.append((c["containerExtId"], c["name"], c.get("clusterName") or "", free, total or int(c.get("maxCapacityBytes") or 0)))
    return l


def inventory(conn, secret):
    with session(conn, secret) as s:
        vms = s.list(VMS)
        hosts, clusters, subnets, stores = _optional(s.list, CLUSTERS + "/config/hosts"), _optional(s.list, CLUSTERS + "/config/clusters"), _optional(s.list, "/api/networking/v4.0/config/subnets"), _stores(s)
    host, net, names = {h["extId"]: h.get("hostName") or h["extId"] for h in hosts}, {n["extId"]: n.get("name", "") for n in subnets}, [x[1] for x in stores]
    place = {i: n + (f" ({c or i[:8]})" if names.count(n) > 1 else "") for i, n, c, *_ in stores}
    central = next((c for c in clusters if "PRISM_CENTRAL" in ((c.get("config") or {}).get("clusterFunction") or [])), {})
    v = next((str(x.get("version")) for x in (central.get("config") or {}).get("clusterSoftwareMap") or [] if x.get("version")), "")
    l = []
    for m in vms:
        disks = [_disk(d) for d in m.get("disks") or []]
        l.append(dict(name=m["name"], ds=next((place[i] for b, _ in disks if (i := _id(b, "storageContainer")) in place), ""), folder=m["extId"], path=m["extId"], uid=m["extId"], node=host.get(_id(m, "host")), state=STATE.get(m.get("powerState"), "unknown"), ram_mb=int(m.get("memorySizeBytes") or 0) // 2**20,
                      cpus=(m.get("numSockets") or 1) * (m.get("numCoresPerSocket") or 1) * (m.get("numThreadsPerCore") or 1), so=((m.get("guestTools") or {}).get("guestOsVersion") or ""), separate_memory=False, networks=[net[i] for n in m.get("nics") or [] if (i := _id(_net(n), "subnet")) in net], disks=len(disks), ha=None))
    return dict(version=f"Prism Central {v}".strip(), machines=[dict(name=host[h["extId"]], cpu=h.get("cpuModel") or "", cores_per_socket=h.get("numberOfCpuThreads") or h.get("numberOfCpuCores") or 0, signature=None, ram_mb=int(h.get("memorySizeBytes") or 0) // 2**20, is_powered_on=h.get("nodeStatus") in (None, "NORMAL") and h.get("maintenanceState") in (None, "normal", "")) for h in hosts],
                datastores=[dict(name=place[i], uuid=i, type="Nutanix", node=None, free_space=f, total=t) for i, _, _, f, t in stores], networks=[dict(name=n.get("name", ""), vlan=int(n.get("networkId") or 0) if n.get("subnetType") == "VLAN" else 0, switch="") for n in subnets], vms=l)


def _seconds(t):
    try:
        return calendar.timegm(time.strptime(str(t)[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None


def _find(s, path):
    """-> (the VM, the tag it has to be changed with)"""
    if not re.fullmatch(r"[0-9a-f-]{36}", path):
        raise NotPossible("That VM is no longer on the server. Press \"Refresh\".")
    try:
        j, tag = s.get(f"{VMS}/{path}")
    except Refused as e:
        if e.status == 404:
            raise NotPossible("That VM is no longer on the server. Press \"Refresh\".")
        raise
    return j["data"], tag or (j["data"].get("$reserved") or {}).get("ETag")


def _points(s, path):
    """The recovery points with this VM -> [(point, its part of this VM)]"""
    try:
        l = s.list(POINTS, **{"$filter": f"vmRecoveryPoints/any(a:a/vmExtId eq '{path}')"})
    except Refused as e:
        if e.status != 400:       # this version does not filter by it
            raise
        l = s.list(POINTS)
    return sorted(((p, v) for p in l for v in p.get("vmRecoveryPoints") or [] if v.get("vmExtId") == path), key=lambda x: str(x[0].get("creationTime")))


def read(conn, secret, path):
    with session(conn, secret) as s:
        v, _ = _find(s, path)
        points = _optional(_points, s, path)
        i = _id(v, "host")
        at = (_optional(s.list, CLUSTERS + "/config/hosts", **{"$filter": f"extId eq '{i}'"}) if i else []) or [{}]
        nets, place = {}, {}
        for n in v.get("nics") or []:
            if (k := _id(_net(n), "subnet")) and k not in nets:
                nets[k] = (_optional(s.get, f"/api/networking/v4.0/config/subnets/{k}") or [{}])[0].get("data") or {}
        for c in _optional(s.list, CLUSTERS + "/config/storage-containers"):
            place[c["containerExtId"]] = c["name"]
    disks, nics, ips = [], [], set()
    for d in v.get("disks") or []:
        (b, group), a = _disk(d), d.get("diskAddress") or {}
        disks.append(dict(key=f"{str(a.get('busType', '')).lower()}{a.get('index', '')}", file=f"{b.get('volumeGroupExtId') or b.get('diskExtId') or '?'} ({'volume group' if group else place.get(_id(b, 'storageContainer'), '?')})", path=d.get("extId", ""), bytes=int(b.get("diskSizeBytes") or 0), rdm=group, cd=False, set=True))
    for k, n in enumerate(v.get("nics") or []):
        b, w = n.get("backingInfo") or n.get("nicBackingInfo") or {}, _net(n)
        x = nets.get(_id(w, "subnet")) or {}
        nics.append(dict(key=f"nic{k}", network=x.get("name", ""), vlan=int(x.get("networkId") or 0) if x.get("subnetType") == "VLAN" else 0, model=str(b.get("model") or "").lower(), mac=b.get("macAddress", "")))
        ips |= {y["value"] for y in (w.get("ipv4Info") or {}).get("learnedIpAddresses") or [] if y.get("value")} | ({w["ipv4Config"]["ipAddress"]["value"]} if ((w.get("ipv4Config") or {}).get("ipAddress") or {}).get("value") else set())
    cd, g = (v.get("cdRoms") or [None])[0], v.get("guestTools") or {}
    return dict(id=path, uid=path, path=path, node=at[0].get("hostName"), name=v["name"], state=STATE.get(v.get("powerState"), "unknown"), cpus=(v.get("numSockets") or 1) * (v.get("numCoresPerSocket") or 1) * (v.get("numThreadsPerCore") or 1), cores_per_socket=(v.get("numCoresPerSocket") or 1) * (v.get("numThreadsPerCore") or 1), ram_mb=int(v.get("memorySizeBytes") or 0) // 2**20,
                so=g.get("guestOsVersion") or "", firmware="efi" if str((v.get("bootConfig") or {}).get("$objectType", "")).endswith("UefiBoot") else "bios", tools=bool(g.get("isReachable")), ip=sorted(ips), disks=disks, nics=nics, cd=cd and dict(key="cd", iso="inserted" if (cd.get("backingInfo") or {}).get("diskExtId") else ""),
                snapshots=[dict(id=p["extId"], name=p.get("name") or p["extId"], description="", when_text=_seconds(p.get("creationTime")), memory=False, level=0, parent=None, current=False, _shared=len(p.get("vmRecoveryPoints") or []) > 1 or bool(p.get("volumeGroupRecoveryPoints"))) for p, _ in points],
                locked="it is being moved to another cluster" if v.get("isCrossClusterMigrationInProgress") else "", _cvm=bool(v.get("isAgentVm")))


def order(e, op, d):
    s = d.get("snapshot") or {}
    if e["locked"]:
        raise NotPossible(f"The server is doing something else with this VM ({e['locked']}). Wait for it to finish.")
    if op == "snap_revert" and e["state"] != "powered_off":
        raise NotPossible("Shut the VM down first: the panel only goes back to a recovery point with it powered off.")
    if op == "snap_delete" and s["_shared"]:
        raise NotPossible("That recovery point also keeps other VMs or volumes. Delete it in Prism Central.")
    if e["state"] == "suspended" and op == "vm_power_on":
        raise NotPossible("The VM is paused by Nutanix itself. Look at it in Prism Central.")
    do = {"vm_power_on": "power-on", "vm_shutdown": "shutdown", "vm_reboot": "reboot", "vm_power_off": "power-off", "vm_reset": "reset"}.get(op, op)
    text = {"vm_power_on": "Start it", "vm_shutdown": "Ask the system to shut down, and wait up to 5 minutes", "vm_reboot": "Ask the system to restart", "vm_power_off": "Cut its power", "vm_reset": "Reset it", "snap_create": f"Create {d.get('name')}", "snap_revert": "Go back to that moment", "snap_delete": "Delete it"}[op]
    o = dict(do=do, vm=e["path"])
    if op == "snap_create":
        return text, dict(o, name=d["name"]), f"POST {POINTS}"
    if s:
        return text, dict(o, snapshot=s["id"]), f"POST {VMS}/{e['path']}/$actions/revert" if op == "snap_revert" else f"DELETE {POINTS}/{s['id']}"
    return text, o, f"POST {VMS}/{e['path']}/$actions/{do}"


def remarks(e, op, d):
    if op == "snap_create" and e["state"] == "powered_on":
        yield "It is taken with the VM running and without its memory: going back to it is like after a power cut."
    if op == "snap_revert":
        yield "It does not start by itself."
    if e["_cvm"] and op in ("vm_shutdown", "vm_power_off", "vm_reboot", "vm_reset"):
        yield "It is an agent VM: other VMs of its host may depend on it."


def perform(conn, secret, o, limit):
    with session(conn, secret) as s:
        v, tag = _find(s, o["vm"])
        at = f"{VMS}/{o['vm']}"
        if o["do"] == "snap_create":
            s.order(limit, "POST", POINTS, dict(name=o["name"], recoveryPointType="CRASH_CONSISTENT", vmRecoveryPoints=[dict(vmExtId=o["vm"])]))
        elif o.get("snapshot"):
            p = next(((p, x) for p, x in _points(s, o["vm"]) if p["extId"] == o["snapshot"]), None)
            if not p:
                raise NotPossible("That snapshot no longer exists.")
            if o["do"] == "snap_revert":
                if v.get("powerState") != "OFF":
                    raise NotPossible("The VM is no longer powered off.")
                s.order(limit, "POST", f"{at}/$actions/revert", dict(vmRecoveryPointExtId=p[1]["extId"]), tag)
            else:
                if len(p[0].get("vmRecoveryPoints") or []) > 1 or p[0].get("volumeGroupRecoveryPoints"):
                    raise NotPossible("That recovery point also keeps other VMs or volumes.")
                s.order(limit, "DELETE", f"{POINTS}/{o['snapshot']}", tag=s.get(f"{POINTS}/{o['snapshot']}")[1])
        else:
            s.order(limit, "POST", f"{at}/$actions/{o['do']}", tag=tag)
            if o["do"] == "reboot":
                return "The system was asked to restart."
            if o["do"] == "shutdown":
                until = time.time() + min(limit, SHUTDOWN)
                if follow(lambda: "off" if _find(s, o["vm"])[0].get("powerState") == "OFF" else "on" if time.time() > until else None, limit + 60, "") == "on":
                    raise ConnectionFailure("The system was asked to shut down, but it is still on. Look at its screen: it may be waiting for something. If it does not react, cut its power.")
        return ""
