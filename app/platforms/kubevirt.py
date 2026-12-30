"""KubeVirt, OpenShift Virtualization and Harvester through the API of their Kubernetes cluster, over HTTPS with the certificate pinned by its fingerprint.

The panel gets in with the token of a service account that can only do what it needs. One connection shows all the nodes that run VMs.
"""
import calendar
import re
import time
from contextlib import contextmanager
from decimal import Decimal, InvalidOperation
from urllib.parse import quote

from ..esxi_config import NotPossible
from ..ssh import ConnectionFailure
from .web import Line, Refused, follow

NAME, PORT, TRANSPORT, NODES = "KubeVirt, OpenShift or Harvester", 6443, "tls", True
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete")
SNAPSHOT_MEMORY, SNAPSHOT_DESCRIPTION = "never", False
SNAPSHOT_NAME, SNAPSHOT_HELP = r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", "The name has up to 63 lowercase letters, numbers and hyphens, and starts and ends with a letter or a number."
USER, USER_HELP = r"\*|[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", "Enter the name of one namespace, or * for all of them."
SECRET, LONGEST = "token", 8192
STATE = {"Running": "powered_on", "Migrating": "powered_on", "Stopped": "powered_off", "Paused": "suspended"}
PATIENCE = 20       # seconds with a problem before saying that it cannot start
STUCK = ("ErrorUnschedulable", "CrashLoopBackOff", "ErrImagePull", "ImagePullBackOff", "ErrorPvcNotFound", "ErrorDataVolumeNotFound", "DataVolumeError")
KV, SUB = "/apis/kubevirt.io/v1", "/apis/subresources.kubevirt.io/v1"
MANIFEST = """kubectl apply -f - <<'EOF'
apiVersion: v1
kind: Namespace
metadata: {name: allvisor}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: allvisor, namespace: allvisor}
---
apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata: {name: allvisor, namespace: allvisor, annotations: {kubernetes.io/service-account.name: allvisor}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: allvisor}
rules:
- {apiGroups: [""], resources: [nodes, persistentvolumeclaims], verbs: [get, list]}
- {apiGroups: [storage.k8s.io], resources: [storageclasses], verbs: [get, list]}
- {apiGroups: [k8s.cni.cncf.io], resources: [network-attachment-definitions], verbs: [get, list]}
- {apiGroups: [kubevirt.io], resources: [virtualmachines, virtualmachineinstances], verbs: [get, list]}
- {apiGroups: [subresources.kubevirt.io], resources: [virtualmachines/start, virtualmachines/stop, virtualmachines/restart, virtualmachineinstances/pause, virtualmachineinstances/unpause, virtualmachineinstances/reset], verbs: [update]}
- {apiGroups: [subresources.kubevirt.io], resources: [virtualmachines/expand-spec], verbs: [get]}
- {apiGroups: [snapshot.kubevirt.io], resources: [virtualmachinesnapshots, virtualmachinerestores], verbs: [get, list, create, delete]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: allvisor}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: allvisor}
subjects: [{kind: ServiceAccount, name: allvisor, namespace: allvisor}]
EOF
sleep 3
kubectl -n allvisor get secret allvisor -o go-template='{{.data.token | base64decode}}'"""


def guide(key):
    return dict(intro="Give the address of the Kubernetes API of the cluster, the same one that kubectl uses. This creates an account for the panel that can only look at the VMs, power them and take snapshots. The last line shows its token. On OpenShift, oc works like kubectl.", command=MANIFEST,
                notes=["To take the access away, delete the namespace allvisor.", "Snapshots need a storage whose driver can take them.", "The token is stored encrypted on this computer."],
                where="From where you use kubectl, run: openssl s_client -connect ADDRESS:6443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256. Do it on a network you trust.", user="*", user_label="Namespace", user_help="One namespace, or * for all of them.", secret_label="Token")


def _reason(status, j):
    if status == 401:
        return "It rejected the token."
    m = str(j.get("message") or "")
    return "The panel's account has no permission for this: " + m if status == 403 else m


class _Session:
    def __init__(self, conn, password):
        self.line, self.head, self.only = Line(conn), {"Authorization": f"Bearer {password.strip()}"}, None if conn["user"] == "*" else conn["user"]

    def get(self, path):
        return self.line.json("GET", path, head=self.head, reason=_reason)[0]

    def list(self, api, kind, inside=True):
        """All the objects of a kind. inside: they belong to a namespace."""
        p, l, more = f"{api}/namespaces/{self.only}/{kind}" if inside and self.only else f"{api}/{kind}", [], ""
        while True:
            j = self.get(f"{p}?limit=500" + (f"&continue={quote(more, safe='')}" if more else ""))
            l += j.get("items") or []
            more = (j.get("metadata") or {}).get("continue")
            if not more:
                return l

    def optional(self, *a):
        """What may not be installed, or not be visible to a limited account."""
        try:
            return self.list(*a)
        except Refused as e:
            if e.status in (403, 404):
                return []
            raise

    def order(self, method, path, data=None):
        return self.line.json(method, path, data, {**self.head, "Accept": "application/json, */*"}, order=True, reason=_reason)[0]       # its orders to VMs do not answer in JSON


@contextmanager
def session(conn, password):
    s = _Session(conn, password)
    try:
        yield s
    finally:
        s.line.close()


UNITS = {"": 1, "m": Decimal("0.001"), "k": 10**3, "M": 10**6, "G": 10**9, "T": 10**12, "P": 10**15, "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40, "Pi": 2**50}


def _amount(x):
    """Kubernetes writes its amounts like 4Gi, 500M or 1500m."""
    m = re.fullmatch(r"([0-9.]+(?:[eE][+-]?\d+)?)([A-Za-z]{0,2})", str(x or "0"))
    try:
        return int(Decimal(m[1]) * UNITS[m[2]])
    except (TypeError, KeyError, InvalidOperation):
        return 0


def _domain(v, i):
    """The machine: the one of what is running if there is, which has already joined what its instance type says."""
    return (((i or {}).get("spec") or {}).get("domain") or ((v["spec"].get("template") or {}).get("spec") or {}).get("domain") or {})


def _size(d):
    c, r = d.get("cpu") or {}, d.get("resources") or {}
    cores = (c.get("cores") or 1) * (c.get("threads") or 1)
    given = c.get("sockets") or c.get("cores") or c.get("threads")
    n = (c.get("sockets") or 1) * cores if given else max(1, _amount((r.get("limits") or r.get("requests") or {}).get("cpu")))
    return n, cores if given else 1, _amount((d.get("memory") or {}).get("guest") or (r.get("requests") or {}).get("memory") or (r.get("limits") or {}).get("memory")) // 2**20


def _spec(v, i):
    return (i or {}).get("spec") or (v["spec"].get("template") or {}).get("spec") or {}


def _claim(x):
    return (x.get("persistentVolumeClaim") or {}).get("claimName") or (x.get("dataVolume") or {}).get("name")


def _disks(spec):
    """-> [(disk, volume)], the ones it boots from first"""
    vol = {x["name"]: x for x in spec.get("volumes") or []}
    l = (((spec.get("domain") or {}).get("devices") or {}).get("disks")) or []
    return sorted(((d, vol.get(d["name"], {})) for d in l), key=lambda y: y[0].get("bootOrder") or 99)


def _data(spec):
    """Without the small ones that only carry the first configuration."""
    return [(d, v) for d, v in _disks(spec) if not d.get("cdrom") and not any(k.startswith("cloudInit") or k in ("sysprep", "configMap", "secret", "serviceAccount", "downwardAPI") for k in v)]


def _nets(spec, ns):
    """-> {name in the VM: network}"""
    r = {}
    for n in spec.get("networks") or []:
        m = (n.get("multus") or {}).get("networkName")
        r[n["name"]] = (m if "/" in m else f"{ns}/{m}") if m else "Pod network"
    return r


def _state(v):
    return STATE.get((v.get("status") or {}).get("printableStatus"), "unknown")


def _why(v, i):
    """What it says when it cannot run. The useful one is in what runs of it: that no node has enough memory, for example."""
    for x in (i, v):
        l = [c for c in ((x or {}).get("status") or {}).get("conditions") or [] if c.get("status") == "False" and c.get("message")]
        if l:
            return next((c["message"] for c in l if c.get("type") == "PodScheduled"), l[0]["message"])
    return ""


def _alive(i):
    """What has ended stays for a while, until the cluster cleans it up."""
    return None if ((i or {}).get("status") or {}).get("phase") in ("Succeeded", "Failed") else i


def _key(x):
    return f"{x['metadata']['namespace']}/{x['metadata']['name']}"


def inventory(conn, secret):
    with session(conn, secret) as s:
        try:
            v = s.get(f"{SUB}/version")["gitVersion"]
        except (Refused, KeyError) as e:
            if isinstance(e, Refused) and e.status == 401:
                raise
            raise ConnectionFailure(f"The cluster at {conn['address']} does not have KubeVirt, or the account cannot see it. ({e})")
        groups = {g["name"] for g in s.get("/apis").get("groups") or []}
        vms, run = s.list(KV, "virtualmachines"), {_key(i): i for i in s.list(KV, "virtualmachineinstances") if _alive(i)}
        nodes, classes = s.optional("/api/v1", "nodes", False), s.optional("/apis/storage.k8s.io/v1", "storageclasses", False)
        claims = {_key(c): c for c in s.optional("/api/v1", "persistentvolumeclaims")}
        nads = s.optional("/apis/k8s.cni.cncf.io/v1", "network-attachment-definitions")
    where = "Harvester" if any(g.endswith("harvesterhci.io") for g in groups) else "OpenShift" if "config.openshift.io" in groups else "Kubernetes"
    l = []
    for x in vms:
        i, ns = run.get(_key(x)), x["metadata"]["namespace"]
        spec, (cpus, _, ram) = _spec(x, i), _size(_domain(x, i))
        data = _data(spec)
        l.append(dict(name=x["metadata"]["name"], ds=next((k for _, y in data if (k := (claims.get(f"{ns}/{_claim(y)}") or {}).get("spec", {}).get("storageClassName"))), ""), folder=ns, path=_key(x), uid=x["metadata"]["uid"], node=((i or {}).get("status") or {}).get("nodeName"), state=_state(x), ram_mb=ram, cpus=cpus,
                      so=(((i or {}).get("status") or {}).get("guestOSInfo") or {}).get("prettyName", ""), separate_memory=False, networks=list(_nets(spec, ns).values()), disks=len(data), ha=None))
    ready = lambda n: any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"].get("conditions") or [])
    return dict(version=f"KubeVirt {v} on {where}",
                machines=[dict(name=n["metadata"]["name"], cpu=n["metadata"].get("labels", {}).get("cpu-model.node.kubevirt.io/host-model", "") or n["status"].get("nodeInfo", {}).get("architecture", ""), cores_per_socket=_amount(n["status"]["capacity"].get("cpu")), signature=None, ram_mb=_amount(n["status"]["capacity"].get("memory")) // 2**20, is_powered_on=ready(n))
                          for n in nodes if "kubevirt.io/schedulable" in (n["metadata"].get("labels") or {})],
                datastores=[dict(name=c["metadata"]["name"], uuid=c["metadata"]["uid"], type=c.get("provisioner", ""), node=None, free_space=0, total=0) for c in classes],
                networks=[dict(name="Pod network", vlan=0, switch="")] + [dict(name=_key(n), vlan=0, switch="") for n in nads], vms=l)


def _seconds(t):
    try:
        return calendar.timegm(time.strptime(str(t)[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None


def _get(s, path):
    try:
        return s.get(path)
    except Refused as e:
        if e.status == 404:
            return None
        raise


def _find(s, path):
    """-> (the VM, what runs of it or None, its namespace, its name)"""
    ns, _, n = path.partition("/")
    v = _get(s, f"{KV}/namespaces/{ns}/virtualmachines/{n}") if re.fullmatch(r"[a-z0-9-]{1,63}/[a-z0-9.-]{1,253}", path) else None
    if not v:
        raise NotPossible("That VM is no longer on the server. Press \"Refresh\".")
    return v, _alive(_get(s, f"{KV}/namespaces/{ns}/virtualmachineinstances/{n}")), ns, n


def _snapshot_api(s):
    """Its version depends on the one of KubeVirt."""
    g = _get(s, "/apis/snapshot.kubevirt.io")
    return "/apis/" + g["preferredVersion"]["groupVersion"] if g else None


def _of(x, name):
    return (x["spec"].get("source") or {}).get("name") == name and (x["spec"].get("source") or {}).get("kind") == "VirtualMachine"


def read(conn, secret, path):
    with session(conn, secret) as s:
        v, i, ns, n = _find(s, path)
        if not i and v["spec"].get("instancetype"):       # powered off, what it is comes from its instance type
            try:
                v = dict(v, spec=s.get(f"{SUB}/namespaces/{ns}/virtualmachines/{n}/expand-spec")["spec"])
            except (Refused, KeyError):
                pass
        api = _snapshot_api(s)
        snaps = [x for x in s.optional(f"{api}/namespaces/{ns}", "virtualmachinesnapshots", False) if _of(x, n)] if api else []
        spec, claims = _spec(v, i), {}
        for _, y in _disks(spec):
            if (c := _claim(y)) and c not in claims:
                try:
                    claims[c] = _get(s, f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{c}") or {}
                except Refused:
                    claims[c] = {}
    st, disks, nics, cd = v.get("status") or {}, [], [], None
    for d, y in _disks(spec):
        c = claims.get(_claim(y)) or {}
        text = f"{_claim(y)} ({(c.get('spec') or {}).get('storageClassName') or '?'})" if _claim(y) else (y.get("containerDisk") or {}).get("image") or next((k for k in y if k != "name"), "?")
        if d.get("cdrom"):
            cd = cd or dict(key=d["name"], iso=text)
        else:
            disks.append(dict(key=d["name"], file=text, path=_claim(y) or d["name"], bytes=_amount(((c.get("status") or {}).get("capacity") or {}).get("storage")), rdm=False, cd=False, set=True))
    seen, nets = {x.get("name"): x for x in ((i or {}).get("status") or {}).get("interfaces") or []}, _nets(spec, ns)
    for x in ((spec.get("domain") or {}).get("devices") or {}).get("interfaces") or []:
        nics.append(dict(key=x["name"], network=nets.get(x["name"], ""), vlan=0, model=x.get("model") or "virtio", mac=x.get("macAddress") or (seen.get(x["name"]) or {}).get("mac", "")))
    cpus, cores, ram = _size(spec.get("domain") or {})
    info = ((i or {}).get("status") or {})
    status, boot = st.get("printableStatus", ""), (((spec.get("domain") or {}).get("firmware") or {}).get("bootloader") or {})
    busy = "a snapshot of it is being taken" if st.get("snapshotInProgress") else "it is going back to a snapshot" if st.get("restoreInProgress") else ""
    return dict(id=v["metadata"]["uid"], uid=v["metadata"]["uid"], path=path, node=info.get("nodeName"), name=n, state=_state(v), cpus=cpus, cores_per_socket=cores, ram_mb=ram, so=(info.get("guestOSInfo") or {}).get("prettyName", ""), firmware="efi" if "efi" in boot else "bios",
                tools=any(c["type"] == "AgentConnected" and c["status"] == "True" for c in info.get("conditions") or []), ip=sorted({a for x in info.get("interfaces") or [] for a in x.get("ipAddresses") or [x.get("ipAddress")] if a and not a.startswith("fe80")}), disks=disks, nics=nics, cd=cd,
                snapshots=[dict(id=x["metadata"]["name"], name=x["metadata"]["name"], description="" if (x.get("status") or {}).get("readyToUse") else ((x.get("status") or {}).get("error") or {}).get("message") or "It is not ready.", when_text=_seconds((x.get("status") or {}).get("creationTime") or x["metadata"].get("creationTimestamp")), memory=False, level=0, parent=None, current=False,
                                _ready=bool((x.get("status") or {}).get("readyToUse"))) for x in sorted(snaps, key=lambda x: x["metadata"].get("creationTimestamp", ""))],
                locked=busy or (f"{status}. {_why(v, i)}".strip() if status in STUCK else ""), _busy=busy, _raw=status, _grace=spec.get("terminationGracePeriodSeconds", 30), _snapshots=bool(api), _cannot=[x["name"] for x in st.get("volumeSnapshotStatuses") or [] if not x.get("enabled") and x["name"] in [d["name"] for d, y in _data(spec) if _claim(y)]], _strategy=st.get("runStrategy") or v["spec"].get("runStrategy") or "")


def order(e, op, d):
    s, (ns, _, n) = d.get("snapshot") or {}, e["path"].partition("/")
    if e["_busy"]:
        raise NotPossible(f"The cluster is doing something else with this VM ({e['_busy']}). Wait for it to finish.")
    if op.startswith("snap") and not e["_snapshots"]:
        raise NotPossible("This cluster does not have the snapshots of KubeVirt turned on.")
    if op == "snap_create" and e["_cannot"]:
        raise NotPossible(f"The storage of these disks cannot take snapshots: {', '.join(e['_cannot'])}.")
    if op == "snap_revert":
        if e["state"] != "powered_off":
            raise NotPossible("KubeVirt only goes back to a snapshot with the VM powered off. Shut it down first.")
        if not s["_ready"]:
            raise NotPossible("That snapshot did not finish well, so it is not possible to go back to it.")
    if op == "vm_shutdown" and e["_strategy"] == "Once":
        raise NotPossible("This VM is of the kind that runs only once (runStrategy Once), and the panel does not handle those.")
    paused = e["state"] == "suspended"
    do, text, show = {
        "vm_power_on": ("unpause", "Resume it", f"virtctl unpause vm {n} -n {ns}") if paused else ("start", "Start it", f"virtctl start {n} -n {ns}"), "vm_shutdown": ("stop", "Ask the system to shut down", f"virtctl stop {n} -n {ns}"), "vm_reboot": ("restart", "Ask the system to shut down, and start it again", f"virtctl restart {n} -n {ns}"),
        "vm_suspend": ("pause", "Pause it", f"virtctl pause vm {n} -n {ns}"), "vm_power_off": ("kill", "Cut its power", f"virtctl stop {n} -n {ns} --force --grace-period=0"), "vm_reset": ("reset", "Reset it", f"PUT {SUB}/namespaces/{ns}/virtualmachineinstances/{n}/reset"),
        "snap_create": ("snap_create", f"Create {d.get('name')}", f"kubectl create VirtualMachineSnapshot {d.get('name')} -n {ns}"), "snap_revert": ("snap_revert", "Go back to that moment", f"kubectl create VirtualMachineRestore for {s.get('name')} -n {ns}"), "snap_delete": ("snap_delete", "Delete it", f"kubectl delete vmsnapshot {s.get('name')} -n {ns}")}[op]
    return text, dict(do=do, vm=e["path"], uid=e["uid"], grace=e["_grace"], **({"name": d["name"]} if op == "snap_create" else {}), **({"snapshot": s["id"]} if s else {})), show


def remarks(e, op, d):
    if op in ("vm_shutdown", "vm_reboot"):
        yield f"KubeVirt gives the system {e['_grace']} seconds to shut down. After that it cuts its power."
    if op == "vm_power_off":
        yield f"Some versions of KubeVirt still wait the {e['_grace']} seconds that they give the system to shut down."
    if op == "vm_suspend":
        yield "It stops serving until you resume it. Its memory stays in the node, not on disk: if the node restarts, it is lost."
    if op == "snap_create" and e["state"] != "powered_off":
        yield "It is taken with the VM running and without its memory." + ("" if e["tools"] else " There is no guest agent inside, so going back to it is like after a power cut.")
    if op == "snap_revert":
        yield "It does not start by itself. KubeVirt puts its disks back in new volumes, and may leave the old ones in the namespace: delete them there when you no longer need them."


def perform(conn, secret, o, limit):
    with session(conn, secret) as s:
        v, i, ns, n = _find(s, o["vm"])
        if v["metadata"]["uid"] != o["uid"]:
            raise NotPossible("That VM is no longer the one it was. Press \"Refresh\".")
        vm, vmi, do = f"{SUB}/namespaces/{ns}/virtualmachines/{n}", f"{SUB}/namespaces/{ns}/virtualmachineinstances/{n}", o["do"]
        now = lambda: ((_find(s, o["vm"])[0].get("status") or {}).get("printableStatus"))

        def running(other=None):
            """Up, and it is not the one that there was. What does not fit now may fit a moment later."""
            since = []
            def look():
                v, i, *_ = _find(s, o["vm"])
                p = (v.get("status") or {}).get("printableStatus")
                if p in STUCK:
                    since.append(time.time())
                    if time.time() - since[0] > PATIENCE:
                        return _why(v, i) or p
                else:
                    since.clear()
                return "" if p == "Running" and i and i["metadata"]["uid"] != other else None
            r = follow(look, min(limit, 600), "It was asked to start, but it is not running yet. The cluster goes on trying.")
            if r:
                raise ConnectionFailure(f"It cannot start now: {r} The cluster goes on trying. To stop it, cut its power.")
        late = "It was asked to stop, but it is not off yet."
        if do == "start":
            s.order("PUT", vm + "/start", {})
            running()
        elif do in ("stop", "kill"):
            s.order("PUT", vm + "/stop", {} if do == "stop" else dict(gracePeriod=0))
            follow(lambda: True if now() == "Stopped" else None, limit if do == "kill" else max(limit, o["grace"] + 120), late)
        elif do == "reset" and any(x["name"] == "virtualmachineinstances/reset" for x in s.get(SUB).get("resources") or []):
            s.order("PUT", vmi + "/reset")
        elif do in ("restart", "reset"):       # the oldest versions do not have a reset
            s.order("PUT", vm + "/restart", {} if do == "restart" else dict(gracePeriodSeconds=0))
            running(i and i["metadata"]["uid"])
        elif do in ("pause", "unpause"):
            s.order("PUT", f"{vmi}/{do}", {})
            follow(lambda: True if now() == ("Paused" if do == "pause" else "Running") else None, min(limit, 120), "The cluster accepted it, but it does not show it yet.")
        else:
            api = _snapshot_api(s)
            at, name = f"{api}/namespaces/{ns}", o.get("snapshot") or o["name"]
            ref = dict(apiGroup="kubevirt.io", kind="VirtualMachine", name=n)
            if do == "snap_create":
                s.order("POST", f"{at}/virtualmachinesnapshots", dict(apiVersion=api[6:], kind="VirtualMachineSnapshot", metadata=dict(name=name, namespace=ns), spec=dict(source=ref)))

                def taken():
                    t = s.get(f"{at}/virtualmachinesnapshots/{name}").get("status") or {}
                    return "" if t.get("readyToUse") else ((t.get("error") or {}).get("message") or "It failed.") if t.get("phase") == "Failed" else None
                r = follow(taken, limit, "The snapshot has not finished in time. The cluster goes on with it.")
                if r:
                    raise ConnectionFailure(f"The snapshot could not be taken: {r}")
                return ""
            x = _get(s, f"{at}/virtualmachinesnapshots/{name}")
            if not x or not _of(x, n):
                raise NotPossible("That snapshot no longer exists.")
            if do == "snap_delete":
                s.order("DELETE", f"{at}/virtualmachinesnapshots/{name}")
                follow(lambda: True if _get(s, f"{at}/virtualmachinesnapshots/{name}") is None else None, limit, "Deleting it has not finished in time. The cluster goes on with it.")
                return ""
            if i or now() != "Stopped":
                raise NotPossible("The VM is no longer powered off.")
            r = s.order("POST", f"{at}/virtualmachinerestores", dict(apiVersion=api[6:], kind="VirtualMachineRestore", metadata=dict(generateName="allvisor-", namespace=ns), spec=dict(target=ref, virtualMachineSnapshotName=name)))["metadata"]["name"]

            def back():
                t = s.get(f"{at}/virtualmachinerestores/{r}").get("status") or {}
                bad = next((c for c in t.get("conditions") or [] if c.get("type") == "Failure" and c.get("status") == "True"), None)
                return "" if t.get("complete") else bad.get("message") or bad.get("reason") or "It failed." if bad else None
            bad = follow(back, limit, "Going back has not finished in time. The cluster goes on with it: do not start the VM until it ends.")
            if bad:
                raise ConnectionFailure(f"It could not go back to that snapshot: {bad}")
        return ""
