"""KubeVirt, OpenShift Virtualization and Harvester through the API of their Kubernetes cluster, over HTTPS with the certificate pinned by its fingerprint.

The panel gets in with the token of a service account that can only do what it needs. One connection shows all the nodes that run VMs.
"""
import calendar
import json
import re
import time
from contextlib import contextmanager
from decimal import Decimal, InvalidOperation
from urllib.parse import quote

from ..esxi_config import NotPossible
from ..proxmox import NoAnswer
from ..ssh import ConnectionFailure
from . import lans, machines
from .web import Line, Refused, follow

NAME, PORT, TRANSPORT, NODES = "KubeVirt, OpenShift or Harvester", 6443, "tls", True
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete", *machines.OPS, *lans.OPS, "vm_migrate")
LIVE, VLAN = {"disk_expand"}, False
VM_NAME, VM_NAME_HELP = r"[a-z0-9]([-a-z0-9]{0,55}[a-z0-9])?", "The name has up to 57 lowercase letters, numbers and hyphens, and starts and ends with a letter or a number."
SYSTEMS = machines.LINUX_WINDOWS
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
- {apiGroups: [""], resources: [nodes, namespaces], verbs: [get, list]}
- {apiGroups: [""], resources: [persistentvolumeclaims], verbs: [get, list, create, patch, delete]}
- {apiGroups: [cdi.kubevirt.io], resources: [datavolumes], verbs: [get, create, delete]}
- {apiGroups: [storage.k8s.io], resources: [storageclasses], verbs: [get, list]}
- {apiGroups: [k8s.cni.cncf.io], resources: [network-attachment-definitions], verbs: [get, list, create, delete]}
- {apiGroups: [kubevirt.io], resources: [virtualmachineinstances], verbs: [get, list]}
- {apiGroups: [kubevirt.io], resources: [virtualmachines], verbs: [get, list, create, patch, delete]}
- {apiGroups: [kubevirt.io], resources: [virtualmachineinstancemigrations], verbs: [get, create, delete]}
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
    return dict(intro="Give the address of the Kubernetes API of the cluster, the same one that kubectl uses. This creates an account for the panel that can only manage VMs, their volumes and their snapshots. The last line shows its token. On OpenShift, oc works like kubectl.", command=MANIFEST,
                notes=["To take the access away, delete the namespace allvisor.", "Snapshots need a storage whose driver can take them.", "The token is stored encrypted on this computer."],
                where="From where you use kubectl, run: openssl s_client -connect ADDRESS:6443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256. Do it on a network you trust.", user="*", user_label="Namespace", user_help="One namespace, or * for all of them.", secret_label="Token")


def _reason(status, j):
    if status == 401:
        return "It rejected the token."
    m = str(j.get("message") or "")
    return "The panel's account has no permission for this: " + m if status == 403 and "cannot " in m else m       # the cluster also says 403 when something does not fit its rules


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
        return self.line.json(method, path, data, {**self.head, "Accept": "application/json, */*", **({"Content-Type": "application/merge-patch+json"} if method == "PATCH" else {})}, order=True, reason=_reason)[0]       # its orders to VMs do not answer in JSON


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
        written = v["spec"]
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
            disks.append(dict(key=d["name"], file=text, path=_claim(y) or d["name"], _claim=_claim(y), _bound=(c.get("status") or {}).get("phase") != "Pending", bytes=_amount(((c.get("status") or {}).get("capacity") or {}).get("storage") or (((c.get("spec") or {}).get("resources") or {}).get("requests") or {}).get("storage")), rdm=False, cd=False, set=True))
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
                locked=busy or (f"{status}. {_why(v, i)}".strip() if status in STUCK else ""), _busy=busy, _raw=status, _grace=spec.get("terminationGracePeriodSeconds", 30), _snapshots=bool(api), _cannot=[x["name"] for x in st.get("volumeSnapshotStatuses") or [] if not x.get("enabled") and x["name"] in [d["name"] for d, y in _data(spec) if _claim(y)]], _template=(written.get("template") or {}).get("spec") or {}, _version=v["metadata"].get("resourceVersion"), _type=bool(written.get("instancetype")), _made_with_it=[x["metadata"]["name"] for x in written.get("dataVolumeTemplates") or []], _place=ns, _strategy=st.get("runStrategy") or v["spec"].get("runStrategy") or "")


# ---------- creating and changing VMs ----------
CORE, CDI = "/api/v1", "/apis/cdi.kubevirt.io/v1beta1"
POD = "Pod network"


def _spaces(s):
    """The namespaces where VMs can go. The ones that already have some, first."""
    if s.only:
        return [s.only]
    used = {x["metadata"]["namespace"] for x in s.list(KV, "virtualmachines")}
    l = {x["metadata"]["name"] for x in s.optional(CORE, "namespaces", False) if not re.match(r"(kube|openshift|cattle|harvester|longhorn|kubevirt|cdi|fleet|cert-manager)(-|$)", x["metadata"]["name"]) and x["metadata"]["name"] != "allvisor"}
    if not l | used:
        raise NotPossible("There is no namespace for VMs. Create one with kubectl create namespace NAME.")
    return sorted(l | used, key=lambda x: (x not in used, x))


def options(conn, secret, node=""):
    """node: a namespace. If it is something else, like a machine, the first one."""
    with session(conn, secret) as s:
        spaces = _spaces(s)
        ns = node if node in spaces else spaces[0]
        nodes, classes = s.optional(CORE, "nodes", False), s.optional("/apis/storage.k8s.io/v1", "storageclasses", False)
        nads = [_key(x) for x in s.optional("/apis/k8s.cni.cncf.io/v1", "network-attachment-definitions") if x["metadata"]["namespace"] in (ns, "default")]
        claims = s.list(f"{CORE}/namespaces/{ns}", "persistentvolumeclaims", False)
        groups = {g["name"] for g in s.get("/apis").get("groups") or []}
    can = [n for n in nodes if (n["metadata"].get("labels") or {}).get("kubevirt.io/schedulable") == "true"]
    first = lambda c: (c["metadata"].get("annotations") or {}).get("storageclass.kubernetes.io/is-default-class") != "true"
    return dict(nodes=sorted(spaces), node=ns, node_label="Namespace", networks=[dict(name=POD)] + [dict(name=x) for x in sorted(nads)], storages=[dict(name=c["metadata"]["name"], type=c.get("provisioner", ""), free_space=0, total=0, grows=bool(c.get("allowVolumeExpansion"))) for c in sorted(classes, key=lambda c: (first(c), c["metadata"]["name"]))],
                isos=[dict(id=c["metadata"]["name"], name=c["metadata"]["name"]) for c in claims if re.search(r"(^|[-.])iso($|[-.])", c["metadata"]["name"])], iso_help="They are the volumes (PVC) of the namespace with \"iso\" in their name, like debian-13-iso.",
                threads=max((_amount(n["status"]["capacity"].get("cpu")) for n in can), default=0), ram_mb=max((_amount(n["status"]["capacity"].get("memory")) for n in can), default=0) // 2**20, importer="cdi.kubevirt.io" in groups, claims=[c["metadata"]["name"] for c in claims])


def _free(o, name):
    """Volumes stay when a disk is taken out of a VM, and some when it goes back to a snapshot."""
    return next(x for x in [name] + [f"{name}-{k}" for k in range(2, 999)] if x not in o["claims"])


def _new_nic(name, net, model):
    pod = net == POD
    return {"name": name, "model": model, **({"masquerade": {}} if pod else {"bridge": {}})}, {"name": name, **({"pod": {}} if pod else {"multus": {"networkName": net}})}


def _configure(e, op, d, o):
    """-> (text, what to do, equivalent command). What changes of the VM is its template, which it follows the next time it starts."""
    if op == "vm_create":
        ns, n, win = d["node"], d["name"], d["so"].startswith("win")
        claim = _free(o, f"{n}-disk0")
        disks, vols = [dict(name="disk0", bootOrder=1, disk=dict(bus="sata" if win else "virtio"))], [dict(name="disk0", persistentVolumeClaim=dict(claimName=claim))]
        if d["iso"]:
            disks.append(dict(name="cd", bootOrder=2, cdrom=dict(bus="sata")))
            vols.append(dict(name="cd", persistentVolumeClaim=dict(claimName=d["iso"]["id"], readOnly=True)))
        nic, net = _new_nic("nic0", d["network"]["name"], "e1000e" if win else "virtio") if d["network"] else (None, None)
        dev = dict(disks=disks, interfaces=[nic] if nic else [], **({"autoattachPodInterface": False} if not nic else {}), **({"tpm": {"persistent": True}} if d["so"] == "win11" else {}), **({"inputs": [dict(type="tablet", bus="usb", name="tablet")]} if win else {}))
        spec = dict(runStrategy="Halted", template=dict(metadata=dict(labels={"kubevirt.io/vm": n}), spec=dict(domain=dict(cpu=dict(sockets=d["cpus"], cores=1, threads=1), memory=dict(guest=f"{d['ram_mb']}Mi"), machine=dict(type="q35"), firmware=dict(bootloader=dict(efi=dict(secureBoot=d["so"] == "win11")) if d["efi"] else dict(bios={})), devices=dev,
                    **({"clock": {"timer": {"hyperv": {}}}, "features": {"hyperv": {"relaxed": {}, "vapic": {}, "spinlocks": {"spinlocks": 8191}}, **({"smm": {"enabled": True}} if d["so"] == "win11" else {})}} if win else {})), networks=[net] if net else [], volumes=vols, terminationGracePeriodSeconds=180)))
        return f"Create it in {ns}, with a {d['disk_gb']} GB disk of the class {d['storage']['name']}", dict(do="create", ns=ns, name=n, spec=spec, disk=dict(name=claim, gb=d["disk_gb"], storage=d["storage"]["name"], importer=o["importer"])), f"kubectl create -n {ns} -f -   # a PersistentVolumeClaim and a VirtualMachine"
    ns, _, n = e["path"].partition("/")
    t, nic, disk = e["_template"], d.get("nic"), d.get("disk")
    dev, domain = t.get("domain", {}).get("devices") or {}, t.get("domain") or {}
    show = f"kubectl patch vm {n} -n {ns} --type merge -p …"
    if op == "vm_edit":
        if "name" in d:
            raise NotPossible("In Kubernetes the name of a VM cannot be changed.")
        if e["_type"]:
            raise NotPossible("The processors and the memory of this VM come from its instance type. Choose another one with virtctl or in the console of your platform.")
        x = {}
        if "cpus" in d:
            k = (domain.get("cpu") or {}).get("cores") or 1, (domain.get("cpu") or {}).get("threads") or 1
            x["cpu"] = dict(sockets=d["cpus"] // (k[0] * k[1]), cores=k[0], threads=k[1]) if d["cpus"] % (k[0] * k[1]) == 0 else dict(sockets=d["cpus"], cores=1, threads=1)
        if "ram_mb" in d:
            x["memory"] = dict(guest=f"{d['ram_mb']}Mi")
            if (domain.get("resources") or {}).get("requests", {}).get("memory") or (domain.get("resources") or {}).get("limits", {}).get("memory"):      # what is reserved for it follows
                x["resources"] = {a: {"memory": f"{d['ram_mb']}Mi" if a == "requests" else f"{d['ram_mb'] + 512}Mi"} for a in ("requests", "limits") if (domain["resources"].get(a) or {}).get("memory")}
        return "Save the configuration", dict(do="patch", domain=x), show
    if op in ("nic_add", "nic_network", "nic_remove"):
        i, nets = list(dev.get("interfaces") or []), list(t.get("networks") or [])
        if op != "nic_remove" and d["network"]["name"] == POD and any("pod" in x and x["name"] != (nic or {}).get("key") for x in nets):
            raise NotPossible("A VM can only have one adapter on the pod network.")
        if op == "nic_add":
            name = next(f"nic{k}" for k in range(99) if f"nic{k}" not in [x["name"] for x in nets])
            a, b = _new_nic(name, d["network"]["name"], i[0].get("model") or "virtio" if i else "virtio")
            i, nets, text = i + [a], nets + [b], f"Add {name}, on {d['network']['name']}"
        elif op == "nic_network":
            old = next((x for x in i if x["name"] == nic["key"]), {})
            a, b = _new_nic(nic["key"], d["network"]["name"], old.get("model") or "virtio")
            a |= {k: old[k] for k in ("macAddress", "bootOrder", "pciAddress") if k in old}
            i, nets, text = [a if x["name"] == nic["key"] else x for x in i], [b if x["name"] == nic["key"] else x for x in nets], f"Move {nic['key']} to {d['network']['name']}"
        else:
            i, nets, text = [x for x in i if x["name"] != nic["key"]], [x for x in nets if x["name"] != nic["key"]], f"Remove {nic['key']}, which is on {nic['network']}"
        return text, dict(do="patch", domain=dict(devices=dict(interfaces=i, **({} if i else {"autoattachPodInterface": False}))), more=dict(networks=nets)), show
    disks, vols = list(dev.get("disks") or []), list(t.get("volumes") or [])
    names = [x["name"] for x in vols] + [x["name"] for x in disks]
    if op == "disk_add":
        k = next(k for k in range(1, 99) if f"disk{k}" not in names)
        claim = _free(o, f"{n}-disk{k}")
        bus = next(((x.get("disk") or {}).get("bus") for x in disks if (x.get("disk") or {}).get("bus")), "virtio")
        return f"Create disk{k}, {d['disk_gb']} GB, of the class {d['storage']['name']}", dict(do="patch", disk=dict(name=claim, gb=d["disk_gb"], storage=d["storage"]["name"], importer=o["importer"]), domain=dict(devices=dict(disks=disks + [dict(name=f"disk{k}", disk=dict(bus=bus))])), more=dict(volumes=vols + [dict(name=f"disk{k}", persistentVolumeClaim=dict(claimName=claim))])), f"kubectl create -n {ns} -f -   # a PersistentVolumeClaim, and then: {show}"
    if op == "disk_expand":
        if not disk["_claim"]:
            raise NotPossible("That disk is not on a volume of the cluster, so it cannot be expanded.")
        if not disk["_bound"]:
            raise NotPossible("The storage has not made that volume yet: it does it when the VM starts for the first time. Expand it after that.")
        return f"Expand the volume {disk['_claim']}", dict(do="grow", claim=disk["_claim"], gb=d["disk_gb"]), f"kubectl patch pvc {disk['_claim']} -n {ns} -p '{{\"spec\":{{\"resources\":{{\"requests\":{{\"storage\":\"{d['disk_gb']}Gi\"}}}}}}}}'"
    if op == "disk_remove":
        k, own = disk["key"], disk["_claim"] in e["_made_with_it"]
        return f"Disconnect {k}", dict(do="patch", domain=dict(devices=dict(disks=[x for x in disks if x["name"] != k])), more=dict(volumes=[x for x in vols if x["name"] != k]), without=disk["_claim"] if own else ""), show
    if op == "cd_set":
        old = e["cd"]["key"] if e["cd"] else None
        place = next((k for k, x in enumerate(disks) if x["name"] == old), len(disks))
        was = disks[place] if old else dict(name="cd", cdrom=dict(bus="sata"))
        disks, vols = [x for x in disks if x["name"] != old], [x for x in vols if x["name"] != old]
        if d["iso"]:
            disks.insert(place, was)
            vols.append(dict(name=was["name"], persistentVolumeClaim=dict(claimName=d["iso"]["id"], readOnly=True)))
        return f"Connect {d['iso']['name']}" if d["iso"] else "Take the CD out", dict(do="patch", domain=dict(devices=dict(disks=disks)), more=dict(volumes=vols)), show
    return "Delete the VM, its snapshots and its volumes", dict(do="delete"), f"kubectl delete vm {n} -n {ns}   # and its snapshots and volumes"


def _volume(s, ns, x):
    """With CDI installed, it chooses how the storage is best used. Without it, the most common way."""
    size = dict(resources=dict(requests=dict(storage=f"{x['gb']}Gi")), storageClassName=x["storage"])
    if x["importer"]:
        s.order("POST", f"{CDI}/namespaces/{ns}/datavolumes", dict(apiVersion=CDI[6:], kind="DataVolume", metadata=dict(name=x["name"], namespace=ns, annotations={"cdi.kubevirt.io/storage.bind.immediate.requested": "true"}), spec=dict(source=dict(blank={}), storage=size)))
    else:
        s.order("POST", f"{CORE}/namespaces/{ns}/persistentvolumeclaims", dict(apiVersion="v1", kind="PersistentVolumeClaim", metadata=dict(name=x["name"], namespace=ns), spec=dict(size, accessModes=["ReadWriteOnce"])))


def _no_volume(s, ns, name):
    for at in (f"{CDI}/namespaces/{ns}/datavolumes/{name}", f"{CORE}/namespaces/{ns}/persistentvolumeclaims/{name}"):       # the first one takes the second one with it
        try:
            if _get(s, at) is not None:
                s.order("DELETE", at)
        except Refused as e:
            if e.status not in (403, 404) or "/persistentvolumeclaims/" in at and e.status == 403:
                raise


@contextmanager
def _with_volume(s, ns, x):
    """A new volume, that goes away if what comes next is refused."""
    if x:
        _volume(s, ns, x)
    try:
        yield
    except (ConnectionFailure, NotPossible) as e:
        if x and not isinstance(e, NoAnswer):
            try:
                _no_volume(s, ns, x["name"])
            except ConnectionFailure as y:
                raise ConnectionFailure(f"{e} The new volume {x['name']} could not be deleted: {y}")
        raise


def _belongs(s, v, ns, n):
    """The volumes that go away with a VM. -> (those, the ones that somebody else uses)"""
    mine = {c for _, y in _disks(_spec(v, None)) if (c := _claim(y))} - {c for d, y in _disks(_spec(v, None)) if d.get("cdrom") and (c := _claim(y))}
    others = {c for x in s.list(f"{KV}/namespaces/{ns}", "virtualmachines", False) if x["metadata"]["name"] != n for _, y in _disks(_spec(x, None)) if (c := _claim(y))}
    return sorted(mine - others), sorted(mine & others)


def deleting(conn, secret, e):
    with session(conn, secret) as s:
        v, _, ns, n = _find(s, e["path"])
        left = _belongs(s, v, ns, n)[1]
    return [f"These volumes are also used by other VMs, so they are not deleted: {', '.join(left)}."] if left else []


def _change(s, o, limit):
    if o["do"] == "create":
        with _with_volume(s, o["ns"], o["disk"]):
            s.order("POST", f"{KV}/namespaces/{o['ns']}/virtualmachines", dict(apiVersion=KV[6:], kind="VirtualMachine", metadata=dict(name=o["name"], namespace=o["ns"]), spec=o["spec"]))
        try:
            follow(lambda: True if ((_get(s, f"{KV}/namespaces/{o['ns']}/virtualmachines/{o['name']}") or {}).get("status") or {}).get("printableStatus") in STATE else None, 30, "")       # until it has a state, nothing can be done with it
        except NoAnswer:
            pass
        return ""
    v, i, ns, n = _find(s, o["vm"])
    if v["metadata"]["uid"] != o["uid"]:
        raise NotPossible("That VM is no longer the one it was. Press \"Refresh\".")
    at = f"{KV}/namespaces/{ns}/virtualmachines/{n}"
    if o["do"] == "grow":
        c = f"{CORE}/namespaces/{ns}/persistentvolumeclaims/{o['claim']}"
        s.order("PATCH", c, dict(spec=dict(resources=dict(requests=dict(storage=f"{o['gb']}Gi")))))

        def grown():
            x = s.get(c)["status"]
            return True if _amount((x.get("capacity") or {}).get("storage")) >= o["gb"] * 2**30 or any(y["type"] == "FileSystemResizePending" for y in x.get("conditions") or []) else None
        follow(grown, min(limit, 600), "The storage has not expanded the volume in time. The cluster goes on trying.")
        return ""
    if i or _state(v) != "powered_off":
        raise NotPossible("The VM is no longer powered off. Nothing was done.")
    if o["do"] == "patch":
        spec = dict(template=dict(spec=dict(**(o.get("more") or {}), domain=o["domain"])))
        if o.get("without"):       # or the cluster would make it again
            spec["dataVolumeTemplates"] = [x for x in v["spec"].get("dataVolumeTemplates") or [] if x["metadata"]["name"] != o["without"]]
        with _with_volume(s, ns, o.get("disk")):
            s.order("PATCH", at, dict(metadata=dict(resourceVersion=o["version"]), spec=spec))       # only if nobody has changed it since it was read
        return ""
    volumes, api = _belongs(s, v, ns, n)[0], _snapshot_api(s)
    for x in s.optional(f"{api}/namespaces/{ns}", "virtualmachinesnapshots", False) if api else []:
        if _of(x, n):
            s.order("DELETE", f"{api}/namespaces/{ns}/virtualmachinesnapshots/{x['metadata']['name']}")
    s.order("DELETE", at)
    follow(lambda: True if _get(s, at) is None else None, limit, "Deleting it has not finished in time. The cluster goes on with it.")
    left = []
    for x in volumes:
        try:
            _no_volume(s, ns, x)
        except ConnectionFailure:
            left.append(x)
    return f"The VM was deleted, but these volumes could not be: {', '.join(left)}." if left else ""


# ---------- networks ----------
NADS = "/apis/k8s.cni.cncf.io/v1"


def _cni(x):
    """What a network says of itself: it is JSON inside the YAML."""
    try:
        j = json.loads((x.get("spec") or {}).get("config") or "{}")
        return next((p for p in j.get("plugins") or [] if isinstance(p, dict)), j) if isinstance(j, dict) else {}
    except (ValueError, TypeError):
        return {}


def networks(conn, secret):
    with session(conn, secret) as s:
        groups = {g["name"] for g in s.get("/apis").get("groups") or []}
        if "k8s.cni.cncf.io" not in groups:
            raise NotPossible("This cluster does not have Multus, so its VMs can only be on the pod network.")
        spaces, l = _spaces(s), s.list(NADS, "network-attachment-definitions")
    c = {_key(x): _cni(x) for x in l}
    bridges = sorted({x["bridge"] for x in c.values() if isinstance(x.get("bridge"), str) and x["bridge"]})
    return dict(on=[dict(id=x, name=f"The namespace {x}", vlan=True, _type="cnv-bridge" if "config.openshift.io" in groups else "bridge") for x in spaces], networks=[dict(id=k, name=k, vlan=int(x["vlan"]) if str(x.get("vlan") or "").isdigit() else 0, on=" ".join(str(x[y]) for y in ("type", "bridge") if x.get(y)), keep="") for k, x in c.items()],
                name=(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", SNAPSHOT_HELP), extra=dict(name="extra", label="Bridge of the nodes", like=r"[A-Za-z0-9._-]{1,15}", help="Enter the name of a Linux bridge that all the nodes have, like br1 (up to 15 characters).", known=bridges), note="The bridge has to exist already on the nodes that run VMs, over one of their NICs. On OpenShift it is made with the NMState operator.")


def network_order(op, d):
    if op == "net_delete":
        ns, _, n = d["network"]["id"].partition("/")
        return "Delete it", dict(at=d["network"]["id"]), f"kubectl delete network-attachment-definition {n} -n {ns}", []
    ns, c = d["on"]["id"], {"cniVersion": "0.3.1", "name": d["name"], "type": d["on"]["_type"], "bridge": d["extra"], "ipam": {}, **({"vlan": d["vlan"]} if d["vlan"] else {})}
    return f"Create it in {ns}, on the bridge {d['extra']}" + (f", with the VLAN {d['vlan']}" if d["vlan"] else ""), dict(at=f"{ns}/{d['name']}", config=c), f"kubectl create -n {ns} -f -   # a NetworkAttachmentDefinition", ["The cluster does not check that the bridge exists. A VM on a node without it does not start.", "Only the VMs of that namespace can use it."]


def network_perform(conn, secret, o, limit):
    ns, _, n = o["at"].partition("/")
    with session(conn, secret) as s:
        at = f"{NADS}/namespaces/{ns}/network-attachment-definitions"
        if o["lan"] == "net_delete":
            s.order("DELETE", f"{at}/{n}")
        else:
            s.order("POST", at, dict(apiVersion=NADS[6:], kind="NetworkAttachmentDefinition", metadata=dict(name=n, namespace=ns), spec=dict(config=json.dumps(o["config"]))))
    return ""


# ---------- moving it. If its node fails, the cluster itself starts it on another ----------
MOVES = ("powered_on",)
ANY = "any"


def _ready(n):
    return any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"].get("conditions") or [])


def moves(conn, secret, e, others):
    with session(conn, secret) as s:
        _, i, *_ = _find(s, e["path"])
        nodes = s.optional(CORE, "nodes", False)
    if not i:
        raise NotPossible("The VM is no longer running.")
    c = next((c for c in (i.get("status") or {}).get("conditions") or [] if c.get("type") == "LiveMigratable"), None)
    if c and c.get("status") == "False":
        raise NotPossible(f"KubeVirt cannot move this VM while it runs: {c.get('message') or c.get('reason')}")
    can = [n for n in nodes if (n["metadata"].get("labels") or {}).get("kubevirt.io/schedulable") == "true" and n["metadata"]["name"] != e["node"]]
    l = [dict(id=n["metadata"]["name"], name=n["metadata"]["name"], storages=None, why="That node does not take VMs now." if n.get("spec", {}).get("unschedulable") or not _ready(n) else "") for n in can]
    if nodes and not l:
        return dict(hosts=[], note="There is no other node that can run VMs.")
    return dict(hosts=[dict(id=ANY, name="the node the cluster chooses", storages=None, why="")] + sorted(l, key=lambda h: h["name"]), note="")


def move_order(conn, e, to, storage, way):
    ns, _, n = e["path"].partition("/")
    return "Move it", dict(vm=e["path"], uid=e["uid"], node="" if to["id"] == ANY else to["id"], was=e["node"]), f"virtctl migrate {n} -n {ns}" + ("" if to["id"] == ANY else f" --addedNodeSelector kubernetes.io/hostname={to['id']}"), []


WAIT = 90       # seconds for the cluster to find a node for it


def place_perform(conn, secret, o, limit, others):
    with session(conn, secret) as s:
        v, i, ns, n = _find(s, o["vm"])
        if v["metadata"]["uid"] != o["uid"] or not i or (i.get("status") or {}).get("nodeName") != o["was"]:
            raise NotPossible("The VM is no longer running where it was. Press \"Refresh\".")
        at = f"{KV}/namespaces/{ns}/virtualmachineinstancemigrations"
        labels = next(iter([(x["metadata"].get("labels") or {}).get("kubernetes.io/hostname") for x in [_get(s, f"{CORE}/nodes/{o['node']}")] if x]), None) if o["node"] else None
        if o["node"] and not labels:
            raise NotPossible("That node is no longer in the cluster.")
        try:       # strict: an older KubeVirt would ignore the node without saying so
            m = s.order("POST", f"{at}?fieldValidation=Strict", dict(apiVersion="kubevirt.io/v1", kind="VirtualMachineInstanceMigration", metadata=dict(generateName="allvisor-", namespace=ns), spec=dict(vmiName=n, **({"addedNodeSelector": {"kubernetes.io/hostname": labels}} if o["node"] else {}))))["metadata"]["name"]
        except Refused as e:
            if o["node"] and "addedNodeSelector" in str(e):
                raise NotPossible("This version of KubeVirt does not let the node be chosen. Choose that the cluster decides.")
            raise
        t0, asked = time.time(), []

        def ended():
            x = _get(s, f"{at}/{m}")
            st = (x or {}).get("status") or {}
            if x is None:       # it was withdrawn before beginning
                return "gone"
            if st.get("phase") in ("Succeeded", "Failed"):
                return (st.get("migrationState") or {}).get("failureReason") or "It gave no reason." if st["phase"] == "Failed" else "ok"
            if st.get("phase") in (None, "", "Pending", "Scheduling") and time.time() - t0 > WAIT and not asked:
                asked.append(1)
                s.order("DELETE", f"{at}/{m}")
            return None
        r = follow(ended, limit, "The move has not finished in time. The cluster goes on with it.")
        if r != "ok":
            raise ConnectionFailure("It was not moved, and it keeps running where it was. " + ("The cluster did not find a node for it: the others may not have enough free memory, or a processor that is too different." if asked else r))
    return ""


def order(e, op, d, o=None):
    if op == "vm_create":
        return _configure(None, op, d, o)
    s, (ns, _, n) = d.get("snapshot") or {}, e["path"].partition("/")
    if e["_busy"]:
        raise NotPossible(f"The cluster is doing something else with this VM ({e['_busy']}). Wait for it to finish.")
    if op in machines.OPS:
        text, x, show = _configure(e, op, d, o)
        return text, dict(x, vm=e["path"], uid=e["uid"], version=e["_version"]), show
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
    if op == "vm_create":
        yield "Its disk is a volume of the cluster, which some storages only make when the VM starts for the first time."
        return
    if op == "disk_remove" and d["disk"]["_claim"]:
        yield f"The data is not deleted: it stays in the volume {d['disk']['_claim']}." + (" But that volume was made together with the VM, so it is deleted with it." if d["disk"]["_claim"] in e["_made_with_it"] else "")
    if op == "disk_expand":
        yield "The storage has to allow it. The VM sees the new size after it is powered off and on, if this KubeVirt has the function ExpandDisks turned on or the volume is of the block kind."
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
        if o["do"] == "create" or "version" in o:
            return _change(s, o, limit)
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
            follow(lambda: True if now() == "Stopped" else None, max(limit, o["grace"] + 120), late)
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
