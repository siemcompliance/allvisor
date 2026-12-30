"""Proxmox networks and storage through its official API: permissions, reading and change plans.

Proxmox does not undo by itself a network change that cuts it off. That is why nothing that carries its
management IP is touched here: neither the bridge, nor the bond, nor the NICs underneath.
"""
import hashlib
import ipaddress
import re
import shlex
import socket
import time

from . import copies
from .esxi_config import NotPossible, _integer, _p, _plan, _server, size_text
from .proxmox import NoAnswer, api, send
from .ssh import ConnectionFailure

VMS = ("VM.Audit,VM.PowerMgmt,VM.Snapshot,VM.Snapshot.Rollback,VM.Console,VM.Allocate,VM.Config.CDROM,VM.Config.CPU,VM.Config.Disk,"
      "VM.Config.HWType,VM.Config.Memory,VM.Config.Network,VM.Config.Options")
ROLES = {"PanelNetworkStorage": "Sys.Audit,Sys.Modify,Datastore.Audit,Datastore.Allocate,Datastore.AllocateSpace,Datastore.AllocateTemplate", "PanelDisks": "Sys.Modify",
         "PanelVMs": VMS, "PanelVMNetworks": "SDN.Audit,SDN.Use"}
ACL = [("/nodes", "PanelNetworkStorage", 1), ("/storage", "PanelNetworkStorage", 1), ("/", "PanelDisks", 0), ("/vms", "PanelVMs", 1), ("/sdn", "PanelVMNetworks", 1)]
# Names used by versions before 1.0: their assignments are cleaned up when granting or withdrawing.
OLD_ACL = [("/nodes", "PanelRedAlmacen"), ("/storage", "PanelRedAlmacen"), ("/", "PanelDiscos"), ("/vms", "PanelMV"), ("/sdn", "PanelRedesMV")]
PERMISSIONS = [
    dict(privilege="Sys.Modify", where="/nodes", purpose="Create and change bridges, bonds, VLANs and NICs of the nodes. Proxmox includes in it other node settings, such as DNS or time, which the panel does not use."),
    dict(privilege="Datastore.Allocate", where="/storage", purpose="Add and remove storages, and look for NFS folders and iSCSI arrays."),
    dict(privilege="Datastore.AllocateTemplate", where="/storage", purpose="Upload the boot image of the S3 gateways."),
    dict(privilege="Sys.Modify", where="/ (not inherited)", purpose="Prepare an empty local disk. Proxmox asks for this permission at the root."),
    dict(privilege="VM.PowerMgmt, VM.Snapshot and VM.Console", where="/vms", purpose="Power VMs on and off, take snapshots, revert to them and see their screen."),
    dict(privilege="VM.Allocate and VM.Config", where="/vms", purpose="Create and delete VMs, and change their CPU, memory, disks, network, CD and options."),
    dict(privilege="Datastore.AllocateSpace and SDN.Use", where="/storage and /sdn", purpose="Store the disks of new VMs and connect them to the bridges."),
    dict(privilege="Sys.Audit and Datastore.Audit", where="/nodes and /storage", purpose="Keep reading what it already reads.")]
MIN_LVM = (9, 1, 16)     # from this version on, Proxmox refuses to initialize a LUN with data
BOND = {"active-backup": "One active and the others standby", "802.3ad": "LACP (802.3ad); requires configuring it on the switch", "balance-xor": "Fixed spread by hash",
        "balance-albedo": "Adaptive spread, without configuring the switch", "balance-tlb": "Adaptive spread, outgoing only", "balance-rr": "Round robin", "broadcast": "All at once"}
KEYS = ("type", "autostart", "bridge_ports", "bridge_vlan_aware", "bridge_vids", "slaves", "bond_mode", "bond-primary", "bond_xmit_hash_policy", "vlan-raw-device", "vlan-id", "vrf", "ip-forward",
          "gateway", "cidr", "gateway6", "cidr6", "mtu", "comments", "comments6")
IFACE = r"[a-z][a-z0-9_]{1,14}"


# ---------- permissions ----------
def permissions(conn, token):
    """What can the token already do? Proxmox itself is asked."""
    def en(r):
        return api(conn, token, "GET", "/access/permissions", dict(path=r)).get(r) or {}
    n, s, v = en("/nodes"), en("/storage"), en("/vms")
    return dict(network="Sys.Modify" in n, storage_name="Datastore.Allocate" in s, disks="Sys.Modify" in en("/"), iso="Datastore.AllocateTemplate" in s,
                vm=all(p in v for p in VMS.split(",")) and "Datastore.AllocateSpace" in s and "SDN.Use" in en("/sdn"))


def permissions_command(user, remove=False):
    """The same, for those who prefer to run it in the Proxmox console."""
    u = shlex.quote(user)
    o = [] if remove else [f"pveum role add {r} -privs {shlex.quote(p.replace(',', ' '))}" for r, p in ROLES.items()]
    for path, r, h in ACL:
        for who in (f"-token {u}", f"-user {user.split('!')[0]}"):
            o.append(f"pveum acl {'delete' if remove else 'modify'} {path} {who} -role {r}" + ("" if remove else f" -propagate {h}"))
    return "\n".join(o)


def expand(p, user, remove=False):
    """p: session opened with root. Gives or withdraws the permissions to the token's user and to the token."""
    roles = {r["roleid"]: r for r in p("GET", "/access/roles")}
    if not remove:
        for r, privs in ROLES.items():
            if r in roles:
                p("PUT", f"/access/roles/{r}", dict(privs=privs))
            else:
                p("POST", "/access/roles", dict(roleid=r, privs=privs))
    for path, r, h, erase in [(*x, remove) for x in ACL] + [(path, r, 1, True) for path, r in OLD_ACL]:
        if erase and r not in roles:
            continue
        for who in (dict(users=user.split("!")[0]), dict(tokens=user)):
            p("PUT", "/access/acl", dict(path=path, roles=r, propagate=h, **who, **({"delete": 1} if erase else {})))
    return [f"The token {user} is read-only again."] if remove else [f"Roles {' and '.join(ROLES)} assigned to {user}."]


# ---------- reading ----------
def _ips(address):
    try:
        return {x[4][0] for x in socket.getaddrinfo(address, None)}
    except OSError:
        return set()


def _ports(i):
    if i.get("type") == "vlan" or "." in i["iface"]:
        return [i.get("vlan-raw-device") or i["iface"].split(".")[0]]
    return " ".join(str(i.get(k) or "") for k in ("bridge_ports", "slaves", "ovs_ports", "ovs_bonds")).split()


def _management(networks, ips):
    """Interfaces the node's IP depends on. If it is not known which one it is, all those that have an IP."""
    ip = lambda i: str(i.get("cidr") or i.get("address") or "").split("/")[0]
    root = {i["iface"] for i in networks if ip(i) in ips or i.get("gateway") or i.get("gateway6")}
    if not any(ip(i) in ips for i in networks):
        root |= {i["iface"] for i in networks if ip(i) or i.get("cidr6")}
    by = {i["iface"]: i for i in networks}
    queue, seen = list(root), set()
    while queue:
        n = queue.pop()
        if n not in seen:
            seen.add(n)
            queue += _ports(by[n]) if n in by else []
    return seen


def read(conn, token):
    """Everything the screen needs. What a powered-off node cannot give is left out."""
    g = lambda path, d=None, **k: api(conn, token, "GET", path, d, **k)
    ips = {x["name"]: x.get("ip") for x in g("/cluster/status") if x.get("type") == "node"}
    nodes = []
    for n in sorted(g("/nodes"), key=lambda x: x["node"]):
        nn = n["node"]
        if n.get("status") != "online":
            nodes.append(dict(name=nn, off_state=True, networks=[], disks=[]))
            continue
        r = g(f"/nodes/{nn}/network", whole=True)
        networks = r["data"]
        theirs = {ips.get(nn)} | (_ips(conn["address"]) if len(ips) <= 1 else set())
        ges = _management(networks, theirs - {None})
        used_all = {p: i["iface"] for i in networks if i.get("type") in ("bridge", "bond", "OVSBridge", "OVSBond") for p in _ports(i)}
        try:
            disks = [dict(id=x.get("by_id_link") or x["devpath"], path=x["devpath"], total=int(x.get("size") or 0), model=x.get("model") or "", serial=x.get("serial") or "",
                           type=x.get("type") or "", usage=x.get("used") or "") for x in g(f"/nodes/{nn}/disks/list", dict(skipsmart=1), timeout=40)]
        except ConnectionFailure:
            disks = []
        nodes.append(dict(name=nn, pending=bool((r.get("changes") or "").strip()), disks=disks, networks=[
            {**{k: i.get(k) for k in KEYS}, "name": i["iface"], "active": bool(i.get("active")), "management": i["iface"] in ges, "inside": used_all.get(i["iface"]), "ports": _ports(i)}
            for i in networks if i.get("type") in ("bridge", "bond", "vlan", "eth", "OVSBridge", "OVSBond", "OVSIntPort")]))
    sto = [dict(name=x["storage"], type=x["type"], content=x.get("content") or "", shared=bool(int(x.get("shared") or 0)) or x["type"] in ("nfs", "iscsi", "cifs", "pbs", "rbd", "cephfs"), nodes=x.get("nodes") or "",
                disabled=bool(int(x.get("disable") or 0)), where=x.get("server") and f"{x['server']}:{x.get('export', '')}" or x.get("portal") or x.get("vgname") or x.get("path") or "", target=x.get("target"),
                base=x.get("base"), vg=x.get("vgname")) for x in g("/storage")]
    return dict(type="proxmox", permissions=permissions(conn, token), nodes=nodes, storages=sto, bond=BOND)


def browse(conn, token, d):
    """Reads that depend on what the person types: what an NFS server or an array offers, and which LUNs there are."""
    n, q = _node(conn, token, d.get("node")), d.get("what")
    if q == "nfs":
        return [dict(path=x["path"], options=x.get("options") or "") for x in api(conn, token, "GET", f"/nodes/{n}/scan/nfs", dict(server=_server(d.get("server_name"), "The NFS server")), timeout=40)]
    if q == "iscsi":
        return [dict(target=x["target"], portal=x["portal"]) for x in api(conn, token, "GET", f"/nodes/{n}/scan/iscsi", dict(portal=_portal(d)), timeout=40)]
    if q == "lun":
        sto = api(conn, token, "GET", "/storage")
        used_all = {x["base"]: x["storage"] for x in sto if x.get("base")}
        return [dict(id=x["volid"], total=int(x.get("size") or 0), lun=_lun(x["volid"]), used=used_all.get(x["volid"]))
                for x in api(conn, token, "GET", f"/nodes/{n}/storage/{_id(d.get('storage_name'))}/content", timeout=60)]
    raise NotPossible("Unknown search.")


def _lun(v):
    m = re.search(r":\d+\.\d+\.(\d+)\.", v)
    return int(m[1]) if m else None


# ---------- validation ----------
def _id(v):
    v = str(v or "").strip()
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]{0,40}[A-Za-z0-9]", v):
        raise NotPossible("The name must start with a letter and have only letters, numbers, dots and hyphens.")
    return v


def _node(conn, token, v):
    if v not in [x["node"] for x in api(conn, token, "GET", "/nodes")]:
        raise NotPossible("Choose a node from the list.")
    return v


def _portal(d):
    return f"{_server(d.get('address'), 'The address of the storage array')}:{_integer(d.get('port') or 3260, 1, 65535, 'The port')}"


def _call(text, method, path, data=None, undo=()):
    """One step: one API call, shown as its equivalent command."""
    data = {k: v for k, v in (data or {}).items() if v is not None}
    o = {"POST": "create", "PUT": "set", "DELETE": "delete"}[method]
    return _p(text, [method, path, data], [list(x) for x in undo], f"pvesh {o} {path}" + "".join(f" --{k} {shlex.quote(str(v))}" for k, v in data.items()))


def _configs(conn, token):
    """(name, node, configuration) of each VM and container on Proxmox."""
    r = []
    for x in api(conn, token, "GET", "/cluster/resources", dict(type="vm")):
        r.append((x.get("name") or str(x["vmid"]), x["node"], api(conn, token, "GET", f"/nodes/{x['node']}/{x['type']}/{x['vmid']}/config")))
    return r


def _ready(l):
    return ", ".join(l[:8]) + ("…" if len(l) > 8 else "")


# ---------- networks ----------
def _use_it(conn, token, node, bridge):
    return [n for n, nn, c in _configs(conn, token) if nn == node and any(re.fullmatch(r"net\d+", k) and f"bridge={bridge}" in str(v).split(",") for k, v in c.items())]


def _network(conn, token, e, d):
    n = next((x for x in e["nodes"] if x["name"] == d.get("node")), None)
    if not n or n.get("off"):
        raise NotPossible("That node is not available.")
    if not e["permissions"]["network"]:
        raise NotPossible("The panel can only read on this Proxmox. Press \"Permissions\" to give it write access.")
    if n["pending"]:
        raise NotPossible("There are network changes made in Proxmox on this node that have not been applied. Apply or discard them there first, because they would go together.")
    return n


def _body(n, d, own=None):
    """Complete configuration of the interface, already checked."""
    by = {r["name"]: r for r in n["networks"]}
    before = by.get(own) or {}
    type = before.get("type") or d.get("kind")
    c = dict(type=type, autostart=1, mtu=None, cidr=None, comments=None)
    if d.get("mtu"):
        c["mtu"] = _integer(d["mtu"], 1280, 9216, "The MTU")
    if d.get("remark"):
        t = str(d["remark"]).strip()
        if len(t) > 100 or re.search(r"[\x00-\x1f]|<%|\$\{", t):
            raise NotPossible("The comment must be a single line of up to 100 characters.")
        c["comments"] = t + "\n"
    if str(d.get("cidr") or "").strip():
        try:
            i = ipaddress.IPv4Interface(str(d["cidr"]).strip())
            if "/" not in d["cidr"] or i.network.prefixlen < 31 and i.ip in (i.network.network_address, i.network.broadcast_address):
                raise ValueError
        except ValueError:
            raise NotPossible("Enter the IP with its prefix, for example 10.0.20.12/24.")
        for r in n["networks"]:
            if r["name"] != own and r["cidr"] and ipaddress.IPv4Interface(r["cidr"]).network.overlaps(i.network):
                raise NotPossible(f"That network is already on {r['name']} ({r['cidr']}). Two interfaces on the same network can cut the node off.")
        c["cidr"] = str(i)
    ps = list(dict.fromkeys(str(x) for x in d.get("ports") or []))
    if type in ("bridge", "bond"):
        for p in ps:
            r = by.get(p)
            if not r or r["type"] not in (("eth",) if type == "bond" else ("eth", "bond", "vlan")):
                raise NotPossible(f"{p} cannot be used here.")
            if r["inside"] and r["inside"] != own:
                raise NotPossible(f"{p} is already in {r['inside']}.")
            if r["management"] and not (r["type"] == "eth" and p in before.get("ports", [])):
                raise NotPossible(f"{p} carries this node's management network. It cannot be used.")
            if r["cidr"]:
                raise NotPossible(f"{p} has an IP of its own ({r['cidr']}). Remove it first.")
    if type == "bridge":
        c.update(bridge_ports=" ".join(ps), bridge_vlan_aware=1 if d.get("vlan_aware") else None)
        if d.get("vlan_aware") and before.get("bridge_vids"):
            c["bridge_vids"] = before["bridge_vids"]
    elif type == "bond":
        m, h = d.get("mode"), d.get("teaming")
        if m not in BOND:
            raise NotPossible("Choose the bond mode.")
        if not ps:
            raise NotPossible("Choose the NICs of the bond.")
        if h and h not in ("layer2", "layer2+3", "layer3+4"):
            raise NotPossible("Choose a hash policy from the list.")
        c.update(slaves=" ".join(ps), bond_mode=m, bond_xmit_hash_policy=(h or "layer2") if m in ("802.3ad", "balance-xor") else None, **{"bond-primary": ps[0] if m == "active-backup" else None})
    elif type == "vlan" and not own:
        b, v = by.get(str(d.get("over"))), _integer(d.get("vlan"), 1, 4094, "The VLAN")
        if not b or b["type"] not in ("eth", "bond", "bridge"):
            raise NotPossible("Choose which interface the VLAN goes on.")
        c["_name"] = f"{b['name']}.{v}"
    elif type not in ("eth", "vlan"):
        raise NotPossible("Bridges, bonds and VLANs are created from here. Open vSwitch is configured in Proxmox.")
    return c


def _apply(node):
    return ["PUT", f"/nodes/{node}/network", {}]


WARN_NETWORK = "Proxmox reloads the network of the whole node when applying. The VMs may notice a short cut on the interfaces that change."


def network_create(conn, token, e, d):
    n = _network(conn, token, e, d)
    c = _body(n, d)
    name = c.pop("_name", None) or str(d.get("name") or "").strip()
    pat = {"bridge": r"vmbr\d{1,4}", "bond": r"bond\d{1,3}"}.get(c["type"], IFACE + r"\.\d{1,4}")
    if not re.fullmatch(pat, name):
        raise NotPossible({"bridge": "The bridge name must be vmbr and a number, for example vmbr1.", "bond": "The bond name must be bond and a number, for example bond0."}.get(c["type"], "Invalid name."))
    if name in [r["name"] for r in n["networks"]]:
        raise NotPossible(f"{name} already exists on this node.")
    if c["type"] == "vlan" and next(r for r in n["networks"] if r["name"] == d["over"])["type"] == "bridge" and not next(r for r in n["networks"] if r["name"] == d["over"])["bridge_vlan_aware"]:
        raise NotPossible(f"{d['over']} does not accept VLANs. Enable them on the bridge first, or put the VLAN on its NIC.")
    base, nn = f"/nodes/{n['name']}/network", n["name"]
    what = {"bridge": "the bridge", "bond": "the bond", "vlan": "the VLAN"}[c["type"]]
    return _plan(f"Create {what} {name} on {nn}", [
        _call(f"Define {what} {name}" + (f" with {c.get('bridge_ports') or c.get('slaves')}" if c.get("bridge_ports") or c.get("slaves") else ""), "POST", base, dict(iface=name, **c), [("DELETE", f"{base}/{name}", {}), _apply(nn)]),
        _call("Apply the node's network configuration", "PUT", base)],
        [WARN_NETWORK, c["type"] == "bridge" and not c["bridge_ports"] and "Without NICs, the bridge only connects the VMs of this node with each other.", c.get("bond_mode") == "802.3ad" and "Configure LACP on the ports of the physical switch first.",
         (c["mtu"] or 0) > 1500 and "The large MTU must also be configured on the physical switch and on the NICs.",
         len(e["nodes"]) > 1 and "To move VMs between nodes, create the same network on the others."])


def network_edit(conn, token, e, d):
    n = _network(conn, token, e, d)
    a = next((r for r in n["networks"] if r["name"] == d.get("name")), None)
    if not a:
        raise NotPossible("That interface no longer exists.")
    if a["management"]:
        raise NotPossible(f"{a['name']} carries the IP used to get into the node. Proxmox cannot undo by itself a change that cuts it off, so the panel does not touch it: change it from the server's console.")
    c = _body(n, d, a["name"])
    c.pop("_name", None)
    old = {k: a[k] for k in KEYS if a.get(k) not in (None, "")}
    new = {**old, **c}
    out = [k for k in old if k in c and new[k] in (None, "")]
    same = lambda x: {k: str(v).strip() for k, v in x.items() if v not in (None, "") and k != "autostart"}
    if same(new) == same(old):
        raise NotPossible("You have not changed anything.")
    new = {k: v for k, v in new.items() if v not in (None, "")}
    base, nn = f"/nodes/{n['name']}/network", n["name"]
    go_back = dict(old, **({"delete": ",".join(k for k in new if k not in old)} if set(new) - set(old) else {}))
    m = _use_it(conn, token, nn, a["name"]) if a["type"] == "bridge" else []
    return _plan(f"Change {a['name']} on {nn}", [
        _call(f"Save the new configuration of {a['name']}", "PUT", f"{base}/{a['name']}", dict(new, **({"delete": ",".join(out)} if out else {})), [("PUT", f"{base}/{a['name']}", go_back), _apply(nn)]),
        _call("Apply the node's network configuration", "PUT", base)], [WARN_NETWORK, m and f"This bridge is used by: {_ready(m)}."])


def network_delete(conn, token, e, d):
    n = _network(conn, token, e, d)
    a = next((r for r in n["networks"] if r["name"] == d.get("name")), None)
    if not a or a["type"] not in ("bridge", "bond", "vlan"):
        raise NotPossible("Only bridges, bonds and VLANs are deleted from here.")
    if a["management"]:
        raise NotPossible(f"{a['name']} carries the IP used to get into the node. It is not deleted from the panel.")
    over = [r["name"] for r in n["networks"] if a["name"] in r["ports"]]
    if over:
        raise NotPossible(f"It is used by {_ready(over)}. Change or delete that first.")
    m = _use_it(conn, token, n["name"], a["name"]) if a["type"] == "bridge" else []
    if m:
        raise NotPossible(f"These VMs use it: {_ready(m)}. Move them to another network first.")
    base = f"/nodes/{n['name']}/network"
    return _plan(f"Delete {a['name']} on {n['name']}", [
        _call(f"Remove {a['name']}", "DELETE", f"{base}/{a['name']}", None, [("POST", base, dict(iface=a["name"], **{k: a[k] for k in KEYS if a.get(k) not in (None, "")})), _apply(n["name"])]),
        _call("Apply the node's network configuration", "PUT", base)], [WARN_NETWORK, a["cidr"] and f"It has the IP {a['cidr']}. If a storage array or an NFS server is reached through it, they will no longer be visible."], erases=True)


# ---------- storage ----------
CONTENT = {"images": "VM disks", "rootdir": "containers", "iso": "ISO images", "backup": "backups", "vztmpl": "templates", "snippets": "snippets", "import": "imports"}


def _sto(e, d, what="storage_name"):
    if not e["permissions"][what]:
        raise NotPossible("The panel can only read on this Proxmox. Press \"Permissions\" to give it write access.")
    n = _id(d.get("name"))
    if n.lower() in [a["name"].lower() for a in e["storages"]]:
        raise NotPossible("There is already a storage with that name.")
    return n


def _cont(d, valid):
    c = [x for x in d.get("content") or [] if x in valid]
    if not c:
        raise NotPossible("Choose what it will be used for.")
    return ",".join(c)


def nfs_create(conn, token, e, d):
    n = _sto(e, d)
    srv, r = _server(d.get("server_name"), "The NFS server"), str(d.get("path") or "").strip()
    if not re.fullmatch(r"/[^\s'\"\\]{0,250}", r):
        raise NotPossible("The folder must start with /, for example /volume1/vm.")
    c = _cont(d, CONTENT)
    return _plan(f"Add the NFS storage {n}", [_call(f"Add {srv}:{r} for {', '.join(CONTENT[x] for x in c.split(','))}", "POST", "/storage", dict(type="nfs", storage=n, server=srv, export=r, content=c), [("DELETE", f"/storage/{n}", {})])],
                 ["Nothing in that folder is formatted or deleted. Proxmox creates its subfolders inside.", "The NFS server must give root write permission from each node's IP."])


def iscsi_create(conn, token, e, d):
    n, p, t = _sto(e, d), _portal(d), str(d.get("target") or "")
    if not re.fullmatch(r"(iqn|eui|naa)\.[\w.:+-]{1,220}", t, re.I):
        raise NotPossible("Choose a target from the array's list.")
    if any(a["target"] == t for a in e["storages"]):
        raise NotPossible("That target is already added.")
    return _plan(f"Connect to the array {n}", [_call(f"Connect the nodes to {t}", "POST", "/storage", dict(type="iscsi", storage=n, portal=p, target=t, content="none"), [("DELETE", f"/storage/{n}", {})])],
                 ["Connecting changes nothing on the LUNs and does not format them. Afterwards you choose a LUN to store VMs on it.", "The array must authorize each node's iSCSI name, which is in its file /etc/iscsi/initiatorname.iscsi.",
                  "If the array asks for CHAP, it must be configured in each node's console: the Proxmox API does not allow it."])


def _lvm_version(conn, token, e):
    for n in e["nodes"]:
        if n.get("off"):
            continue
        p = next((x for x in api(conn, token, "GET", f"/nodes/{n['name']}/apt/versions", timeout=30) if x.get("Package") == "libpve-storage-perl"), {})
        v = p.get("OldVersion") or p.get("Version") or ""
        if tuple(int(x) for x in re.findall(r"\d+", v)[:3]) < MIN_LVM:
            raise NotPossible(f"The node {n['name']} has version {v or 'unknown'} of the Proxmox storage. Before {'.'.join(map(str, MIN_LVM))} it could wipe a LUN with data without warning, so it must be updated first.")


def lvm_create(conn, token, e, d):
    n, b = _sto(e, d), str(d.get("lun") or "")
    a = next((x for x in e["storages"] if x["type"] == "iscsi" and b.startswith(x["name"] + ":")), None)
    node = d.get("node") if d.get("node") in [x["name"] for x in e["nodes"] if not x.get("off")] else next(x["name"] for x in e["nodes"] if not x.get("off"))
    v = a and next((x for x in api(conn, token, "GET", f"/nodes/{node}/storage/{a['name']}/content", timeout=60) if x["volid"] == b), None)
    if not v:
        raise NotPossible("That LUN no longer appears on the array.")
    u = next((x["name"] for x in e["storages"] if x["base"] == b), None)
    if u:
        raise NotPossible(f"That LUN is already used by {u}.")
    if a["content"] not in ("", "none"):
        m = [x for x, _, c in _configs(conn, token) if any(str(w).startswith(a["name"] + ":") for w in c.values())]
        raise NotPossible(f"{a['name']} gives its LUNs directly to the VMs" + (f" ({_ready(m)})" if m else "") + ". Remove that use in Proxmox first.")
    _lvm_version(conn, token, e)
    vg, c, finish = re.sub(r"[^A-Za-z0-9_]", "_", n), _cont(d, ("images", "rootdir")), re.sub(r"\W", "", b)[-6:]
    if vg in [x["vg"] for x in e["storages"]]:
        raise NotPossible("There is already an LVM group with that name.")
    return _plan(f"Create {n} on LUN {_lun(b)}", [_call(f"Prepare the LUN with LVM and share it between the nodes, for {', '.join(CONTENT[x] for x in c.split(','))}", "POST", "/storage",
                 dict(type="lvm", storage=n, base=b, vgname=vg, content=c, shared=1), [("DELETE", f"/storage/{n}", {})])],
                 [f"LUN {_lun(b)} will be initialized, {size_text(int(v.get('size') or 0))}. Identifier: {b.split(':', 1)[1]}.", "Proxmox first checks that it is empty and refuses if it finds data. Also compare the identifier yourself with the array's.",
                  "Do not use a LUN that an ESXi host already sees."], erases=True, confirm=dict(text=finish, asks=f"To confirm, type the last 6 letters or numbers of the identifier: {b.split(':', 1)[1]}"))


def disk_create(conn, token, e, d):
    n = _sto(e, d, "disks")
    node = next((x for x in e["nodes"] if x["name"] == d.get("node")), {})
    x = next((y for y in node.get("disks", []) if y["id"] == d.get("disk")), None)
    if not x:
        raise NotPossible("That disk no longer appears on the node.")
    if x["usage"]:
        raise NotPossible(f"That disk is already in use ({x['usage']}). The panel only prepares empty disks.")
    m = d.get("mode")
    if m not in ("lvmthin", "directory"):
        raise NotPossible("Choose how to prepare the disk.")
    typed = x["serial"][-6:] if len(x["serial"]) >= 4 else x["path"]
    return _plan(f"Prepare the disk {x['path']} of {node['name']}", [_call("Create on it " + ("an LVM-Thin, for VM disks and with snapshots" if m == "lvmthin" else "a folder with ext4, for disks, backups and ISO images") + f", and add it as {n}",
                 "POST", f"/nodes/{node['name']}/disks/{m}", dict(name=n, device=x["id"], add_storage=1, **({"filesystem": "ext4"} if m == "directory" else {})))],
                 [f"{x['model'] or x['path']} will be formatted, {size_text(x['total'])}, serial number {x['serial'] or 'unknown'}.", "Proxmox sees no partitions or file systems on it, and checks again before starting.",
                  "It is a disk of this node: the others do not see what you store on it."], erases=True, confirm=dict(text=typed, asks=f"To confirm, type {'the last 6 characters of the serial number: ' + x['serial'] if typed != x['path'] else 'the disk path: ' + typed}"))


def storage_remove(conn, token, e, d):
    if not e["permissions"]["storage_name"]:
        raise NotPossible("The panel can only read on this Proxmox. Press \"Permissions\" to give it write access.")
    a = next((x for x in e["storages"] if x["name"] == d.get("name")), None)
    if not a:
        raise NotPossible("That storage no longer exists.")
    n = a["name"]
    if n in ("local", "local-lvm", "local-zfs"):
        raise NotPossible(f"{n} comes with the Proxmox installation. It is not removed from the panel.")
    h = [x["name"] for x in e["storages"] if (x["base"] or "").startswith(n + ":")]
    if h:
        raise NotPossible(f"It is used by {_ready(h)}. Remove that first.")
    m = [x for x, _, c in _configs(conn, token) if any(re.match(re.escape(n) + ":", str(w)) for w in c.values())]
    if m:
        raise NotPossible(f"These VMs use it: {_ready(m)}. Move or change them first.")
    go_back = {k: v for k, v in next(x for x in api(conn, token, "GET", "/storage") if x["storage"] == n).items() if k not in ("digest", "base")}
    return _plan(f"Remove the storage {n}", [_call(f"Remove {n} from Proxmox", "DELETE", f"/storage/{n}", None, [("POST", "/storage", go_back)])],
                 ["It is only removed from the configuration: the data stays in place." + (" The sessions with the array close when each node restarts." if a["type"] == "iscsi" else ""), "VM snapshots that mention it will no longer find it."], erases=True)


OPS = {f.__name__: f for f in (network_create, network_edit, network_delete, nfs_create, iscsi_create, lvm_create, disk_create, storage_remove)}


def plan_op(conn, token, op, d):
    return OPS[op](conn, token, read(conn, token), d)


# ---------- running ----------
def call(conn, token, method, path, data, limit=900):
    """Makes the call and, if Proxmox leaves it in the background, waits for it to finish. -> text of the task"""
    return wait_for(conn, token, api(conn, token, method, path, data, timeout=120), limit)


def upload(conn, token, node, storage_name, name, data, content="iso", known=None):
    """Uploads an ISO or an image: its bytes, or the path of a file with its known checksum. Proxmox checks it before accepting it."""
    h = known or hashlib.sha256(data).hexdigest()
    wait_for(conn, token, send(conn, token, f"/nodes/{node}/storage/{storage_name}/upload", dict(content=content, **{"checksum-algorithm": "sha512" if len(h) == 128 else "sha256", "checksum": h}), name, data), 3600)


def wait_for(conn, token, r, limit):
    if not (isinstance(r, str) and r.startswith("UPID:")):
        return ""
    node, finish, lost = r.split(":")[1], time.time() + limit, None
    while time.time() < finish:
        time.sleep(0.2 if conn["demo"] else 1)
        try:
            t = api(conn, token, "GET", f"/nodes/{node}/tasks/{r}/status")
            lost = None
        except ConnectionFailure as e:      # there may be a gap when the network reloads
            lost = lost or time.time()
            if time.time() - lost > 90:
                raise NoAnswer(f"Proxmox stopped responding during the task: {e}")
            continue
        if t.get("status") == "stopped":
            s = t.get("exitstatus") or "?"
            if s != "OK" and not s.startswith("WARNINGS"):
                raise ConnectionFailure(f"Proxmox could not finish: {s}")
            return s
    raise NoAnswer("The Proxmox task did not finish in time.")


def execute(conn, token, steps, progress, limit=900):
    """-> (state, text)"""
    done_list = []
    for i, p in enumerate(steps, 1):
        copies.start()
        try:
            r = call(conn, token, *p["perform"], limit)
            done_list.append(p)
            progress(i, "Finished with warnings: see them in the Proxmox tasks." if r.startswith("WARNINGS") else "")
        except NoAnswer as e:
            return "uncertain", str(e)
        except ConnectionFailure as e:
            return _undo(conn, token, done_list, str(e))
    return "done", ""


def _undo(conn, token, done_list, reason):
    for p in reversed(done_list):
        for x in p["undo"]:
            try:
                call(conn, token, *x)
            except ConnectionFailure as e:
                return "uncertain", f"{reason}\nWhile going back, also: {e}"
    return "failed", reason
