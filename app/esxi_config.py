"""Networks and storage of an ESXi host: read what is there and plan each change.

This file changes nothing: it returns steps, each with its command and the command that undoes it. changes.py runs them.
Two rules: the interface the panel comes in through is never removed nor given another IP, and only a disk
that reads as empty is ever formatted.
"""
import csv
import hashlib
import io
import ipaddress
import re
import shlex
import shutil
import subprocess
from contextlib import contextmanager

from . import demo, ssh, system
from .migrator import Host

q = shlex.quote
DISKS = "/vmfs/devices/disks"
GUID_VMFS = "AA31E02A400F11DB9590000C2911D1B8"
TEAMING = {"portid": "By originating virtual port", "iphash": "By IP hash (requires EtherChannel on the switch)",
           "mac": "By source MAC", "explicit": "Fixed order: always the first active one"}
_TEAMING_READ = {"srcport": "portid", "srcmac": "mac"}
SERVICES = {"Management": "Management", "VMotion": "vMotion", "vSphereProvisioning": "Provisioning",
             "faultToleranceLogging": "Fault tolerance", "VSAN": "vSAN", "vSphereReplication": "Replication"}


class NotPossible(Exception):
    """The requested change is not valid or is dangerous. The text is shown as is."""


# ---------- talking to ESXi ----------
class Session:
    def __init__(self, conn, h):
        self.conn, self.h = conn, h

    def sh(self, script, timeout=60):
        """The script goes through standard input: neither passwords nor commands show up in this computer's processes."""
        try:
            p = subprocess.run(self.h.argv("sh -s"), input=("{\n" + script + "\n} </dev/null\n").encode(), capture_output=True,
                               timeout=timeout, **system.HIDDEN)
        except subprocess.TimeoutExpired:
            raise ssh.ConnectionFailure(f"{self.conn['address']} did not respond within {timeout} s.")
        if p.returncode == 255:
            raise ssh.ConnectionFailure(f"Could not get into {self.conn['address']} over SSH: {(p.stderr.decode(errors='replace').strip().splitlines() or ['no reply'])[-1]}")
        return p.returncode, p.stdout.decode(errors="replace").replace("\r\n", "\n")

    def upload(self, path, data):
        """Leaves a file on the ESXi host, whole and verified, or leaves nothing. data: its bytes, or the path of a file."""
        t = path + ".uploading"
        try:
            with io.BytesIO(data) if isinstance(data, bytes) else open(data, "rb") as f:
                h = hashlib.file_digest(f, "sha256").hexdigest()
                f.seek(0)
                p = subprocess.run(self.h.argv(f"cat > {q(t)}"), **(dict(input=data) if isinstance(data, bytes) else dict(stdin=f)), capture_output=True, timeout=900 if isinstance(data, bytes) else 4 * 3600, **system.HIDDEN)
        except subprocess.TimeoutExpired:
            raise ssh.ConnectionFailure(f"{self.conn['address']} takes too long to receive the image.")
        rc, s = self.sh(f"[ \"$({{ sha256sum {q(t)} || openssl dgst -sha256 -r {q(t)}; }} 2>/dev/null | cut -d' ' -f1)\" = {h} ] && mv -f {q(t)} {q(path)} && echo WHOLE || rm -f {q(t)}", 900)
        if p.returncode or "WHOLE" not in s:
            raise ssh.ConnectionFailure("The image did not arrive whole at the ESXi host. " + p.stderr.decode(errors="replace").strip()[-200:])


@contextmanager
def session(conn):
    """Always a new connection: that way it also checks that the server is still accessible."""
    if conn["demo"]:
        h = Host(ssh.target(conn))
        h.base[0] = str(demo.BIN / "ssh")
        try:
            yield Session(conn, h)
        finally:
            shutil.rmtree(h._dir, ignore_errors=True)
        return
    with ssh.agent(ssh.private_key()) as s:
        h = Host(ssh.target(conn), ssh.options(s))
        try:
            yield Session(conn, h)
        finally:
            h.close()


# ---------- reading ----------
TABLES = {"vsw": "network vswitch standard list", "pg": "network vswitch standard portgroup list", "vmk": "network ip interface list",
          "ip": "network ip interface ipv4 get", "nic": "network nic list", "dvs": "network vswitch dvs vmware list",
          "iad": "iscsi adapter list", "ist": "iscsi adapter discovery sendtarget list", "ise": "iscsi session list",
          "dev": "storage core device list", "path": "storage core path list", "ext": "storage vmfs extent list",
          "part": "storage core device partition list", "fs": "storage filesystem list", "nfs": "storage nfs list", "nfs41": "storage nfs41 list"}
ESSENTIAL = ("vsw", "pg", "vmk", "ip", "nic", "dev", "ext", "fs", "part")
BLOCKS = ("vsw", "vmk", "dev", "path")        # their values contain commas: better the "Field: value" line format
WITH_COMMAS = {"nic": "description", "pg": "name", "ext": "volumename", "fs": "volumename", "nfs": "share", "nfs41": "share"}
READ = "\n".join(f"echo '@@{k}'; esxcli {'' if k in BLOCKS else '--formatter=csv '}{v} 2>&1 || echo '@@!'" for k, v in TABLES.items()) + r"""
echo '@@ssh'; echo "$SSH_CONNECTION"
echo '@@vc'; vim-cmd hostsvc/hostsummary 2>/dev/null | grep -i managementServerIp
echo '@@isw'; esxcli iscsi software get 2>/dev/null
for i in $(esxcli --formatter=csv network ip interface list | tr ',' '\n' | grep -E '^vmk[0-9]+$' | sort -u); do echo "@@tag $i"; esxcli network ip interface tag get -i $i 2>/dev/null; done
for i in $(esxcli --formatter=csv network nic list | tr ',' '\n' | grep -E '^vmnic[0-9]+$' | sort -u); do echo "@@auto $i"; esxcli network nic get -n $i 2>/dev/null | grep -i 'Auto Negotiation'; done
esxcli --formatter=csv network vswitch standard portgroup list >/dev/null
"""


class Row(dict):
    """esxcli headers change spaces and capitals depending on the version and format."""
    def __call__(self, *names, d=""):
        for n in names:
            v = self.get(re.sub(r"\W", "", n).lower())
            if v not in (None, ""):
                return v
        return d


def _key(k):
    return re.sub(r"\W", "", k).lower()


def _rows(t, text=None):
    """esxcli CSV. If a value has unquoted commas, the extra columns are given back to the text column."""
    l = list(csv.reader(io.StringIO(t.strip() + "\n")))
    if not l:
        return []
    head, r = [_key(k) for k in l[0]], []
    for f in l[1:]:
        is_extra = len(f) - len(head)
        if is_extra > 0 and text in head:
            i = head.index(text)
            f = f[:i] + [",".join(f[i:i + is_extra + 1])] + f[i + is_extra + 1:]
        r.append(Row({k: v.strip() for k, v in zip(head, f) if k}))
    return r


def _blocks(t):
    r = []
    for l in t.splitlines():
        if l.strip() and not l[0].isspace():
            r.append(Row(device=l.strip()))
        elif r and ":" in l:
            k, v = l.split(":", 1)
            r[-1][_key(k)] = v.strip()
    return r


def _ready(t):
    return [x.strip() for x in t.split(",") if x.strip()]


def _yes(t):
    return str(t).lower() in ("true", "1", "yes")


def _n(v, d=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return d


def read(conn, s=None):
    if s is None:
        with session(conn) as s:
            return read(conn, s)
    # NIC teaming is requested switch by switch, with the names from the first read
    rc, t = s.sh(READ, 120)
    sec = {}
    for b in re.split(r"^@@(?!!)", t, flags=re.M)[1:]:
        k, _, v = b.partition("\n")
        sec[k.strip()] = v
    bad_ones = [TABLES[k] for k in ESSENTIAL if k not in sec or "@@!" in sec[k]]
    if bad_ones:
        raise ssh.ConnectionFailure(f"ESXi did not answer \"esxcli {bad_ones[0]}\": {sec.get(next(k for k in TABLES if TABLES[k] == bad_ones[0]), '').replace('@@!', '').strip()[:200] or 'no reply'}")
    T = {k: [] if "@@!" in sec.get(k, "@@!") else _blocks(sec[k]) if k in BLOCKS else _rows(sec[k], WITH_COMMAS.get(k)) for k in TABLES}
    mine = (sec.get("ssh", "").split() + [""] * 4)[2]
    m = re.search(r'managementServerIp\s*=\s*"([^"]+)"', sec.get("vc", ""))
    ips = {f("Name"): f for f in T["ip"]}
    vmk = []
    for f in T["vmk"]:
        n, i = f("Name"), ips.get(f("Name"), Row())
        et = _ready(re.sub(r"^\s*Tags:\s*", "", sec.get("tag " + n, "").strip()))
        vmk.append(dict(name=n, group=f("Portgroup"), vds=f("VDS Name").replace("N/A", ""), mtu=_n(f("MTU"), 1500), mac=f("MAC Address"), is_active=_yes(f("Enabled", d="true")),
                        ip=i("IPv4 Address"), netmask=i("IPv4 Netmask"), type=i("Address Type", d="NONE").lower(), labels=et))
    by_ip = [v for v in vmk if mine and v["ip"] == mine]
    for v in vmk:       # if it is unknown which one the panel comes in through, all are protected
        v["management"] = v in by_ip or "Management" in v["labels"] or (not by_ip and not any("Management" in w["labels"] for w in vmk))
    groups = [dict(name=f("Name"), switch=f("Virtual Switch"), vlan=_n(f("VLAN ID")), clients=_n(f("Active Clients"))) for f in T["pg"]]
    gg = {v["group"] for v in vmk if v["management"]}
    for g in groups:
        g["management"] = g["name"] in gg
        g["vmk"] = [v["name"] for v in vmk if v["group"] == g["name"]]
    sw = [dict(name=f("Name"), mtu=_n(f("MTU"), 1500), uplinks=_ready(f("Uplinks"))) for f in T["vsw"]]
    if sw:
        rc, t = s.sh("\n".join(f"echo '@@'; esxcli network vswitch standard policy failover get -v {q(x['name'])} 2>/dev/null" for x in sw))
        for x, b in zip(sw, t.split("@@\n")[1:]):
            c = lambda k: (re.search(rf"^[ \t]*{k}:[ \t]*(.*?)[ \t]*$", b, re.M) or ["", ""])[1]
            rep = c("Load Balancing")
            x.update(teaming=_TEAMING_READ.get(rep, rep if rep in TEAMING else "portid"), actives=_ready(c("Active Adapters")), standby=_ready(c("Standby Adapters")),
                     unused=_ready(c("Unused Adapters")), read_done=bool(rep))
            if not rep:
                x["actives"] = list(x["uplinks"])
    for x in sw:
        x["management"] = any(g["management"] and g["switch"] == x["name"] for g in groups)
    nics = []
    for f in T["nic"]:
        n = f("Name")
        a = re.search(r"^\s*Auto Negotiation:\s*(\w+)", sec.get("auto " + n, ""), re.M | re.I)
        nics.append(dict(name=n, link=f("Link Status", "Link").lower() == "up", speed=_n(f("Speed")), duplex=f("Duplex").lower(), auto=_yes(a[1]) if a else True, mac=f("MAC Address"),
                         mtu=_n(f("MTU"), 1500), controller=f("Driver"), model=f("Description"), switch=next((x["name"] for x in sw if n in x["uplinks"]), None)))
    iad = next((f for f in T["iad"] if f("Driver") == "iscsi_vmk"), None)
    ways = {}
    for f in T["path"]:
        ways.setdefault(f("Device"), []).append(f)
    ext, part, nparte = {}, {}, {}
    for f in T["ext"]:
        ext.setdefault(f("Device Name"), []).append(f("Volume Name"))
        nparte[f("Device Name")] = _n(f("Partition"), 1)
    for f in T["part"]:
        if _n(f("Partition")) > 0:
            part[f("Device")] = part.get(f("Device"), 0) + 1
    disks = []
    for f in T["dev"]:
        i = f("Device") or f("Devfs Path").rsplit("/", 1)[-1]
        if f("Device Type", d="Direct-Access").replace(" ", "") != "Direct-Access" or not i:
            continue
        c = ways.get(i, [])
        tr = (c[0]("Transport") if c else "").lower()
        des = next((m[0] for p in c if (m := re.search(r"iqn\.[^,\s]+", p("Target Identifier")))), "")
        arr = _yes(f("Is Boot Device"))
        usage = "boot" if arr else "datastore" if ext.get(i) else "out" if _yes(f("Is Offline")) else "partitions" if part.get(i) else "free_space"
        disks.append(dict(id=i, name=f("Display Name"), total=_n(f("Size")) * 2**20, model=" ".join(filter(None, [f("Vendor"), f("Model")])), local=_yes(f("Is Local")), ssd=_yes(f("Is SSD")),
                           usb=_yes(f("Is USB")), transport=tr, lun=_n(c[0]("LUN"), None) if c else None, target=des, ways=len(c), usage=usage, parts=part.get(i, 0), piece=nparte.get(i), datastores=ext.get(i, []), vml=_ready(f("Other UIDs"))))
    ds = [dict(name=f("Volume Name"), uuid=f("UUID"), type=f("Type"), mounted=_yes(f("Mounted")), total=_n(f("Size")), free_space=_n(f("Free"))) for f in T["fs"]
          if f("Volume Name") and not re.match(r"BOOTBANK|OSDATA", f("Volume Name"))]
    remote = {f("Volume Name"): f"{f('Host', 'Host(s)')}:{f('Share')}" for f in T["nfs"] + T["nfs41"]}
    for d in ds:
        d["remote"] = remote.get(d["name"])
        d["disks"] = [i for i, n in ext.items() if d["name"] in n]
    return dict(type="esxi", enters_by=mine, vcenter=m[1] if m else None, vds=[f("Name") for f in T["dvs"]], switches=sw, groups=groups, vmk=vmk, nics=nics,
                iscsi=dict(is_active="true" in sec.get("isw", "").lower(), adapter=iad and iad("Adapter"), iqn=iad and iad("UID"),
                           targets=[f("Sendtarget", "Send Target", "Address") for f in T["ist"] if iad and f("Adapter") == iad("Adapter")], sessions=sorted({f("Target") for f in T["ise"] if f("Target")})),
                disks=disks, datastores=ds, teaming=TEAMING, services=SERVICES)


# ---------- validation pieces ----------
def _name(v, what, long=60, pattern=r"[\w .:()+-]+"):
    v = str(v or "").strip()
    if not v or len(v) > long or not re.fullmatch(pattern, v) or v[0] == "-":
        raise NotPossible(f"The name {what} accepts letters, numbers, spaces and . : ( ) + - _, up to {long} characters.")
    return v


def _integer(v, a, b, what):
    try:
        n = int(v)
    except (TypeError, ValueError):
        n = None
    if n is None or not a <= n <= b:
        raise NotPossible(f"{what} must be between {a} and {b}.")
    return n


def _server(v, what="The address"):
    v = str(v or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", v) or len(v) > 253:
        raise NotPossible(f"{what} must be a name or an IP.")
    return v


def _one(l, n, what):
    x = next((y for y in l if y.get("id", y.get("name")) == n), None)
    if not x:
        raise NotPossible(f"{what} \"{n}\" no longer exists. Read the server again.")
    return x


def _ip(d, e, own=None):
    """-> (ip, netmask, text) or (None, None, 'by DHCP')"""
    if d.get("dhcp"):
        return None, None, "by DHCP"
    try:
        i = ipaddress.IPv4Interface(f"{str(d.get('ip')).strip()}/{str(d.get('netmask')).strip()}")
    except ValueError:
        raise NotPossible("Enter a valid IP and netmask, for example 10.0.20.11 and 255.255.255.0.")
    if i.network.prefixlen < 31 and i.ip in (i.network.network_address, i.network.broadcast_address):
        raise NotPossible(f"{i.ip} is the network or broadcast address, not a machine's.")
    for v in e["vmk"]:
        if v["name"] != own and v["ip"] == str(i.ip):
            raise NotPossible(f"{i.ip} is already used by {v['name']}.")
    return str(i.ip), str(i.netmask), str(i)


def _same_network(ip, more, e, own=None):
    r = ipaddress.IPv4Interface(f"{ip}/{more}").network
    return [v["name"] for v in e["vmk"] if v["name"] != own and v["management"] and v["ip"] and ipaddress.IPv4Interface(f"{v['ip']}/{v['netmask'] or 32}").network.overlaps(r)]


def _vm_on(conn, group):
    return [v["name"] for v in conn["inv"].get("vms", []) if group in (v.get("networks") or [])]


def size_text(b):
    return f"{b / 1e12:.1f} TB".replace(".0", "").replace(".", ",") if b >= 1e12 else f"{b / 1e9:.0f} GB"


def _p(text, perform, undo="", show=None):
    return dict(text=text, perform=perform, undo=undo, show=show or perform)


def _plan(title, steps, warnings=(), risk=False, erases=False, confirm=None, then=()):
    return dict(title=title, steps=steps, warnings=[a for a in warnings if a], risk=risk, erases=erases, confirm=confirm, then=list(then))


N, SW, PG, VMK = "esxcli network", "esxcli network vswitch standard", "esxcli network vswitch standard portgroup", "esxcli network ip interface"
WARN_MANAGEMENT = "This change touches the network the panel uses to get into the server. If contact is lost, the server itself undoes it within a minute."


# ---------- networks ----------
def _machine(e, d, sw=None):
    """Requested active and standby NICs, checked."""
    act, res = [list(dict.fromkeys(str(x) for x in d.get(k) or [])) for k in ("actives", "standby")]
    if set(act) & set(res):
        raise NotPossible("A NIC cannot be active and standby at the same time.")
    for n in act + res:
        t = _one(e["nics"], n, "The NIC")
        if t["switch"] and t["switch"] != sw:
            raise NotPossible(f"{n} is already in {t['switch']}. Remove it from there first.")
    if d.get("teaming", "portid") not in TEAMING:
        raise NotPossible("Choose how to spread the traffic.")
    if d.get("teaming") == "iphash" and res:
        raise NotPossible("Teaming by IP hash does not accept standby NICs.")
    if res and not act:
        raise NotPossible("Leave at least one active NIC.")
    return act, res


def _policy(sw, act, res, rep):
    return (f"{SW} policy failover set -v {q(sw)} -a {q(','.join(act))}" + (f" -s {q(','.join(res))}" if res else "") + f" -l {rep}")


def switch_create(conn, e, d):
    n = _name(d.get("name"), "of the switch", 31, r"[\w.-]+")
    if any(x["name"].lower() == n.lower() for x in e["switches"]) or n in e["vds"]:
        raise NotPossible("There is already a switch with that name.")
    mtu, (act, res) = _integer(d.get("mtu", 1500), 1280, 9000, "The MTU"), _machine(e, d)
    p = [_p(f"Create the switch {n}", f"{SW} add -v {q(n)}", f"{SW} remove -v {q(n)}")]
    if mtu != 1500:
        p.append(_p(f"Set its MTU to {mtu}", f"{SW} set -v {q(n)} -m {mtu}"))
    p += [_p(f"Connect the NIC {u} to it", f"{SW} uplink add -v {q(n)} -u {u}") for u in act + res]
    if act and (res or d.get("teaming", "portid") != "portid"):
        p.append(_p(f"Teaming: {TEAMING[d.get('teaming', 'portid')].lower()}" + (f"; standby, {', '.join(res)}" if res else ""), _policy(n, act, res, d.get("teaming", "portid"))))
    return _plan(f"Create the switch {n}", p, [not act and "Without NICs, the switch only connects the VMs of this server with each other.",
                                             mtu > 1500 and "The large MTU must also be configured on the physical switch and on the storage array."])


def switch_edit(conn, e, d):
    x = _one(e["switches"], d.get("name"), "The switch")
    n = x["name"]
    mtu, (act, res), rep = _integer(d.get("mtu", x["mtu"]), 1280, 9000, "The MTU"), _machine(e, d, n), d.get("teaming", x["teaming"])
    height = [v["name"] for v in e["vmk"] if v["mtu"] > mtu and any(g["name"] == v["group"] and g["switch"] == n for g in e["groups"])]
    if height:
        raise NotPossible(f"{', '.join(height)} uses a larger MTU. Lower it on that interface first.")
    if x["management"] and not any(t["name"] in act and t["link"] for t in e["nics"]):
        raise NotPossible("This switch carries the server's management: it must keep at least one active NIC with link.")
    all_gateways, p = act + res, []
    if mtu != x["mtu"]:
        p.append(_p(f"MTU from {x['mtu']} to {mtu}", f"{SW} set -v {q(n)} -m {mtu}", f"{SW} set -v {q(n)} -m {x['mtu']}"))
    for u in all_gateways:
        if u not in x["uplinks"]:
            p.append(_p(f"Connect the NIC {u}", f"{SW} uplink add -v {q(n)} -u {u}", f"{SW} uplink remove -v {q(n)} -u {u}"))
    out = [u for u in x["uplinks"] if u not in all_gateways]
    changes = act != x["actives"] or res != x["standby"] or rep != x["teaming"]
    go_back = _policy(n, x["actives"], x["standby"], x["teaming"]) if x["actives"] else ""
    if changes and act:
        p.append(_p(f"Active: {', '.join(act)}. Standby: {', '.join(res) or 'none'}. {TEAMING[rep]}", _policy(n, act, res, rep), go_back))
    for u in out:     # when undoing, the NIC comes back and then the whole policy is restored
        p.append(_p(f"Disconnect the NIC {u}", f"{SW} uplink remove -v {q(n)} -u {u}", f"{SW} uplink add -v {q(n)} -u {u}" + (f"; {go_back}" if go_back else "")))
    if not p:
        raise NotPossible("You have not changed anything.")
    return _plan(f"Change the switch {n}", p, [x["management"] and WARN_MANAGEMENT, not all_gateways and "The VMs on this switch will be left without access to the network.",
                                               not x["read_done"] and "The current NIC teaming could not be read."], risk=x["management"])


def switch_delete(conn, e, d):
    x = _one(e["switches"], d.get("name"), "The switch")
    n, gs = x["name"], [g for g in e["groups"] if g["switch"] == d.get("name")]
    if gs:
        raise NotPossible(f"The switch has port groups: {', '.join(g['name'] for g in gs)}. Delete them first.")
    lap = "; ".join([f"{SW} add -v {q(n)}", f"{SW} set -v {q(n)} -m {x['mtu']}"] + [f"{SW} uplink add -v {q(n)} -u {u}" for u in x["uplinks"]])
    return _plan(f"Delete the switch {n}", [_p(f"Delete the switch {n}" + (f" and release {', '.join(x['uplinks'])}" if x["uplinks"] else ""), f"{SW} remove -v {q(n)}", lap)], erases=True)


def _new_portgroup(e, d):
    n = _name(d.get("group") or d.get("name"), "of the port group")
    if any(g["name"].lower() == n.lower() for g in e["groups"]):
        raise NotPossible("There is already a port group with that name on this server.")
    s = _one(e["switches"], d.get("switch"), "The switch")
    vlan = _integer(d.get("vlan") or 0, 0, 4095, "The VLAN")
    p = [_p(f"Create the port group {n} on {s['name']}", f"{PG} add -p {q(n)} -v {q(s['name'])}", f"{PG} remove -p {q(n)} -v {q(s['name'])}")]
    if vlan:
        p.append(_p(f"Set VLAN {vlan} on it" + (" (all of them, keeping the tag)" if vlan == 4095 else ""), f"{PG} set -p {q(n)} -v {vlan}"))
    return n, s, vlan, p


def portgroup_create(conn, e, d):
    n, s, vlan, p = _new_portgroup(e, d)
    return _plan(f"Create the port group {n}", p, ["To migrate VMs or use high availability, create a group with the same name on the other servers of the cluster."])


def portgroup_edit(conn, e, d):
    g = _one(e["groups"], d.get("name"), "The port group")
    vlan = _integer(d.get("vlan") or 0, 0, 4095, "The VLAN")
    if vlan == g["vlan"]:
        raise NotPossible("You have not changed anything.")
    m = _vm_on(conn, g["name"])
    return _plan(f"Change the VLAN of {g['name']}", [_p(f"VLAN from {g['vlan'] or 'untagged'} to {vlan or 'untagged'}", f"{PG} set -p {q(g['name'])} -v {vlan}", f"{PG} set -p {q(g['name'])} -v {g['vlan']}")],
                 [g["management"] and WARN_MANAGEMENT, m and f"The VMs of this group change network at once: {', '.join(m[:8])}{'…' if len(m) > 8 else ''}.",
                  not g["management"] and g["vmk"] and f"The network of {', '.join(g['vmk'])} also changes. If a datastore uses it, it could be lost."], risk=g["management"])


def portgroup_delete(conn, e, d):
    g = _one(e["groups"], d.get("name"), "The port group")
    if g["vmk"]:
        raise NotPossible(f"{', '.join(g['vmk'])} uses it. Delete that interface first.")
    m = _vm_on(conn, g["name"])
    if m or g["clients"]:
        raise NotPossible(f"Some VMs use it: {', '.join(m[:8]) or g['clients']}. Move them to another network first.")
    b = f"-p {q(g['name'])} -v {q(g['switch'])}"
    return _plan(f"Delete the port group {g['name']}", [_p("Delete it", f"{PG} remove {b}", f"{PG} add {b}; {PG} set -p {q(g['name'])} -v {g['vlan']}")], erases=True)


def vmk_create(conn, e, d):
    g, s, vlan, p = _new_portgroup(e, d)
    ip, more, t = _ip(d, e)
    mtu = _integer(d.get("mtu", 1500), 1280, 9000, "The MTU")
    if mtu > s["mtu"]:
        raise NotPossible(f"The MTU of {s['name']} is {s['mtu']}. Raise it on the switch first.")
    et = [x for x in d.get("services") or [] if x in SERVICES]
    n = next(f"vmk{i}" for i in range(256) if f"vmk{i}" not in {v["name"] for v in e["vmk"]})
    p.append(_p(f"Create the interface {n} in that group, with MTU {mtu}", f"{VMK} add -i {n} -p {q(g)} -m {mtu}", f"{VMK} remove -i {n}"))
    p.append(_p(f"Give it the IP {t}" if ip else "Request its IP by DHCP", f"{VMK} ipv4 set -i {n} " + (f"-t static -I {ip} -N {more}" if ip else "-t dhcp")))
    p += [_p(f"Enable the {SERVICES[x]} service", f"{VMK} tag add -i {n} -t {x}") for x in et]
    c = ip and _same_network(ip, more, e)
    return _plan(f"Create the interface {n}", p, ["Check that the IP is free: the panel cannot see it from here." if ip else None,
                                              c and f"It is on the same network as {', '.join(c)}, the management one. " + WARN_MANAGEMENT], risk=bool(c) or not ip)


def _vmk_loose(e, d):
    v = _one(e["vmk"], d.get("name"), "The interface")
    if v["management"]:
        raise NotPossible(f"{v['name']} is the management interface, the one the panel comes in through. Change it from the server's own console.")
    return v


def vmk_edit(conn, e, d):
    v = _vmk_loose(e, d)
    n, (ip, more, t), mtu, p = v["name"], _ip(d, e, d.get("name")), _integer(d.get("mtu", 1500), 1280, 9000, "The MTU"), []
    g = next((g for g in e["groups"] if g["name"] == v["group"]), None)
    s = g and next((s for s in e["switches"] if s["name"] == g["switch"]), None)
    if s and mtu > s["mtu"]:
        raise NotPossible(f"The MTU of {s['name']} is {s['mtu']}. Raise it on the switch first.")
    if (ip, more) != (v["ip"], v["netmask"]) if ip else v["type"] != "dhcp":
        before = f"-t static -I {v['ip']} -N {v['netmask']}" if v["type"] == "static" else "-t dhcp" if v["type"] == "dhcp" else "-t none"
        p.append(_p(f"IP from {v['ip'] or 'none'} to {t}", f"{VMK} ipv4 set -i {n} " + (f"-t static -I {ip} -N {more}" if ip else "-t dhcp"), f"{VMK} ipv4 set -i {n} {before}"))
    if mtu != v["mtu"]:
        p.append(_p(f"MTU from {v['mtu']} to {mtu}", f"{VMK} set -i {n} -m {mtu}", f"{VMK} set -i {n} -m {v['mtu']}"))
    if not p:
        raise NotPossible("You have not changed anything.")
    c = ip and _same_network(ip, more, e, n)
    return _plan(f"Change the interface {n}", p, ["If a storage array or an NFS server is reached through this interface, its datastores drop during the change, or for good if the IP is wrong.",
                                                c and f"It ends up on the same network as {', '.join(c)}, the management one. " + WARN_MANAGEMENT], risk=bool(c) or not ip)


def vmk_delete(conn, e, d):
    v = _vmk_loose(e, d)
    n = v["name"]
    lap = [f"{VMK} add -i {n} -p {q(v['group'])} -m {v['mtu']}"] + ([f"{VMK} ipv4 set -i {n} -t static -I {v['ip']} -N {v['netmask']}"] if v["type"] == "static" else [])
    return _plan(f"Delete the interface {n}", [_p(f"Delete {n}, with IP {v['ip'] or 'unassigned'}", f"{VMK} remove -i {n}", "; ".join(lap))],
                 ["If a storage array or an NFS server is reached through it, its datastores will no longer be visible.", "The port group stays."], erases=True)


def nic_edit(conn, e, d):
    t = _one(e["nics"], d.get("name"), "The NIC")
    speedText, n = str(d.get("speed")), t["name"]
    if speedText not in ("auto", "100", "1000", "2500", "5000", "10000", "25000", "40000", "50000", "100000"):
        raise NotPossible("Choose a speed from the list.")
    if (speedText == "auto" and t["auto"]) or (not t["auto"] and speedText == str(t["speed"])):
        raise NotPossible("You have not changed anything.")
    s = next((x for x in e["switches"] if x["name"] == t["switch"]), None)
    put = lambda v: f"{N} nic set -n {n} " + ("-a" if v == "auto" else f"-S {v} -D full")
    return _plan(f"Change the NIC {n}", [_p(f"Speed of {n}: " + ("negotiated with the physical switch" if speedText == "auto" else f"fixed at {speedText} Mb/s, full duplex"), put(speedText), put("auto" if t["auto"] else str(t["speed"])))],
                 ["The link drops for a moment. If the physical switch does not use the same speed, it does not come back.", s and s["management"] and WARN_MANAGEMENT], risk=bool(s and s["management"]))


# ---------- storage ----------
RESCAN = "esxcli storage core adapter rescan --all && vmkfstools -V && esxcli storage filesystem rescan"


def rescan_now(conn, e, d):
    return _plan("Look for new disks and datastores", [_p("Rescan all adapters", RESCAN)])


def iscsi_enable(conn, e, d):
    if e["iscsi"]["is_active"]:
        raise NotPossible("Software iSCSI is already enabled.")
    return _plan("Enable software iSCSI", [_p("Enable the ESXi iSCSI adapter", "esxcli iscsi software set --enabled=true", "esxcli iscsi software set --enabled=false")],
                 ["Afterwards you will see the server's name (IQN), which must be authorized on the storage array."])


def iscsi_target(conn, e, d):
    i = e["iscsi"]
    if not i["is_active"] or not i["adapter"]:
        raise NotPossible("Enable software iSCSI first.")
    dst = f"{_server(d.get('address'), 'The address of the storage array')}:{_integer(d.get('port') or 3260, 1, 65535, 'The port')}"
    if dst in i["targets"]:
        raise NotPossible("That array is already on the list. Use \"Find disks\" if you have added LUNs.")
    a, b = i["adapter"], "esxcli iscsi adapter discovery sendtarget"
    p = [_p(f"Add the array {dst} to the adapter {a}", f"{b} add -A {a} -a {dst}", f"{b} remove -A {a} -a {dst}")]
    u, sec = str(d.get("chap_user") or "").strip(), d.get("chap_password") or ""
    if u or sec:
        if not re.fullmatch(r"[\x21-\x7e]{1,223}", u) or not re.fullmatch(r"[\x20-\x7e]{12,16}", sec):
            raise NotPossible("CHAP needs a user and a secret of 12 to 16 characters, without accents.")
        o = f"{b} auth chap set -A {a} -a {dst} --direction=uni --level=required --authname={q(u)} --secret="
        p.append(_p(f"Authenticate with CHAP as {u}", o + '"$SECRET"', "", o + "••••••••"))
    p.append(_p("Ask the array what it offers and look for its LUNs", f"esxcli iscsi adapter discovery rediscover -A {a}; sleep 3; {RESCAN}"))
    return _plan(f"Connect to the array {dst.rsplit(':', 1)[0]}", p, [f"The array must authorize this server: {i['iqn']}." if i["iqn"] else None, "Connecting changes nothing on the LUNs and does not format them.",
                                                (u or sec) and "The panel does not store the CHAP secret, only ESXi does. While it is being configured, anyone with root on the host can see it."])


def iscsi_remove(conn, e, d):
    i, dst = e["iscsi"], d.get("name")
    if dst not in i["targets"]:
        raise NotPossible("That array is no longer on the list.")
    en = sorted({n for x in e["disks"] if x["transport"] == "iscsi" for n in x["datastores"]})
    if en:
        raise NotPossible(f"There are datastores on iSCSI LUNs on this server: {', '.join(en)}. Remove them first, so that no VM is cut off.")
    b = f"-A {i['adapter']} -a {q(dst)}"
    return _plan(f"Remove the array {dst}", [_p("Remove it from the list", f"esxcli iscsi adapter discovery sendtarget remove {b}", f"esxcli iscsi adapter discovery sendtarget add {b}")],
                 ["Open sessions close when ESXi restarts."], erases=True)


# A disk only counts as empty if it can be read, has no partitions, is not a VM's RDM and reads zeros in every sample.
PROBE = r"""probe() {
  P=%(p)s
  T=$(partedUtil getptbl "$P" 2>/dev/null) || { echo UNREADABLE; return; }
  L=$(echo "$T" | head -n 1)
  [ "$(echo "$T" | sed 1,2d | grep -c .)" = 0 ] || { echo PARTITIONS; return; }
  for f in /vmfs/volumes/*/*/*-rdm*.vmdk; do
    [ -e "$f" ] && for u in %(vml)s; do vmkfstools -q "$f" 2>/dev/null | grep -qi -- "$u" && { echo RDM; return; }; done
  done
  look() {
    [ "$(dd if="$P" bs=$1 skip=$2 count=$3 2>/dev/null | wc -c | tr -d ' ')" = $(($1*$3)) ] || { echo UNREADABLE; return 1; }
    [ "$(dd if="$P" bs=$1 skip=$2 count=$3 2>/dev/null | tr -d '\000' | wc -c | tr -d ' ')" = 0 ] || { echo DATA; return 1; }
  }
  case "$L" in gpt) look 512 34 2014 || return;; msdos) look 512 1 2047 || return;; *) look 1048576 0 1 || return;; esac
  for s in %(samples)s; do look 1048576 $s 1 || return; done
  echo EMPTY
}
"""
HAVE = {"PARTITIONS": "has partitions", "RDM": "is used directly by a VM (RDM)", "DATA": "contains data", "UNREADABLE": "cannot be read"}


def _probe(x):
    mb = x["total"] // 2**20
    m = sorted({1, 2, 3, *(mb * k // 16 for k in range(1, 16)), mb - 3} - {0})
    return PROBE % dict(p=q(f"{DISKS}/{x['id']}"), vml=" ".join(q(v) for v in [x["id"], *x["vml"]]), samples=" ".join(map(str, m)))


def vmfs_create(conn, e, d, s):
    x = _one(e["disks"], d.get("disk"), "The disk")
    n = _name(d.get("name"), "of the datastore", 42)
    if any(y["name"].lower() == n.lower() for y in e["datastores"]):
        raise NotPossible("There is already a datastore with that name on this server.")
    if x["usage"] != "free_space":
        raise NotPossible({"boot": "It is the ESXi boot disk.", "datastore": f"It already has the datastore {', '.join(x['datastores'])}.", "out": "The disk is offline."}.get(
            x["usage"], "That disk has partitions, and another server may be using it. The panel only formats empty disks."))
    if x["total"] < 1500 * 2**20 or x["total"] > 64 * 2**40:
        raise NotPossible("VMFS 6 needs a disk between 1.5 GB and 64 TB.")
    probe = _probe(x)
    r = (s.sh(probe + "probe", 180)[1].strip().splitlines() or ["UNREADABLE"])[-1]
    if r != "EMPTY":
        raise NotPossible(f"That disk {HAVE.get(r, HAVE['UNREADABLE'])}, and another server may be using it. The panel only formats empty disks. If it really is spare, wipe it first from the storage array.")
    P, v = f"{DISKS}/{x['id']}", q(n)
    p = [_p("Check again that the disk is still empty", probe + '[ "$(probe)" = EMPTY ] || { echo "The disk is no longer empty."; false; }', "", "(read the partition table and 20 samples of the disk)"),
         _p("Create a VMFS partition that takes the whole disk", f"partedUtil mklabel {q(P)} gpt && F=$(partedUtil getUsableSectors {q(P)} | awk '{{print $2}}') && [ \"$F\" -gt 2048 ] && partedUtil setptbl {q(P)} gpt \"1 2048 $F {GUID_VMFS} 0\"",
            f"partedUtil delete {q(P)} 1"),
         _p(f"Format it as VMFS 6 with the name {n}", f"vmkfstools -C vmfs6 -S {v} {q(P + ':1')}")]
    return _plan(f"Create the datastore {n}", p + [_p("Update the datastore list", "vmkfstools -V; true")],
                 [f"{x['name'] or x['id']} will be formatted, {size_text(x['total'])}. Identifier: {x['id']}." + (f" LUN {x['lun']}." if x["lun"] is not None and not x["local"] else ""),
                  not x["local"] and "Compare the identifier with the one on the storage array. Every server that will use this LUN must be authorized there."],
                 erases=True, confirm=dict(text=x["id"][-6:], asks=f"To confirm, type the last 6 characters of the identifier: {x['id']}"), then=["rescan_now"] if not x["local"] else [])


def nfs_create(conn, e, d):
    n, srv = _name(d.get("name"), "of the datastore", 42), _server(d.get("server_name"), "The NFS server")
    r, v4 = str(d.get("path") or "").strip(), str(d.get("version")) == "4.1"
    if not re.fullmatch(r"/[^\s'\"\\]{0,250}", r):
        raise NotPossible("The folder must start with /, for example /volume1/vm.")
    if any(y["name"].lower() == n.lower() for y in e["datastores"]):
        raise NotPossible("There is already a datastore with that name on this server.")
    o = "esxcli storage nfs41" if v4 else "esxcli storage nfs"
    return _plan(f"Add the NFS datastore {n}", [_p(f"Mount {srv}:{r} with NFS {'4.1' if v4 else '3'}" + (", read-only" if d.get("read_only") else ""),
                 f"{o} add {'--hosts' if v4 else '--host'}={q(srv)} --share={q(r)} --volume-name={q(n)}" + (" --readonly" if d.get("read_only") else ""), f"{o} remove --volume-name={q(n)}")],
                 ["Nothing in that folder is formatted or deleted.", "On the other servers of the cluster, use the same name, server, folder and version: otherwise they will see it as a different datastore.",
                  "The NFS server must grant root write permission from this ESXi host's IP."])


def ds_remove(conn, e, d, s):
    x = _one(e["datastores"], d.get("name"), "The datastore")
    n = x["name"]
    m = [v["name"] for v in conn["inv"].get("vms", []) if v["ds"] == n]
    if m:
        raise NotPossible(f"This server has VMs on it: {', '.join(m[:8])}{'…' if len(m) > 8 else ''}. Move or remove them first.")
    if x["remote"]:
        o = "esxcli storage nfs41" if "41" in x["type"].replace(".", "") else "esxcli storage nfs"
        srv, r = x["remote"].split(":", 1)
        return _plan(f"Remove the datastore {n}", [_p(f"Unmount {x['remote']} from this server", f"{o} remove --volume-name={q(n)}", f"{o} add {'--hosts' if '41' in o else '--host'}={q(srv)} --share={q(r)} --volume-name={q(n)}")],
                     ["The files stay on the NFS server, and the other ESXi hosts still see it."], erases=True)
    if not x["type"].upper().startswith("VMFS") or len(x["disks"]) != 1:
        raise NotPossible("Only single-disk VMFS datastores, or NFS ones, can be deleted here.")
    disk = _one(e["disks"], x["disks"][0], "The disk")
    if disk["usage"] == "boot":
        raise NotPossible("It is on the ESXi boot disk. It is not deleted from the panel.")
    listing = f"ls -A {q('/vmfs/volumes/' + n)}"
    rc, t = s.sh(listing + " || echo '?'")
    there_is = [f for f in t.splitlines() if f and not re.fullmatch(r"\.\w+\.sf", f)]
    if there_is:
        raise NotPossible(("vSphere uses it to monitor the servers. Remove it from its high availability first." if ".vSphere-HA" in there_is else
                         f"It is not empty: it contains {', '.join(there_is[:6])}{'…' if len(there_is) > 6 else ''}. The panel only deletes empty datastores."))
    if disk["parts"] != 1:
        raise NotPossible("That disk has more partitions besides the datastore's. The panel does not touch it.")
    P = f"{DISKS}/{disk['id']}"
    other_one = f'if {listing} | grep -qvE \'^\\.[A-Za-z0-9_]+\\.sf$\'; then echo "It is no longer empty."; false; else {listing} >/dev/null; fi'
    return _plan(f"Delete the datastore {n}", [_p("Check again that it is empty", other_one), _p("Unmount it", f"esxcli storage filesystem unmount -l {q(n)}", f"esxcli storage filesystem mount -l {q(n)}"),
                                              _p(f"Delete its partition on {disk['id']}", f"partedUtil delete {q(P)} {disk['piece']}"), _p("Update the datastore list", "vmkfstools -V; true")],
                 ["It is empty now, but if other servers see it, it disappears for all of them."], erases=True, confirm=dict(text=n, asks=f"To confirm, type the name of the datastore: {n}"),
                 then=["rescan_now"] if not disk["local"] else [])


OPS = {f.__name__: f for f in (switch_create, switch_edit, switch_delete, portgroup_create, portgroup_edit, portgroup_delete, vmk_create, vmk_edit, vmk_delete, nic_edit, rescan_now, iscsi_enable, iscsi_target,
                               iscsi_remove, vmfs_create, nfs_create, ds_remove)}


def plan_op(conn, op, d):
    with session(conn) as s:
        e = read(conn, s)
        f = OPS[op]
        r = f(conn, e, d, s) if op in ("vmfs_create", "ds_remove") else f(conn, e, d)
    if e["vcenter"]:
        r["warnings"].append(f"This server is managed by a vCenter ({e['vcenter']}). What you change here may clash with what it has configured.")
    return r


# ---------- running ----------
WAIT = 60
SETTLE = 6       # seconds between applying a change to the management network and trusting that contact is kept


def script(cid, steps, risk):
    """Runs whole on the ESXi host, detached from the connection. If something fails, it undoes what was done. With "risk", also if nobody confirms."""
    n = len(steps)
    perform = "\n".join(f"  {{ {p['perform']}\n  }} || return 1\n  N={i}; echo $N > $D/step" for i, p in enumerate(steps, 1))
    des = "\n".join(f"  if [ $N -ge {i} ]; then {{ {steps[i - 1]['undo']}\n  }}; fi" for i in range(n, 0, -1) if steps[i - 1]["undo"])
    return f"""D=/tmp/.panel-change-{cid}
umask 077; mkdir $D || exit 9
(
trap '' HUP PIPE INT TERM
N=0
undo() {{
  :
{des}
}}
attempt() {{
{perform}
}}
if attempt > $D/out 2>&1; then
  if [ {int(risk)} = 1 ]; then
    echo DONE > $D/state
    i=0
    while [ ! -e $D/ok ] && [ $i -lt {WAIT} ]; do sleep 1; i=$((i+1)); done
    if [ -e $D/ok ]; then echo CONFIRMED > $D/state; else undo >> $D/out 2>&1; echo UNDONE > $D/state; fi
  else echo CONFIRMED > $D/state; fi
else
  undo >> $D/undo 2>&1; echo FAILED > $D/state
fi
[ -x /sbin/auto-backup.sh ] && /sbin/auto-backup.sh
) </dev/null >/dev/null 2>&1 &
echo BEGINS"""
