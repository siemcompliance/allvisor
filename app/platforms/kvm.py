"""KVM on any Linux with libvirt, with its own "virsh" command over SSH and the panel's key. Nothing is installed on the server."""
import re
import secrets
import xml.etree.ElementTree as ET

from ..esxi_config import NotPossible, q, session
from ..proxmox import NoAnswer
from ..ssh import ConnectionFailure

NAME, PORT, TRANSPORT, NODES = "KVM (libvirt)", 22, "ssh", False
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete")
SNAPSHOT_MEMORY = "always"
SNAPSHOT_NAME, SNAPSHOT_HELP = r"[A-Za-z0-9][A-Za-z0-9 ._:+()-]{0,79}", "The name starts with a letter or a number, and has only letters, numbers, spaces and . _ : + ( ) - (up to 80)."
USER, USER_HELP = r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", "The user has only letters, numbers, dots, hyphens and underscores."
VIRSH = "LC_ALL=C virsh -q -c qemu:///system"
STATE = {"running": "powered_on", "idle": "powered_on", "blocked": "powered_on", "no state": "powered_on", "paused": "suspended", "pmsuspended": "suspended", "shut off": "powered_off", "crashed": "powered_off"}
UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def guide(key):
    return dict(intro="On the server, with the user the panel will use, run this so that it accepts the panel's key:",
                command=f"mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo 'restrict {key}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys",
                notes=["If the user is not root, it has to be in the libvirt group: sudo usermod -aG libvirt USER. On that server, being in that group is practically the same as being root.",
                       "It needs libvirt and its virsh command, which come with virt-manager, Cockpit and most guides for KVM."],
                where="On the server, with the command for its key type: ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub (or ssh_host_ed25519_key.pub).", user="root", user_help="root, or a user in the libvirt group.")


# ---------- talking to it ----------
def _ask(s, commands, timeout=60):
    """Many orders for a single virsh, which is much faster. -> [(output, went well)]

    virsh goes on after one that fails, and its errors go apart: the one after a mark belongs to that order.
    """
    m = "@@" + secrets.token_hex(8)
    text = "; ".join(f"echo {m}; {c}" for c in commands)
    rc, o = s.sh(f"command -v virsh >/dev/null || {{ echo NO-VIRSH; exit 0; }}\nx={q(text)}\n{VIRSH} \"$x\" 2>&1", timeout)
    if "NO-VIRSH" in o[:200]:
        raise ConnectionFailure(f"{s.conn['address']} does not have the virsh command. Install libvirt's client there: libvirt-clients on Debian and Ubuntu, libvirt-client on the Red Hat family.")
    parts = o.split(m)
    if len(parts) != len(commands) + 1:
        raise ConnectionFailure(f"libvirt does not answer on {s.conn['address']}: {_reason(o)}")
    return [p.strip("\n") for p in parts[1:]]


def _reason(o):
    l = [re.sub(r"^error:\s*", "", x).strip() for x in o.strip().splitlines() if x.startswith("error:")] or o.strip().splitlines()[-2:] or ["it gave no reason"]
    return " ".join(l)[:500]


def _xml(t):
    """None if it is an error, or something that no libvirt writes."""
    i = t.find("<")
    if i < 0 or t.startswith("error:") or "<!DOCTYPE" in t or "<!ENTITY" in t:
        return None
    try:
        return ET.fromstring(t[i:])
    except ET.ParseError:
        return None


def _state(t):
    """"paused (migration)" -> the VM is arriving from another server, or leaving: nobody should touch it."""
    m = re.match(r"([\w ]+?)(?: \(([^)]*)\))?$", t.strip().splitlines()[0] if t.strip() else "")
    if not m:
        return "unknown", ""
    if m[1] == "paused" and m[2] in ("migrating", "migration", "postcopy", "post-copy", "post-copy failed", "starting up", "saving", "snapshot", "from snapshot", "dumping", "creating snapshot"):
        return "unknown", m[2]
    return STATE.get(m[1], "unknown"), m[2] or ""


def _mb(x):
    return int(float(x.text) * {"b": 1, "bytes": 1, "KB": 1000, "k": 1024, "KiB": 1024, "MB": 10**6, "M": 2**20, "MiB": 2**20, "GB": 10**9, "G": 2**30, "GiB": 2**30, "TB": 10**12, "T": 2**40, "TiB": 2**40}.get(x.get("unit", "KiB"), 1024)) // 2**20 if x is not None else 0


def _source(d):
    """Where a disk is: a file, a device, a volume of a pool or a network disk."""
    s = d.find("source")
    if s is None:
        return ""
    return s.get("file") or s.get("dev") or s.get("dir") or (f"{s.get('pool')}/{s.get('volume')}" if s.get("volume") else f"{s.get('protocol')}:{s.get('name')}" if s.get("name") else "")


def _network(n):
    s = n.find("source")
    return (s.get("network") or s.get("bridge") or s.get("dev") or "") if s is not None else ""


def _what(x):
    """What the inventory and the VM have in common."""
    disks = [d for d in x.findall("devices/disk") if d.get("device", "disk") in ("disk", "lun")]
    return dict(name=x.findtext("name", ""), uid=x.findtext("uuid", "").lower(), cpus=int((x.find("vcpu").get("current") or x.findtext("vcpu")) if x.find("vcpu") is not None else 1), ram_mb=_mb(x.find("currentMemory") if x.find("currentMemory") is not None else x.find("memory"))), disks


SYSTEM = r"""echo "@@os"; sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d '"'
echo "@@host"; hostname 2>/dev/null || cat /proc/sys/kernel/hostname
echo "@@cpu"; sed -n 's/^model name[^:]*: *//p' /proc/cpuinfo | head -n 1
echo "@@threads"; grep -c ^processor /proc/cpuinfo
echo "@@mem"; sed -n 's/^MemTotal: *\([0-9]*\).*/\1/p' /proc/meminfo
echo "@@vendor"; cat /sys/class/dmi/id/sys_vendor 2>/dev/null
echo "@@model"; cat /sys/class/dmi/id/product_name 2>/dev/null
"""


def _number(t):
    return int(t) if t.strip().isdigit() else 0


def inventory(conn, secret=None):
    with session(conn) as s:
        h = dict((b.split("\n", 1) + [""])[:2] for b in s.sh(SYSTEM, 30)[1].split("@@") if b)
        h = {k: v.strip() for k, v in h.items()}
        ver, doms, pools, nets = _ask(s, ["version", "list --all --uuid", "pool-list --all --uuid", "net-list --all --uuid"])
        if doms.startswith("error:"):
            raise ConnectionFailure(f"libvirt does not answer on {conn['address']}: {_reason(doms)}")
        doms, pools, nets = ([u for u in t.split() if re.fullmatch(UUID, u)] for t in (doms, pools, nets))
        orders = [f"{c} {u}" for u in doms for c in ("domstate --reason", "dumpxml")] + [f"{c} {u}" for u in pools for c in ("pool-dumpxml", "pool-info --bytes")] + [f"net-dumpxml {u}" for u in nets]
        r = iter(_ask(s, orders, 180) if orders else [])
    vms, l, stores, networks = [], [(next(r), _xml(next(r))) for _ in doms], [], {}
    for _ in pools:
        x, i = _xml(next(r)), next(r)
        size = {k: int(v) for k, v in re.findall(r"^(\w+): *(\d+)$", i, re.M)}
        if x is not None:
            stores.append(dict(name=x.findtext("name", ""), uuid="", type=x.get("type", ""), free_space=size.get("Available", 0), total=size.get("Capacity", 0), _path=(x.findtext("target/path") or "").rstrip("/")))
    for _ in nets:
        x = _xml(next(r))
        if x is not None:
            b, v = x.find("bridge"), x.find("vlan/tag")
            networks[x.findtext("name", "")] = dict(name=x.findtext("name", ""), vlan=_number(v.get("id", "")) if v is not None else 0, switch=b.get("name", "") if b is not None else "")
    for t, x in l:
        if x is None:
            continue
        w, disks = _what(x)
        files = [_source(d) for d in disks]
        theirs = [n for n in map(_network, x.findall("devices/interface")) if n]
        for n in theirs:      # bridges of the system itself, that libvirt does not list
            networks.setdefault(n, dict(name=n, vlan=0, switch=""))
        vms.append(dict(w, ds=_pool(files[0] if files else "", stores), folder=w["uid"], path=w["uid"], state=_state(t)[0], so="", separate_memory=False, networks=theirs, disks=len(disks)))
    m = re.search(r"Running hypervisor: *(\S+) (\S+)", ver)
    return dict(version=f"KVM on {h.get('os') or 'Linux'}" + (f" ({m[1]} {m[2]})" if m else ""), machines=[dict(name=h.get("host") or conn["address"], cpu=h.get("cpu", ""), cores_per_socket=_number(h.get("threads", "")), signature=None, ram_mb=_number(h.get("mem", "")) // 1024, is_powered_on=True, vendor=h.get("vendor", ""), model=h.get("model", ""))],
                datastores=[{k: v for k, v in x.items() if k != "_path"} for x in stores], networks=list(networks.values()), vms=vms)


def _pool(path, stores):
    """The storage pool a disk is in. Many disks are in none, and then it is the folder."""
    named = next((x["name"] for x in stores if "/" in path and x["name"] == path.split("/")[0]), None)
    return named or max((x for x in stores if x["_path"] and path.startswith(x["_path"] + "/")), key=lambda x: len(x["_path"]), default=dict(name=path.rpartition("/")[0]))["name"]


def _date(t):
    return int(t) if t and t.isdigit() else None


def read(conn, secret, path):
    if not re.fullmatch(UUID, path):
        raise NotPossible("That VM is no longer on the server. Press \"Refresh\".")
    with session(conn) as s:
        st, x, blocks, ip, names, cur = _ask(s, [f"domstate --reason {path}", f"dumpxml {path}", f"domblkinfo {path} --all", f"domifaddr {path}", f"snapshot-list {path} --name", f"snapshot-current {path} --name"])
        x = _xml(x)
        if x is None:
            if "failed to get domain" in st:
                raise NotPossible("That VM is no longer on the server. Press \"Refresh\".")
            raise ConnectionFailure(f"libvirt does not answer on {conn['address']}: {_reason(st)}")
        names = [] if names.startswith("error:") else [n for n in names.splitlines() if n.strip()]
        more = _ask(s, [f"snapshot-dumpxml {path} --snapshotname {_v(n)}" for n in names] + [f"domifaddr {path} --source agent"])
        cur = "" if cur.startswith("error:") else cur.strip()
    w, disks = _what(x)
    state, why = _state(st)
    sizes = {p[0]: _number(p[1]) for p in (l.split() for l in blocks.splitlines()) if len(p) == 4 and p[1].isdigit()}
    by = {}
    for n, t in zip(names, more):
        y = _xml(t)
        if y is not None:
            m = y.find("memory")
            by[n] = dict(id=n, name=n, description=(y.findtext("description") or "").strip(), when_text=_date(y.findtext("creationTime")), memory=m is not None and m.get("snapshot") not in (None, "no"), parent=y.findtext("parent/name"), current=n == cur,
                         external=any(d.get("snapshot") == "external" for d in y.findall("disks/disk")))
    l = []

    def walk(parent, n):
        for y in sorted((y for y in by.values() if (y["parent"] if y["parent"] in by else None) == parent), key=lambda y: y["when_text"] or 0):
            l.append(dict(y, level=n))
            walk(y["id"], n + 1)
    walk(None, 0)
    ips = [m for t in (ip, more[-1]) for m in re.findall(r"\bipv4\s+(\d+(?:\.\d+){3})/", t) if not m.startswith("127.")]
    cd = next((d for d in x.findall("devices/disk") if d.get("device") == "cdrom"), None)
    boot, agent = x.find("os"), any(c.find("target") is not None and c.find("target").get("name") == "org.qemu.guest_agent.0" and c.find("target").get("state") == "connected" for c in x.findall("devices/channel"))
    lib = next((e.get("id", "") for e in x.iter() if e.tag.endswith("}os")), "")
    return dict(id=w["uid"], path=w["uid"], **w, state=state, so=lib.split("//")[-1].split("/", 1)[-1] if lib else "", firmware="efi" if boot is not None and (boot.get("firmware") == "efi" or boot.find("loader") is not None) else "bios", tools=agent or x.find("features/acpi") is not None, ip=list(dict.fromkeys(ips)),
                disks=[dict(key=d.find("target").get("dev"), file=_source(d), path=_source(d), bytes=sizes.get(d.find("target").get("dev"), 0), rdm=d.get("type") == "block" and _source(d).startswith("/dev/disk/"), cd=False, set=True) for d in disks if d.find("target") is not None],
                nics=[dict(key=(n.find("target").get("dev") if n.find("target") is not None else None) or f"net{k}", network=_network(n), vlan=_number(n.find("vlan/tag").get("id", "")) if n.find("vlan/tag") is not None else 0, model=n.find("model").get("type", "") if n.find("model") is not None else "", mac=n.find("mac").get("address", "") if n.find("mac") is not None else "") for k, n in enumerate(x.findall("devices/interface"))],
                cd=dict(key=cd.find("target").get("dev"), iso=_source(cd)) if cd is not None and cd.find("target") is not None else None, snapshots=l, locked=f"it is being moved or saved: {why}" if state == "unknown" and why else "", _why=why, _pm=st.startswith("pmsuspended"),
                _formats={d.find("driver").get("type") if d.find("driver") is not None else "" for d in disks if d.get("snapshot") != "no" and d.find("readonly") is None})


def _v(t):
    """A value for virsh, which has its own quotes: inside double ones, only \\ and " mean something."""
    return '"' + str(t).replace("\\", "\\\\").replace('"', '\\"') + '"'


# ---------- changes ----------
def order(e, op, d):
    s = d.get("snapshot") or {}
    if op.startswith("snap_"):
        if op != "snap_create" and s["external"]:
            raise NotPossible("That snapshot was made by another tool and keeps its disks in separate files. Manage it with that tool.")
        if op == "snap_create" and (not e["_formats"] or e["_formats"] - {"qcow2"}):
            raise NotPossible("libvirt only takes this kind of snapshot of VMs whose disks are all qcow2.")
    v = {"vm_power_on": ("dompmwakeup", "Wake it up") if e["_pm"] else ("resume", "Resume it") if e["state"] == "suspended" else ("start", "Start it"), "vm_shutdown": ("shutdown", "Ask the system to shut down"), "vm_reboot": ("reboot", "Ask the system to restart"), "vm_suspend": ("suspend", "Pause it"),
         "vm_power_off": ("destroy", "Cut its power. libvirt calls it \"destroy\", but it deletes nothing"), "vm_reset": ("reset", "Reset it"), "snap_create": ("snapshot-create-as", f"Create {d.get('name')}" + (" with the memory" if d.get("memory") else "")), "snap_revert": ("snapshot-revert", "Go back to that moment"),
         "snap_delete": ("snapshot-delete", "Delete it")}[op]
    c = f"{v[0]} {e['uid']}"
    if op == "snap_create":
        c += f" --name {_v(d['name'])}" + (f" --description {_v(d['description'])}" if d["description"] else "") + " --atomic"
    if s:
        c += f" --snapshotname {_v(s['id'])}"
    return v[1], dict(virsh=c, wait={"vm_shutdown": "powered_off"}.get(op, ""), uid=e["uid"]), f"virsh {c}"


def remarks(e, op, d):
    if op == "vm_suspend":
        yield "It stops serving until you resume it. Its memory stays in use on the server."
    if op == "snap_create" and e["state"] == "powered_on":
        yield "The VM is stopped while its memory is saved: from seconds to minutes, depending on how much it has."
    if op == "snap_revert":
        yield "It will come back running, because it saved the memory." if d["snapshot"]["memory"] else "It will come back powered off, because that snapshot did not save the memory."


SHUTDOWN = 300


def perform(conn, secret, o, limit):
    with session(conn) as s:
        st, why = _state(_ask(s, [f"domstate --reason {o['uid']}"])[0])       # and it proves that the server answers, before asking for anything
        if st == "unknown":
            raise ConnectionFailure("The VM is no longer there, or it is being moved or saved" + (f" ({why})" if why else "") + ". Nothing was done.")
        try:
            r = _ask(s, [o["virsh"]], limit)[0]
        except ConnectionFailure as e:
            raise NoAnswer(f"The answer did not arrive, so it is not known whether it was done: {e}")
        if re.search(r"^error:", r, re.M):
            raise ConnectionFailure(f"libvirt did not do it: {_reason(r)}")
        if o["wait"]:      # the order only asks: the system inside takes its time, or does not listen
            rc, t = s.sh(f"i=0; while [ $i -lt {SHUTDOWN} ]; do case \"$({VIRSH} domstate {o['uid']} 2>&1)\" in *'shut off'*) echo OFF; exit;; esac; sleep 2; i=$((i+2)); done; echo STILL", SHUTDOWN + 60)
            if "OFF" not in t:
                raise ConnectionFailure("The system was asked to shut down, but 5 minutes later it is still on. Shut it down from inside, or cut its power.")
    return ""
