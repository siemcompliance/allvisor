"""KVM on any Linux with libvirt, with its own "virsh" command over SSH and the panel's key. Nothing is installed on the server."""
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from urllib.parse import quote
from xml.sax.saxutils import escape, quoteattr

from .. import ssh, system
from ..esxi_config import NotPossible, q, session
from ..proxmox import NoAnswer
from ..ssh import ConnectionFailure
from . import lans, machines

NAME, PORT, TRANSPORT, NODES = "KVM (libvirt)", 22, "ssh", False
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete", *machines.OPS, *lans.OPS, "vm_migrate")
LIVE, VLAN = {"nic_add", "nic_network", "disk_add", "disk_expand", "cd_set"}, False      # what is taken out needs the system inside to let go of it
VM_NAME, VM_NAME_HELP = r"[A-Za-z0-9][A-Za-z0-9._+-]{0,62}", "The name has only letters, numbers and . _ + -, without spaces (up to 63)."
SYSTEMS = machines.LINUX_WINDOWS
SNAPSHOT_MEMORY = "always"
SNAPSHOT_NAME, SNAPSHOT_HELP = r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", "The name starts with a letter or a number, and has only letters, numbers and . _ - (up to 80). The newest versions of libvirt do not take spaces."
USER, USER_HELP = r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", "The user has only letters, numbers, dots, hyphens and underscores."
# In English, but with UTF-8: with plain C, its tables turn any other letter into \xff
VIRSH = "LANGUAGE= LC_ALL=C.UTF-8 virsh -q -c qemu:///system"
STATE = {"running": "powered_on", "idle": "powered_on", "blocked": "powered_on", "no state": "powered_on", "paused": "suspended", "pmsuspended": "suspended", "shut off": "powered_off", "crashed": "powered_off"}
UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def guide(key):
    return dict(intro="On the server, with the user the panel will use, run this so that it accepts the panel's key:",
                command=f"mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo 'restrict,port-forwarding {key}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys",
                notes=["If the user is not root, it has to be in the libvirt group: sudo usermod -aG libvirt USER. On that server, being in that group is practically the same as being root.",
                       "\"port-forwarding\" is only used to move VMs between two servers: their data goes through the panel, encrypted. Without it, everything else works.",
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
    t = " ".join(l)[:500]
    return t + ". The newest versions of libvirt cannot do that with the VM running if the name of the snapshot has spaces or other signs: power it off first." if "Invalid job ID" in t else t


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
        st, x, blocks, ip, names, cur, info = _ask(s, [f"domstate --reason {path}", f"dumpxml {path}", f"domblkinfo {path} --all", f"domifaddr {path}", f"snapshot-list {path} --name", f"snapshot-current {path} --name", f"dominfo {path}"])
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
                disks=[dict(key=d.find("target").get("dev"), file=_source(d), path=_source(d), _bus=d.find("target").get("bus", ""), bytes=sizes.get(d.find("target").get("dev"), 0), rdm=d.get("type") == "block" and _source(d).startswith("/dev/disk/"), cd=False, set=True) for d in disks if d.find("target") is not None],
                nics=[dict(key=(n.find("target").get("dev") if n.find("target") is not None else None) or f"net{k}", network=_network(n), vlan=_number(n.find("vlan/tag").get("id", "")) if n.find("vlan/tag") is not None else 0, _type=n.get("type", ""), model=n.find("model").get("type", "") if n.find("model") is not None else "", mac=n.find("mac").get("address", "") if n.find("mac") is not None else "") for k, n in enumerate(x.findall("devices/interface"))],
                cd=dict(key=cd.find("target").get("dev"), iso=_source(cd)) if cd is not None and cd.find("target") is not None else None, snapshots=l, locked=f"it is being moved or saved: {why}" if state == "unknown" and why else "", _why=why, _saved=bool(re.search(r"^Managed save: +yes", info, re.M)), _targets=[t.get("dev", "") for t in x.findall("devices/disk/target")], _topology=int(t.get("sockets", 1)) * int(t.get("dies", 1)) * int(t.get("cores", 1)) * int(t.get("threads", 1)) if (t := x.find("cpu/topology")) is not None else 0, _pm=st.startswith("pmsuspended"),
                _formats={d.find("driver").get("type") if d.find("driver") is not None else "" for d in disks if d.get("snapshot") != "no" and d.find("readonly") is None})


def _v(t):
    """A value for virsh, which has its own quotes: inside double ones, only \\ and " mean something."""
    return '"' + str(t).replace("\\", "\\\\").replace('"', '\\"') + '"'


# ---------- creating and changing VMs ----------
FILES, VOLUMES = ("dir", "fs", "netfs"), ("dir", "fs", "netfs", "logical", "zfs")
BRIDGES = r"for b in /sys/class/net/*/bridge; do [ -e \"$b\" ] && basename \"${b%/bridge}\"; done; true".replace('\\"', '"')
THEIRS = re.compile(r"docker\d+|br-[0-9a-f]{12}|virbr\d+")       # bridges that belong to other programs
OSINFO = {"win11": "http://microsoft.com/win/11", "win10": "http://microsoft.com/win/10"}


def _pools(s):
    """The active ones where the disk of a VM can be."""
    names = [n.strip() for n in _ask(s, ["pool-list --name"])[0].splitlines() if n.strip() and not n.startswith("error:")]
    r, l = iter(_ask(s, [f"{c} {_v(n)}" for n in names for c in ("pool-refresh", "pool-dumpxml")], 120) if names else []), []
    for n in names:
        _, x = next(r), _xml(next(r))
        if x is not None and x.get("type") in VOLUMES:
            l.append(dict(name=n, type=x.get("type"), free_space=int(x.findtext("available") or 0), total=int(x.findtext("capacity") or 0), folder=(x.findtext("target/path") or "").rstrip("/")))
    return l


def _volumes(s, pools):
    """-> [(pool, name, path)]"""
    l = []
    for p, t in zip(pools, _ask(s, [f"vol-list {_v(p['name'])}" for p in pools], 120) if pools else []):
        l += [(p, m[1], m[2]) for m in re.finditer(r"^ *(.+?) {2,}(/.*?) *$", t, re.M)]
    return l


def options(conn, secret, node=""):
    with session(conn) as s:
        h = {k: v.strip() for k, v in (dict((b.split("\n", 1) + [""])[:2] for b in s.sh(SYSTEM, 30)[1].split("@@") if b)).items()}
        pools = _pools(s)
        isos = [dict(id=path, name=n) for p, n, path in _volumes(s, [p for p in pools if p["type"] in FILES]) if n.lower().endswith(".iso")]
        names = [n.strip() for n in _ask(s, ["net-list --name"])[0].splitlines() if n.strip() and not n.startswith("error:")]
        theirs = {b.get("name") for x in map(_xml, _ask(s, [f"net-dumpxml {_v(n)}" for n in names]) if names else []) if x is not None and (b := x.find("bridge")) is not None}
        bridges = [b for b in s.sh(BRIDGES, 30)[1].split() if b not in theirs and b not in names and not THEIRS.fullmatch(b)]
        fast, slow = (_xml(t) for t in _ask(s, ["domcapabilities --virttype kvm", "domcapabilities --virttype qemu"]))
        caps = fast if fast is not None else slow
        if caps is None:
            raise NotPossible("This server cannot run VMs: libvirt does not find QEMU on it.")
    tpm = next((x for x in caps.findall("devices/tpm") if x.get("supported") == "yes"), None)
    return dict(nodes=[], node="", networks=[dict(name=n, kind="network") for n in names] + [dict(name=b, kind="bridge") for b in bridges], storages=pools, isos=isos, threads=_number(h.get("threads", "")), ram_mb=_number(h.get("mem", "")) // 1024,
                fast=fast is not None, efi="efi" in [v.text for v in caps.findall("os/enum[@name='firmware']/value")], tpm=tpm is not None and "emulator" in [v.text for v in tpm.findall("enum[@name='backendModel']/value")], arch=caps.findtext("arch", "x86_64"))


def _nic_xml(x, model):
    n = x["network"]
    return f"<interface type={quoteattr(n['kind'])}><source {n['kind']}={quoteattr(n['name'])}/><model type={quoteattr(model)}/></interface>"


def _domain(o, d):
    """The VM as libvirt wants it. The disk is still to be created: its path goes where it says @@DISK@@."""
    win, block = d["so"].startswith("win"), d["storage"]["type"] not in FILES
    if o["arch"] != "x86_64":
        raise NotPossible("The panel only creates VMs on servers with Intel or AMD processors.")
    if d["efi"] and not o["efi"]:
        raise NotPossible("This server does not have the UEFI firmware for VMs. Install it there (ovmf on Debian and Ubuntu, edk2-ovmf on the Red Hat family), or choose BIOS.")
    if d["so"] == "win11" and not o["tpm"]:
        raise NotPossible("Windows 11 and Server 2025 need a TPM, and this server does not have the program that emulates it. Install swtpm there.")
    bus, dev = ("sata", "sda") if win else ("scsi", "sda")
    return "".join([f"<domain type='{'kvm' if o['fast'] else 'qemu'}'><name>{escape(d['name'])}</name>",
        f"<metadata><libosinfo:libosinfo xmlns:libosinfo='http://libosinfo.org/xmlns/libvirt/domain/1.0'><libosinfo:os id='{OSINFO[d['so']]}'/></libosinfo:libosinfo></metadata>" if d["so"] in OSINFO else "",
        f"<memory unit='MiB'>{d['ram_mb']}</memory><vcpu>{d['cpus']}</vcpu><os{' firmware=' + repr('efi') if d['efi'] else ''}><type arch='x86_64' machine='{'q35' if d['efi'] or win else 'pc'}'>hvm</type><boot dev='hd'/><boot dev='cdrom'/>{'<boot dev=' + repr('network') + '/>' if d['network'] else ''}</os>",
        "<features><acpi/><apic/>" + ("<hyperv mode='custom'><relaxed state='on'/><vapic state='on'/><spinlocks state='on' retries='8191'/></hyperv>" if win else "") + "</features>", "<cpu mode='host-model'/>" if o["fast"] else "",
        "<clock offset='localtime'><timer name='rtc' tickpolicy='catchup'/><timer name='pit' tickpolicy='delay'/><timer name='hpet' present='no'/>" + ("<timer name='hypervclock' present='yes'/>" if o["fast"] else "") + "</clock>" if win else "<clock offset='utc'/>",
        f"<devices><disk type='{'block' if block else 'file'}' device='disk'><driver name='qemu' type='{'raw' if block else 'qcow2'}' discard='unmap'/><source {'dev' if block else 'file'}='@@DISK@@'/><target dev='{dev}' bus='{bus}'/></disk>",
        "<disk type='file' device='cdrom'><driver name='qemu' type='raw'/>" + (f"<source file={quoteattr(d['iso']['id'])}/>" if d["iso"] else "") + "<target dev='sdz' bus='sata'/><readonly/></disk>",
        "<controller type='pci' index='0' model='pcie-root'/>" + "<controller type='pci' model='pcie-root-port'/>" * 14 if d["efi"] or win else "",       # free places, to add adapters and disks while it runs
        "" if win else "<controller type='scsi' model='virtio-scsi'/>", _nic_xml(d, "e1000e" if win else "virtio") if d["network"] else "", "<channel type='unix'><target type='virtio' name='org.qemu.guest_agent.0'/></channel><input type='tablet' bus='usb'/><graphics type='vnc' port='-1' autoport='yes' listen='127.0.0.1'/>",
        "<video><model type='vga'/></video>", "<tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm>" if d["so"] == "win11" else "", "" if win else "<rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>", "</devices></domain>"])


def _free_letter(e, prefix):
    used = set(e["_targets"])
    return next(prefix + c for c in "abcdefghijklmnopqrstuvwxy" if prefix + c not in used)


def _configure(e, op, d, o):
    """-> (text, what to do, equivalent command)"""
    if e and e["_saved"]:
        raise NotPossible("The memory of this VM was saved when the server was shut down, and it still counts on what it had. Power it on, shut it down in order, and change it then.")
    u, live = e["uid"] if e else "", " --live" if e and e["state"] == "powered_on" else ""
    both = " --config" + live
    if op in ("vm_create", "disk_add"):
        block = d["storage"]["type"] not in FILES
        vol = dict(pool=d["storage"]["name"], gb=d["disk_gb"], ext="" if block else ".qcow2", raw=block)
        show = f"virsh vol-create-as {_v(vol['pool'])} {{}}{vol['ext']} {vol['gb']}G" + ("" if block else " --format qcow2")
    if op == "vm_create":
        return f"Create it, with a {d['disk_gb']} GB disk on {vol['pool']}", dict(do="create", vol=dict(vol, name=d["name"]), xml=_domain(o, d), name=d["name"]), show.format(d["name"]) + " && virsh define …"
    if op == "vm_edit":
        c = []
        if "cpus" in d:
            if e["_topology"] and d["cpus"] > e["_topology"]:
                raise NotPossible(f"This VM says how its {e['_topology']} vCPUs are spread in sockets and cores, so it cannot have more. Change that first with virt-manager or \"virsh edit\".")
            c += ([] if e["_topology"] else [f"setvcpus {u} {d['cpus']} --maximum --config"]) + [f"setvcpus {u} {d['cpus']} --config"]
        if "ram_mb" in d:
            c += [f"setmaxmem {u} {d['ram_mb']}M --config", f"setmem {u} {d['ram_mb']}M --config"]
        if "name" in d:
            c += [f"domrename {u} {_v(d['name'])}"]
        return "Save the configuration", dict(do="run", virsh=c), " && ".join("virsh " + x for x in c)
    if op == "nic_add":
        n, model = d["network"], e["nics"][0]["model"] if e["nics"] else "virtio"
        c = f"attach-interface {u} {n['kind']} {_v(n['name'])}" + (f" --model {model}" if model else "") + both
        return f"Add it, on {n['name']}", dict(do="run", virsh=[c]), "virsh " + c
    if op in ("nic_network", "nic_remove") and not d["nic"]["mac"]:
        raise NotPossible("That adapter has no MAC address to tell it apart from the others.")
    if op == "nic_network":
        n = d["network"]
        return f"Move {d['nic']['key']} to {n['name']}", dict(do="network", mac=d["nic"]["mac"], kind=n["kind"], name=n["name"], live=bool(live)), f"virsh update-device {u} … {both.strip()}"
    if op == "nic_remove":
        c = f"detach-interface {u} {d['nic']['_type']} --mac {d['nic']['mac']} --config"
        return f"Remove {d['nic']['key']}" + (f", which is on {d['nic']['network']}" if d["nic"]["network"] else ""), dict(do="run", virsh=[c]), "virsh " + c
    if op == "disk_add":
        kinds = [x["_bus"] for x in e["disks"]]
        bus = next((b for b in ("scsi", "virtio", "sata") if b in kinds), "virtio")
        if live and bus == "sata":
            raise NotPossible("The disks of this VM are SATA, and those can only be added with the VM powered off.")
        t = _free_letter(e, "vd" if bus == "virtio" else "sd")
        return f"Create {t}, {d['disk_gb']} GB, on {vol['pool']}", dict(do="disk", vol=dict(vol, name=f"{e['name']}-{t}"), attach=f"--target {t} --targetbus {bus} --subdriver {'raw' if block else 'qcow2'} --sourcetype {'block' if block else 'file'}{both}"), show.format(_v(f"{e['name']}-{t}")) + f" && virsh attach-disk {u} … --target {t}{both}"
    if op == "disk_expand":
        x = d["disk"]
        c = f"blockresize {u} {_v(x['key'])} {d['disk_gb']}G" if live else f"vol-resize {_v(x['path'])} {d['disk_gb']}G"
        return f"Expand {x['key']}", dict(do="run", virsh=[c]), "virsh " + c
    if op == "disk_remove":
        c = f"detach-disk {u} {_v(d['disk']['key'])} --config"
        return f"Disconnect {d['disk']['key']}", dict(do="run", virsh=[c]), "virsh " + c
    if op == "cd_set":
        iso, cd = d["iso"], e["cd"]
        if not cd and live:
            raise NotPossible("The VM has no CD drive, and it can only be added with the VM powered off.")
        c = f"change-media {u} {_v(cd['key'])} " + (f"{_v(iso['id'])} --update" if iso else "--eject") + both if cd else f"attach-disk {u} {_v(iso['id'])} {_free_letter(e, 'sd')} --type cdrom --mode readonly --targetbus sata --config"
        return f"Connect {iso['name']}" if iso else "Leave the CD empty", dict(do="run", virsh=[c]), "virsh " + c
    return "Delete the VM and its disks", dict(do="delete"), f"virsh undefine {u} --nvram --managed-save --snapshots-metadata --storage …"


def _mine(s, uid):
    """What is deleted with a VM: its disks in a pool, if nobody else uses them. -> (targets to delete, files that are left)"""
    x = _xml(_ask(s, [f"dumpxml {uid} --inactive"])[0])
    if x is None:
        raise ConnectionFailure("The VM is no longer there. Nothing was done.")
    pools = _pools(s)
    vols = _volumes(s, pools)
    paths = {path: (p, n) for p, n, path in vols}
    disks = [(d.find("target").get("dev"), paths_of(d, vols), d.find("shareable") is not None) for d in _what(x)[1] if d.find("target") is not None and _source(d)]
    theirs = {p for _, p, _ in disks}
    ids = [u for u in _ask(s, ["list --all --uuid"])[0].split() if re.fullmatch(UUID, u) and u != uid]
    for t in _ask(s, [f"dumpxml {u} --inactive" for u in ids], 120) if ids else []:
        y = _xml(t)
        used = theirs & {paths_of(d, vols) for d in y.findall("devices/disk")} if y is not None else set()
        if used:
            raise NotPossible(f"The VM {y.findtext('name')} also uses {', '.join(sorted(used))}. Remove it from one of them first.")
    mine = [paths[p] for p in theirs if p in paths]
    for (p, n, path), t in zip(vols, _ask(s, [f"vol-dumpxml {_v(path)}" for _, _, path in vols], 180) if vols and mine else []):
        y = _xml(t)
        base = y.findtext("backingStore/path") if y is not None else None
        if base in theirs and path not in theirs:
            raise NotPossible(f"The disk {path} is built on top of {base}, which belongs to this VM: deleting it would ruin the other one.")
    ok = [t for t, p, shared in disks if p in paths and not shared]
    return ok, [p for t, p, shared in disks if t not in ok]


def paths_of(d, vols):
    s = d.find("source")
    if s is not None and s.get("volume"):
        return next((path for p, n, path in vols if p["name"] == s.get("pool") and n == s.get("volume")), _source(d))
    return _source(d)


def deleting(conn, secret, e):
    """Before preparing it. -> warnings"""
    with session(conn) as s:
        left = _mine(s, e["uid"])[1]
    return [f"These disks are not in a storage pool of libvirt, or are shared, so they are not deleted: {', '.join(left)}."] if left else []


def _run(s, c, limit=300):
    try:
        r = _ask(s, [c], limit)[0]
    except ConnectionFailure as e:
        raise NoAnswer(f"The answer did not arrive, so it is not known whether it was done: {e}")
    if re.search(r"^error:", r, re.M):
        raise ConnectionFailure(f"libvirt did not do it: {_reason(r)}")
    return r


def _with_file(s, xml, c, limit=300):
    """An order of virsh that takes the XML from a file, which is deleted afterwards."""
    f = "/tmp/.allvisor-" + secrets.token_hex(12)
    rc, o = s.sh(f"umask 077; set -C; printf %s {q(xml)} > {f}", 60)
    if rc:
        raise ConnectionFailure(f"The server has no room in /tmp to prepare the change: {o.strip()[-200:]}")
    try:
        return _run(s, c.format(f), limit)
    finally:
        try:
            s.sh(f"rm -f {f}", 30)
        except ConnectionFailure:
            pass


def _new_volume(s, v, limit):
    n = v["name"] + v["ext"]
    _run(s, f"vol-create-as {_v(v['pool'])} {_v(n)} {v['gb']}G" + ("" if v["raw"] else " --format qcow2"), limit)
    return n, _run(s, f"vol-path {_v(n)} --pool {_v(v['pool'])}").strip()


@contextmanager
def _volume(s, v, limit):
    """A new disk, that goes away if what comes next is refused. If it is not known, it stays: the VM may be using it."""
    n, path = _new_volume(s, v, limit)
    try:
        yield path
    except (ConnectionFailure, NotPossible) as e:
        if isinstance(e, NoAnswer):
            raise
        try:
            _run(s, f"vol-delete {_v(n)} --pool {_v(v['pool'])}")
        except ConnectionFailure as x:
            raise ConnectionFailure(f"{e} The new disk {path} could not be deleted: {x}")
        raise


def _do(s, o, limit):
    u, do = o["uid"], o["do"]
    if do == "create":
        with _volume(s, o["vol"], limit) as path:
            _with_file(s, o["xml"].replace("@@DISK@@", escape(path, {"'": "&apos;"})), "define {} --validate")
    elif do == "disk":
        with _volume(s, o["vol"], limit) as path:
            _run(s, f"attach-disk {u} {_v(path)} {o['attach']}")
    elif do == "network":
        for how in ("--config", "--live") if o["live"] else ("--config",):
            x = _xml(_ask(s, [f"dumpxml {u}" + (" --inactive" if how == "--config" else "")])[0])
            n = next((n for n in x.findall("devices/interface") if n.find("mac") is not None and n.find("mac").get("address") == o["mac"]), None) if x is not None else None
            if n is None:
                raise ConnectionFailure("That network adapter is no longer there.")
            n.set("type", o["kind"])
            for y in [y for y in n if y.tag in ("source", "virtualport", "vlan")]:
                n.remove(y)
            ET.SubElement(n, "source", {o["kind"]: o["name"]})
            _with_file(s, ET.tostring(n, encoding="unicode"), f"update-device {u} {{}} {how}")
    elif do == "delete":
        mine, left = _mine(s, u)
        r = _run(s, f"undefine {u} --nvram --managed-save --snapshots-metadata --checkpoints-metadata" + (f" --storage {_v(','.join(mine))}" if mine else ""), limit)
        return f"Not deleted: {', '.join(left)}." if left else ""
    else:
        for i, c in enumerate(o["virsh"]):
            try:
                _run(s, c, limit)
            except ConnectionFailure as e:
                if i and not isinstance(e, NoAnswer):
                    raise ConnectionFailure(f"{e} What came before it was done: look at the VM.")
                raise
    return ""


# ---------- networks ----------
def networks(conn, secret=None):
    with session(conn) as s:
        ids = [u for u in _ask(s, ["net-list --all --uuid"])[0].split() if re.fullmatch(UUID, u)]
        r = _ask(s, [f"{c} {u}" for u in ids for c in ("net-dumpxml", "net-info")]) if ids else []
        bridges = s.sh(BRIDGES, 30)[1].split()
        used = s.sh("ip -o -4 addr show; ip -4 route show", 30)[1]
    l, theirs = [], set()
    for k, u in enumerate(ids):
        x = _xml(r[2 * k])
        if x is None:
            continue
        how, b, v = x.find("forward"), x.find("bridge"), x.find("vlan/tag")
        how, b = how.get("mode", "nat") if how is not None else "", b.get("name", "") if b is not None else ""
        if how != "bridge":
            theirs.add(b)
        used += " ".join(i.get("address", "") for i in x.findall("ip"))
        l.append(dict(id=u, name=x.findtext("name", ""), vlan=_number(v.get("id", "")) if v is not None else 0, on={"": "Only between the VMs", "nat": "NAT through the server", "bridge": f"The bridge {b}"}.get(how, how), keep="", _active=bool(re.search(r"^Active: *yes", r[2 * k + 1], re.M))))
    free = next((n for n in range(130, 250) if f"192.168.{n}." not in used), None)
    return dict(on=[dict(id="bridge:" + b, name=f"The bridge {b} of the server") for b in bridges if b not in theirs and not THEIRS.fullmatch(b)] + ([dict(id="nat", name=f"Its own network, 192.168.{free}.0/24, that goes out through the server (NAT)", _n=free)] if free else []) + [dict(id="only", name="Only between the VMs of this server")],
                networks=l, name=(r"[A-Za-z0-9][A-Za-z0-9._-]{0,49}", "The name has only letters, numbers and . _ - (up to 50)."), note="To give the VMs a network of your own switch, the server needs a bridge over one of its NICs. That is made in the configuration of its Linux, and then it is on this list.")


def network_order(op, d):
    if op == "net_delete":
        n = d["network"]
        return "Stop it and delete it", dict(uid=n["id"], active=n["_active"]), f"virsh net-destroy {n['id']} ; virsh net-undefine {n['id']}", ["The devices that are not from this panel and use it lose the network."] if n["_active"] else []
    k, n = d["on"]["id"], d["name"]
    if k.startswith("bridge:"):
        x = f"<forward mode='bridge'/><bridge name={quoteattr(k[7:])}/>"
    elif k == "nat":
        a = f"192.168.{d['on']['_n']}"
        x = f"<forward mode='nat'/><bridge stp='on' delay='0'/><ip address='{a}.1' netmask='255.255.255.0'><dhcp><range start='{a}.2' end='{a}.254'/></dhcp></ip>"
    else:
        x = "<bridge stp='on' delay='0'/>"
    return f"Define it, start it and leave it starting with the server: {d['on']['name']}", dict(name=n, xml=f"<network><name>{escape(n)}</name>{x}</network>"), "virsh net-define … ; virsh net-start … ; virsh net-autostart …", ["The VMs do not get an address by themselves in it: it has no DHCP."] if k == "only" else []


def network_perform(conn, secret, o, limit):
    with session(conn) as s:
        _ask(s, ["version"])
        if o["lan"] == "net_delete":
            if o["active"]:
                _run(s, f"net-destroy {o['uid']}")
            _run(s, f"net-undefine {o['uid']}")
            return ""
        n = _v(o["name"])
        _with_file(s, o["xml"], "net-define {}")
        try:
            _run(s, f"net-start {n}")
            _run(s, f"net-autostart {n}")
        except NoAnswer:
            raise
        except ConnectionFailure:
            _ask(s, [f"net-destroy {n}", f"net-undefine {n}"])
            raise
    return ""


# ---------- moving a VM to another server ----------
MOVES = ("powered_on",)
THROUGH, STRAIGHT = "panel", "direct"
WAYS = [(THROUGH, "Through the panel, encrypted. No ports have to be opened"), (STRAIGHT, "Straight from one server to the other: faster, but without encryption")]
NETWORKED = ("nfs", "nfs4", "ceph", "gfs2", "gfs", "gfs2/gfs", "ocfs2", "glusterfs", "gpfs", "lustre", "smb2", "cifs")


def _seen(s, paths):
    """-> {path: what tells a file of a shared storage apart, or None if it is not there}"""
    if not paths:
        return {}
    o = s.sh("\n".join(f"stat -L -c '%i %s' {q(p)} 2>/dev/null && stat -L -f -c %T {q(p)} || echo -; echo @@" for p in paths), 60)[1]
    return {p: None if t.strip() in ("-", "") else tuple(t.split()) for p, t in zip(paths, o.split("@@"))}


def _moving(s, e):
    """What has to be on the other side. -> (disks [target, path, bytes, format], other files it uses, networks)"""
    x = _xml(_ask(s, [f"dumpxml {e['uid']}"])[0])
    if x is None:
        raise ConnectionFailure("The VM is no longer there. Nothing was done.")
    if e["snapshots"]:
        raise NotPossible("libvirt does not move VMs that have snapshots. Delete them first.")
    if x.find("devices/hostdev") is not None:
        raise NotPossible("It uses a device of this server directly, so it cannot be moved while it runs.")
    size, disks, files = {d["key"]: d["bytes"] for d in e["disks"]}, [], []
    for d in x.findall("devices/disk"):
        src, target = d.find("source"), d.find("target").get("dev") if d.find("target") is not None else ""
        if src is None or not _source(d):
            continue
        if d.get("device", "disk") != "disk" or d.find("readonly") is not None:
            if src.get("file"):
                files.append(src.get("file"))
            continue
        if d.get("type") == "network":       # it is reached the same way from everywhere
            continue
        if d.get("type") != "file":
            raise NotPossible(f"Its disk {target} is a device or a volume of this server, and the panel only moves the ones that are files.")
        b = d.find("backingStore")
        disks.append(dict(target=target, path=src.get("file"), bytes=size.get(target, 0), format=d.find("driver").get("type", "raw") if d.find("driver") is not None else "raw", chained=b is not None and b.find("source") is not None))
    return disks, files, sorted({(n.get("type"), _network(n)) for n in x.findall("devices/interface") if n.get("type") in ("network", "bridge") and _network(n)})


def moves(conn, secret, e, others):
    with session(conn) as s:
        disks, files, nets = _moving(s, e)
        here = _seen(s, [d["path"] for d in disks] + files)
    hosts = []
    for x, _ in others:
        h = dict(id=str(x["id"]), name=x["name"], why="", storages=None, _conn=x["id"], _disks=disks)
        hosts.append(h)
        try:
            with session(x) as s:
                o = _ask(s, [f"domuuid {_v(e['name'])}", f"domname {e['uid']}", "net-list --name"])
                bridges, there = s.sh(BRIDGES, 30)[1].split(), _seen(s, [d["path"] for d in disks] + files)
                pools = [p for p in _pools(s) if p["type"] in FILES]
        except (ConnectionFailure, NotPossible) as y:
            h["why"] = str(y)
            continue
        on = [n.strip() for n in o[2].splitlines()]
        lacks = [n for k, n in nets if n not in (on if k == "network" else bridges)]
        same = lambda p: there[p] is not None and there[p] == here[p] and there[p][-1] in NETWORKED
        if not o[0].startswith("error:") or not o[1].startswith("error:"):
            h["why"] = "There is already a VM with that name or that identity there."
        elif lacks:
            h["why"] = f"It does not have the network {', '.join(lacks)}. Create it there with the same name."
        elif any(not same(p) for p in files):
            h["why"] = "The ISO in its CD is not seen from there. Eject it first."
        elif not all(same(d["path"]) for d in disks):
            if any(same(d["path"]) for d in disks):
                h["why"] = "Some of its disks are seen from there and others are not. Put them all in the same place first."
            elif any(d["chained"] for d in disks):
                h["why"] = "Its disks are built on top of others, and those are not seen from there."
            else:
                h["storages"] = [dict(id=p["name"], name=p["name"], free_space=p["free_space"], _folder=p["folder"]) for p in pools]
                if not pools:
                    h["why"] = "It has no storage pool of files for its disks. Create one there first."
    return dict(hosts=hosts, ways=WAYS, note="" if hosts else "Add another KVM server to the panel to be able to move VMs to it.")


def move_order(conn, e, to, storage, way):
    o = dict(server=to["_conn"], uid=e["uid"], name=e["name"], way=way, pool=storage["id"] if storage else "", disks=[{k: d[k] for k in ("target", "path", "bytes", "format")} for d in to["_disks"]] if storage else [])
    w = []
    if storage:
        w.append(f"The disks it has now are not deleted: they stay on {conn['name']}, with no VM that uses them. Delete them when you have checked that everything works.")
    w.append("All the data goes through this panel, so its network sets the speed." if way == THROUGH else "The memory and the disks travel without encryption, and the ports 49152 to 49215 have to be open between the two servers. Do it only on a network you trust.")
    return "Move it" + (f", and copy its disks to {storage['id']}" if storage else ""), o, f"virsh migrate --live --persistent --undefinesource {'--copy-storage-all ' if storage else ''}{e['uid']} qemu+unix:///system?socket=…", w


class _Road:
    """Puts libvirt of one server within reach of the other, and if asked also the way for the data, through the panel. No server gets a key of the other.

    QEMU is confined on most systems (AppArmor, SELinux) and only opens sockets where libvirt keeps its own: in /run/libvirt/qemu, with the name of the VM and ".pid"."""
    def __init__(self, a, b, conn, other, key, names, vm):
        if system.PLAIN_SSH:
            raise NotPossible("Moving VMs between KVM servers needs the panel to run on Linux or macOS.")
        self.a, self.b, self.runs, self.logs = a, b, [], []
        self.here, self.at = tempfile.mkdtemp(prefix="mv-", dir=system.TMP), ""
        try:
            sock = b.sh("for x in /run/libvirt/libvirt-sock /var/run/libvirt/libvirt-sock /run/libvirt/virtqemud-sock; do [ -S $x ] && { echo $x; exit; }; done", 30)[1].strip()
            if not sock:
                raise ConnectionFailure(f"The socket of libvirt is not where it usually is on {other['address']}.")
            d = "allvisor-" + secrets.token_hex(4)
            base = next((p for p in ("/run/libvirt/qemu", "/run", "/var/tmp") if all("YES" in s.sh(f"[ -w {p} ] && [ ! -e {p}/{d} ] && echo YES", 30)[1] for s in (a, b))), None)
            if not base:
                raise ConnectionFailure("There is no folder to work in on one of the servers.")
            self.at, data = f"{base}/{d}", [n for n in names if n != "lib"]
            self.ways = {n: f"{self.at}/{n}.d/{vm}.pid" for n in data}
            if any(len(p.encode()) > 107 for p in self.ways.values()):       # the most a socket admits
                self.at = ""
                raise NotPossible("The name of the VM is too long to move it through the panel. Choose the direct way.")
            for s, mode in ((a, 711), (b, 1733)):       # QEMU, which is another user, opens there what the data goes through
                c = [f"mkdir -m 700 {self.at}", f"chmod 711 {self.at}"]
                for n in data:
                    c += [f"mkdir -m 700 {self.at}/{n}.d", f"chmod {mode} {self.at}/{n}.d"] + ([f"ln -s {q(self.ways[n])} {self.at}/{n}"] if s is b else [])
                if s.sh(" && ".join(c), 30)[0]:
                    raise ConnectionFailure(f"The folder {self.at} could not be created on {s.conn['address']}.")
            self._run(other, key, [f"-L{self.here}/{n}:{sock if n == 'lib' else f'{self.at}/{n}'}" for n in names])
            self._until(lambda: all(os.path.exists(f"{self.here}/{n}") for n in names))
            self._run(conn, key, [f"-R{self.at}/{n}:{self.here}/{n}" for n in names])
            self._until(lambda: "YES" in a.sh(" && ".join(f"[ -S {self.at}/{n} ]" for n in names) + " && echo YES", 30)[1])
            if data and a.sh(" && ".join(f"chmod 666 {self.at}/{n} && mv {self.at}/{n} {q(self.ways[n])}" for n in data), 30)[0]:
                raise ConnectionFailure(f"The way for the data could not be prepared on {conn['address']}.")
        except BaseException:
            self.close()
            raise

    def _run(self, conn, key, ways):
        log = open(f"{self.here}/log{len(self.runs)}", "w+b")
        self.logs.append((conn, log))
        self.runs.append(subprocess.Popen(["ssh", "-N", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=6", "-o", "ExitOnForwardFailure=yes", "-o", "ControlPath=none", "-o", "Compression=no", *(x for o in ssh.options(key) for x in ("-o", o)), *ways, ssh.target(conn)],
                                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=log))

    def _until(self, ready):
        end = time.time() + 30
        while not ready():
            if self.runs[-1].poll() is not None or time.time() > end:
                conn, log = self.logs[-1]
                log.seek(0)
                t = " ".join(log.read().decode(errors="replace").split())[-300:]
                raise ConnectionFailure(f"{conn['address']} does not let the panel carry the data ({t or 'it does not answer'}). In ~/.ssh/authorized_keys, the line of the panel has to begin with \"restrict,port-forwarding\", and the SSH service must have AllowStreamLocalForwarding on.")
            time.sleep(.2)

    def close(self):
        for p in self.runs:
            p.terminate()
        for p in self.runs:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for _, l in self.logs:
            l.close()
        if self.at:
            for s in (self.a, self.b):
                try:
                    s.sh(f"rm -rf {self.at}", 30)
                except ConnectionFailure:
                    pass
        shutil.rmtree(self.here, ignore_errors=True)


def _free_name(s, pool, path):
    """The name of the disk there. If it is taken, for example by what was left of an earlier move, another one."""
    n = path.rpartition("/")[2]
    a, dot, ext = n.rpartition(".") if "." in n[1:] else (n, "", "")
    taken = {x for _, x, _ in _volumes(s, [dict(name=pool)])}
    return next(x for i in range(1, 1000) if (x := n if i == 1 else f"{a}-{i}{dot}{ext}") not in taken)


def place_perform(conn, secret, o, limit, others):
    other = next((x for x, _ in others if x["id"] == o["server"]), None)
    if not other:
        raise NotPossible("The other server is no longer in the panel.")
    u = o["uid"]
    with ssh.agent(ssh.private_key()) as key, session(conn) as a, session(other) as b:
        st, _ = _state(_ask(a, [f"domstate --reason {u}"])[0])
        if st != "powered_on":
            raise ConnectionFailure("The VM is no longer running. Nothing was done: prepare the change again.")
        if not _ask(b, [f"domname {u}"])[0].startswith("error:"):
            raise ConnectionFailure(f"The VM is already on {other['name']}. Nothing was done.")
        made, args = [], []
        try:
            if o["disks"]:
                _ask(b, [f"pool-refresh {_v(o['pool'])}"])
                live, kept = (_xml(t) for t in _ask(a, [f"dumpxml {u} --migratable", f"dumpxml {u} --migratable --inactive"]))
                if live is None or kept is None:
                    raise ConnectionFailure("libvirt does not say how the VM is. Nothing was done.")
                for d in o["disks"]:
                    n = _free_name(b, o["pool"], d["path"])
                    _run(b, f"vol-create-as {_v(o['pool'])} {_v(n)} {d['bytes']}b --format {_v(d['format'])}" + ("" if d["format"] == "qcow2" else " --allocation 0"), 600)
                    made.append(n)
                    path = _run(b, f"vol-path {_v(n)} --pool {_v(o['pool'])}").strip()
                    for x in (live, kept):
                        t = next((y.find("source") for y in x.findall("devices/disk") if y.find("target") is not None and y.find("target").get("dev") == d["target"]), None)
                        if t is None or t.get("file") != d["path"]:
                            raise ConnectionFailure("The disks of the VM have changed. Nothing was done: prepare the change again.")
                        t.set("file", path)
                args = [ET.tostring(x, encoding="unicode") for x in (live, kept)]
            road = _Road(a, b, conn, other, key, ("lib", "mem", "disk") if o["way"] == THROUGH else ("lib",), o["name"])
            try:
                return _move(a, b, o, conn, other, road, args, limit)
            finally:
                road.close()
        except NoAnswer:
            raise
        except (ConnectionFailure, NotPossible) as e:
            left = [n for n in made if _ask(b, [f"vol-delete {_v(n)} --pool {_v(o['pool'])}"])[0].startswith("error:")]
            if left:
                raise ConnectionFailure(f"{e} These copies of its disks could not be deleted from {other['name']}: {', '.join(left)}.")
            raise


def _move(a, b, o, conn, other, road, xmls, limit):
    u, at = o["uid"], road.at
    to = {n: "unix://" + quote(p) for n, p in road.ways.items()}
    host = f"[{other['address']}]" if ":" in other["address"] else other["address"]
    c = ["migrate", "--live", "--persistent", "--undefinesource", "--auto-converge", "--abort-on-error", "--migrateuri", _v(to["mem"] if to else f"tcp://{host}")]
    if xmls:
        c += ["--copy-storage-all", "--disks-uri", _v(to["disk"] if to else f"tcp://{host}"), "--xml", f"{at}/live.xml", "--persistent-xml", f"{at}/kept.xml"]
        for n, x in zip(("live", "kept"), xmls):
            if a.sh(f"umask 077; printf %s {q(x)} > {at}/{n}.xml", 60)[0]:
                raise ConnectionFailure(f"There is no room in {at} on {conn['address']}.")
    c += [u, _v(f"qemu+unix:///system?socket={at}/lib")]
    lost = r = ""
    try:
        r = _ask(a, [" ".join(c)], limit)[0]
    except ConnectionFailure as e:
        lost = str(e)
    # What says how it ended is where the VM is, not what the order answered
    end, t0 = None, time.time()
    while end is None and time.time() - t0 < 60:
        try:
            (sa, wa), (sb, wb) = (_state(_ask(s, [f"domstate --reason {u}"])[0]) for s in (a, b))
            gone, never = (_ask(s, [f"domname {u}"])[0].startswith("error:") for s in (a, b))
        except ConnectionFailure as e:
            lost = str(e)
            break
        if gone and sb == "powered_on":
            end = True
        elif sa == "powered_on" and never:
            end = False
        else:
            time.sleep(3)
    if end:
        return f"It is running on {other['name']}." + (f" Its old disks are still on {conn['name']}: {', '.join(d['path'] for d in o['disks'])}." if o["disks"] else "")
    if end is False and not lost:
        raise ConnectionFailure(f"It was not moved, and it keeps running on {conn['name']}. {_reason(r) if r else ''}".strip())
    raise NoAnswer(f"It is not known where the VM was left. Look at it on {conn['name']} and on {other['name']} before powering it on in either. Nothing else was touched. ({lost or _reason(r)})")


# ---------- changes ----------
def order(e, op, d, o=None):
    if op in machines.OPS:
        text, x, show = _configure(e, op, d, o)
        return text, dict(x, uid=e["uid"] if e else "", state=e["state"] if e else ""), show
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
    if op == "vm_create" and d["so"].startswith("win"):
        yield "The disk and the network use models that Windows already knows. With the VirtIO drivers installed they would be faster."
    if op == "disk_remove":
        yield f"The data is not deleted: it stays in {d['disk']['path']}."
    if op == "vm_suspend":
        yield "It stops serving until you resume it. Its memory stays in use on the server."
    if op == "snap_create" and e["state"] == "powered_on":
        yield "The VM is stopped while its memory is saved: from seconds to minutes, depending on how much it has."
    if op == "snap_revert":
        yield "It will come back running, because it saved the memory." if d["snapshot"]["memory"] else "It will come back powered off, because that snapshot did not save the memory."


SHUTDOWN = 300


def perform(conn, secret, o, limit):
    with session(conn) as s:
        if o.get("do") == "create":
            _ask(s, ["version"])
            return _do(s, o, limit)
        st, why = _state(_ask(s, [f"domstate --reason {o['uid']}"])[0])       # and it proves that the server answers, before asking for anything
        if st == "unknown":
            raise ConnectionFailure("The VM is no longer there, or it is being moved or saved" + (f" ({why})" if why else "") + ". Nothing was done.")
        if o.get("do"):
            if st != o["state"]:
                raise ConnectionFailure("The VM was powered on or off in the meantime. Nothing was done: prepare the change again.")
            return _do(s, o, limit)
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
