"""Virtual machines of an ESXi host: read them and plan power, snapshots, creation, changes and deletion.

Like esxi_config.py, this file changes nothing: it returns steps that changes.py runs inside ESXi.
"""
import re

from .esxi_config import NotPossible, _integer, _p, _plan, q, session, size_text
from .migrator import VOL, Failure, read_vmx
from .ssh import ConnectionFailure

GB = 2**30
STATE = {"Powered on": "powered_on", "Powered off": "powered_off", "Suspended": "suspended"}
#            guestOS                  name                         disk        network
SYSTEMS = {"ubuntu-64": ("Ubuntu", "pvscsi", "vmxnet3"), "debian11-64": ("Debian 11 or later", "pvscsi", "vmxnet3"),
            "rhel8-64": ("Red Hat, Rocky or Alma 8", "pvscsi", "vmxnet3"), "rhel9-64": ("Red Hat, Rocky or Alma 9", "pvscsi", "vmxnet3"),
            "other5xlinux-64": ("Other Linux", "pvscsi", "vmxnet3"), "windows2019srvnext-64": ("Windows Server 2022", "lsisas1068", "e1000e"),
            "windows2019srv-64": ("Windows Server 2019", "lsisas1068", "e1000e"), "windows9srv-64": ("Windows Server 2016", "lsisas1068", "e1000e"),
            "windows9-64": ("Windows 10", "lsisas1068", "e1000e"), "freebsd13-64": ("FreeBSD 13 or later", "pvscsi", "vmxnet3"), "other-64": ("Other system", "lsilogic", "e1000")}
DISK = r"((?:scsi|sata|nvme|ide)\d+):(\d+)"
END = "END_OF_PANEL_FILE"


# ---------- reading ----------
def _snapshot_files(t, current=None):
    r, stack, x = [], [], None
    for l in t.splitlines():
        m = re.match(r"(-*)\|-(ROOT|CHILD)", l)
        if m:
            x = dict(id="", name="", description="", when_text="", memory=False, level=len(m[1]) // 2)
            stack = stack[:x["level"]] + [x]
            x["parent"] = stack[-2]["id"] if len(stack) > 1 else None
            r.append(x)
            continue
        m = re.match(r"-+Snapshot (Name|Id|Desc\w*|Created On|State)\s*:\s?(.*)$", l)
        if m and x:
            k, v = m[1], m[2].strip()
            if k == "Name":
                x["name"] = v
            elif k == "Id":
                x["id"] = v
            elif k == "Created On":
                x["when_text"] = v
            elif k == "State":
                x["memory"] = "on" in v
            else:
                x["description"] = v
    for y in r:
        y["current"] = y["id"] == current
    return [y for y in r if y["id"]]


def _find(s, path):
    try:
        v = next((x for x in s.h.vms() if x["path"] == path), None)
        if not v:
            raise NotPossible("That VM is no longer on this server. Press \"Refresh\".")
        return v, s.h.read(path), STATE[s.h.state(v["id"])]
    except Failure as e:
        raise ConnectionFailure(str(e))


def _disks(m):
    r = []
    for k, f in m.items():
        z = re.fullmatch(DISK + r"\.filename", k)
        if z and m.get(f"{z[1]}:{z[2]}.present", "TRUE").upper() == "TRUE":
            c = f"{z[1]}:{z[2]}"
            cd = "cdrom" in m.get(c + ".devicetype", "").lower()
            if cd or f.lower().endswith(".vmdk"):
                r.append(dict(key=c, file=f, cd=cd, set=m.get(c + ".startconnected", "TRUE").upper() == "TRUE"))
    return r


def read(conn, s, path):
    v, text, cur = _find(s, path)
    m, d = read_vmx(text), path.rsplit("/", 1)[0]
    all_items = _disks(m)
    ds = [x for x in all_items if not x["cd"]]
    abs_ = lambda f: f if f.startswith("/") else f"{d}/{f}"
    g = [f"echo @@snap; vim-cmd vmsvc/snapshot.get {v['id']}", f"echo @@vmsd; cat {q(path[:-4] + '.vmsd')} 2>/dev/null | grep -i '^snapshot.current'",
         f"echo @@guest; vim-cmd vmsvc/get.guest {v['id']} 2>/dev/null | grep -E 'toolsRunningStatus|ipAddress|guestFullName'",
         f"echo @@msg; vim-cmd vmsvc/message {v['id']} 2>/dev/null", f"echo @@sha; sha256sum {q(path)}", f"echo @@ls; ls {q(d)}"]
    g += [f"echo '@@d{i}'; head -c 4096 {q(abs_(x['file']))} 2>/dev/null | grep -aE '^(RW|createType|parentFileNameHint)'" for i, x in enumerate(ds)]
    p = {}
    for b in s.sh("\n".join(g) + "\ntrue", 90)[1].split("@@")[1:]:
        k, _, r = b.partition("\n")
        p[k.strip()] = r
    for i, x in enumerate(ds):
        t = p.get(f"d{i}", "")
        x.update(bytes=512 * sum(int(n) for n in re.findall(r"^RW (\d+)", t, re.M)), rdm="RDM" in t.upper() or "RAWDEVICE" in t.upper(), path=abs_(x["file"]))
    act = re.search(r'current\s*=\s*"(\d+)"', p.get("vmsd", ""), re.I)
    guest = p.get("guest", "")
    ip = [x for x in re.findall(r'ipAddress = "([^"]+)"', guest)]
    msg = p.get("msg", "").strip()
    nics = [dict(key=z[1], network=m.get(z[1] + ".networkname", ""), model=m.get(z[1] + ".virtualdev", "e1000"), mac=m.get(z[1] + ".generatedaddress") or m.get(z[1] + ".address", ""))
            for k in m if (z := re.fullmatch(r"(ethernet\d+)\.present", k)) and m[k].upper() == "TRUE"]
    cd = next((x for x in all_items if x["cd"]), None)
    return dict(type="esxi", id=v["id"], path=path, name=m.get("displayname") or v["name"], state=cur, cpus=int(m.get("numvcpus") or 1), cores_per_socket=int(m.get("cpuid.corespersocket") or 1),
                ram_mb=int(m.get("memsize") or 4), so=m.get("guestos", ""), firmware=m.get("firmware", "bios"), tools="guestToolsRunning" in guest, ip=list(dict.fromkeys(ip)), disks=sorted(ds, key=lambda x: x["key"]), nics=sorted(nics, key=lambda x: x["key"]),
                cd=dict(key=cd["key"], iso=cd["file"] if cd["set"] and cd["file"].lower().endswith(".iso") else "") if cd else None,
                snapshots=_snapshot_files(p.get("snap", ""), act and act[1]), question="" if "No message" in msg else msg, permissions=dict(vm=True),
                _vmx=m, _text=text, _sha=p.get("sha", "").split(" ")[0].strip(), _ls=p.get("ls", "").splitlines())


def public(e):
    return {k: v for k, v in e.items() if not k.startswith("_")}


def options(conn, node=None):
    """What can be chosen when creating or changing a VM."""
    with session(conn) as s:
        t = s.sh(f"cd {VOL} && for d in *; do [ -L \"$d\" ] && find \"$d/\" -maxdepth 4 -iname '*.iso' 2>/dev/null; done | sort | head -n 300; true", 90)[1]
    inv = conn["inv"]
    return dict(networks=sorted({r["name"] for r in inv.get("networks", [])}), storages=[dict(name=d["name"], free_space=d["free_space"], total=d["total"], type=d["type"]) for d in inv.get("datastores", []) if d["name"] not in conn.get("s3", ())],
                isos=[dict(id=f"{VOL}/{l.strip()}".replace("//", "/"), name=re.sub("//+", "/", l.strip())) for l in t.splitlines() if l.strip()],
                systems=[[k, v[0]] for k, v in SYSTEMS.items()], threads=inv["machines"][0]["cores_per_socket"] if inv.get("machines") else 0, ram_mb=inv["machines"][0]["ram_mb"] if inv.get("machines") else 0)


# ---------- validation ----------
def vm_name(v):
    v = str(v or "").strip()
    if not re.fullmatch(r"[^\W_][\w .()+-]{0,78}[\w)]|[^\W_]", v) or ".." in v:
        raise NotPossible("The name must start with a letter or a number and use only letters, numbers, spaces, dots, hyphens and parentheses.")
    return v


def _text(v, n, what):
    v = str(v or "").strip()
    if len(v) > n or any(ord(c) < 32 for c in v):
        raise NotPossible(f"{what}: at most {n} characters and on a single line.")
    return v


def _cpu_ram(conn, d):
    c = _integer(d.get("cpus"), 1, 256, "The number of vCPUs")
    n = _integer(d.get("cores_per_socket") or 1, 1, 128, "The cores per socket")
    r = _integer(d.get("ram_mb"), 128, 24 * 2**20, "The memory")
    if c % n:
        raise NotPossible("The vCPUs must be a multiple of the cores per socket.")
    if r % 4:
        raise NotPossible("The memory must be a multiple of 4 MB.")
    e = (conn["inv"].get("machines") or [{}])[0]
    if e.get("cores_per_socket") and c > e["cores_per_socket"]:
        raise NotPossible(f"This server has {e['cores_per_socket']} threads: the VM cannot have more vCPUs.")
    av = []
    if e.get("ram_mb") and r > e["ram_mb"]:
        raise NotPossible("The VM cannot have more memory than the server.")
    if c > 8:
        av.append("The free edition of ESXi does not power on VMs with more than 8 vCPUs.")
    return c, n, r, av


def _powered_off(e, purpose):
    if e["state"] != "powered_off":
        raise NotPossible(f"Shut down the VM to {purpose}." if e["state"] == "powered_on" else f"The VM is suspended. Resume it and shut it down to {purpose}.")


def _network_ok(conn, n):
    if n not in {r["name"] for r in conn["inv"].get("networks", [])}:
        raise NotPossible("That network does not exist on this server. Choose one from the list.")
    return n


def _iso_ok(s, v):
    v = str(v or "")
    if not re.fullmatch(re.escape(VOL) + r"/[^\"\n\r|]+\.iso", v, re.I) or "/../" in v or s.sh(f"[ -f {q(v)} ]")[0]:
        raise NotPossible("That ISO image no longer exists. Choose one from the list.")
    return v


def _ds_ok(conn, n, gb, whole):
    d = next((x for x in conn["inv"].get("datastores", []) if x["name"] == n), None)
    if n in conn.get("s3", ()):
        raise NotPossible(f"{n} is an S3 bucket: good for ISO images and backups, not for VM disks. Choose another datastore.")
    if not d or "/" in n:
        raise NotPossible("Choose a datastore from the list.")
    if whole and "VMFS" not in d["type"].upper():
        raise NotPossible("Reserving all the space is only possible on a VMFS datastore.")
    if whole and gb * GB > d["free_space"]:
        raise NotPossible(f"{n} has {size_text(d['free_space'])} free: {gb} reserved GB do not fit.")
    return d, ([f"{n} has {size_text(d['free_space'])} free. The disk can grow up to {gb} GB: if the datastore fills up, its VMs stop."] if gb * GB > d["free_space"] else [])


# ---------- script pieces ----------
def _st(i):
    return f"[ \"$(vim-cmd vmsvc/power.getstate {i} | tail -n 1)\" = "


def _until(i, state, n, bad):
    return f"i=0; until {_st(i)}{q(state)} ]; do [ $i -ge {n} ] && {{ echo {q(bad)}; return 1; }}; sleep 1; i=$((i+1)); done"


def _tasks(i):
    """Waits until ESXi finishes that VM's tasks: some commands return earlier."""
    return (f"""while :; do V=; for T in $(vim-cmd vmsvc/get.tasklist {i} 2>/dev/null | grep -o "haTask-[^']*"); do vim-cmd vimsvc/task_info "$T" 2>/dev/null | grep -qE 'state = "(running|queued)"' && V=1; done
[ -z "$V" ] && break; sleep 2; done""")


def _ids(i):
    return f"vim-cmd vmsvc/snapshot.get {i} | sed -n 's/^-*Snapshot Id *: *//p'"


def _power_on(i):
    return f"""vim-cmd vmsvc/power.on {i} > $D/on 2>&1 & P=$!; i=0
until {_st(i)}'Powered on' ]; do
  if [ $((i % 5)) = 4 ] && ! vim-cmd vmsvc/message {i} | grep -q 'No message'; then echo 'ESXi asks a question before powering it on. Answer it in the ESXi console:'; vim-cmd vmsvc/message {i}; return 1; fi
  if [ $i -ge 300 ] || {{ [ $i -ge 4 ] && ! kill -0 $P 2>/dev/null; }}; then echo 'The VM did not power on.'; cat $D/on; return 1; fi
  sleep 1; i=$((i+1))
done"""


def _put_vmx(e, changes, remove=()):
    """Writes the .vmx changing only those keys and makes ESXi read it again. -> step"""
    if "�" in e["_text"]:
        raise NotPossible("The VM's configuration file is not in UTF-8. Change it from ESXi itself.")
    if len(e["_sha"]) != 64:
        raise ConnectionFailure("The VM's configuration file could not be checked.")
    out, lowercase = {k.lower() for k in changes}, tuple(x.lower() + "." for x in remove)
    l = []
    for x in e["_text"].splitlines():
        k = x.split("=", 1)[0].strip().lower()
        if k not in out and not (lowercase and k.startswith(lowercase)):
            l.append(x)
    for k, v in changes.items():
        if '"' in str(v) or "\n" in str(v):
            raise NotPossible("A value contains quotes, which ESXi does not accept.")
        l.append(f'{k} = "{v}"')
    f, i = q(e["path"]), e["id"]
    view = "\n".join([f'{k} = "{v}"' for k, v in changes.items()] + [f"({x} is removed)" for x in remove])
    return _p("Save the VM configuration", f"""F={f}
[ "$(sha256sum "$F" | cut -d' ' -f1)" = {e['_sha']} ] || {{ echo 'The VM configuration changed in the meantime.'; return 1; }}
{_st(i)}'Powered off' ] || {{ echo 'The VM is no longer powered off.'; return 1; }}
cp "$F" "$F.panel-backup" && cat > "$F.panel" <<'{END}'
{chr(10).join(l)}
{END}
[ $? = 0 ] && cat "$F.panel" > "$F" && rm -f "$F.panel" && vim-cmd vmsvc/reload {i}""", f"cat {f}.panel-backup > {f}; vim-cmd vmsvc/reload {i}", f"# in {e['path']}\n{view}\nvim-cmd vmsvc/reload {i}")


def _s(title, steps, warnings=(), **k):
    """A plan whose steps cannot be undone: the result says so."""
    return dict(_plan(title, steps, warnings, **k), no_undo=True)


def _confirms(e):
    return dict(text=e["name"], asks=f"To confirm, type the name of the VM: {e['name']}")


# ---------- power ----------
def vm_power_on(conn, s, e, d):
    if e["state"] == "powered_on":
        raise NotPossible("The VM is already powered on.")
    v = "Resume" if e["state"] == "suspended" else "Power on"
    return _s(f"{v} {e['name']}", [_p(f"{v} the VM", _power_on(e["id"]), "", f"vim-cmd vmsvc/power.on {e['id']}")])


def _powered_on(e):
    if e["state"] != "powered_on":
        raise NotPossible("The VM is not powered on.")


def _tools(e, other_one):
    _powered_on(e)
    if not e["tools"]:
        raise NotPossible(f"VMware Tools does not respond inside the VM, and without it ESXi cannot ask the system. Do it from inside the VM or use \"{other_one}\".")


def vm_shutdown(conn, s, e, d):
    _tools(e, "Power off")
    i = e["id"]
    return _s(f"Shut down {e['name']}", [_p("Ask the system to shut down and wait", f"vim-cmd vmsvc/power.shutdown {i} || return 1\n" + _until(i, "Powered off", 300, "The system has not shut down in 5 minutes. It may still be at it."), "", f"vim-cmd vmsvc/power.shutdown {i}")])


def vm_reboot(conn, s, e, d):
    _tools(e, "Reset")
    return _s(f"Restart {e['name']}", [_p("Ask the system to restart", f"vim-cmd vmsvc/power.reboot {e['id']}")])


def vm_power_off(conn, s, e, d):
    if e["state"] == "powered_off":
        raise NotPossible("The VM is already powered off.")
    i = e["id"]
    return _s(f"Power off {e['name']}", [_p("Power it off abruptly", f"vim-cmd vmsvc/power.off {i} || return 1\n" + _until(i, "Powered off", 90, "The VM has not powered off."), "", f"vim-cmd vmsvc/power.off {i}")],
              ["It is like pulling the plug: whatever is not saved to disk is lost."], erases=True)


def vm_reset(conn, s, e, d):
    _powered_on(e)
    return _s(f"Reset {e['name']}", [_p("Reset it without telling the system", f"vim-cmd vmsvc/power.reset {e['id']}")], ["It is like pressing the reset button: whatever is not saved to disk is lost."], erases=True)


def vm_suspend(conn, s, e, d):
    _powered_on(e)
    i = e["id"]
    return _s(f"Suspend {e['name']}", [_p("Save its memory to disk and stop it", f"vim-cmd vmsvc/power.suspend {i} || return 1\n" + _until(i, "Suspended", 1100, "The VM has not finished suspending."), "", f"vim-cmd vmsvc/power.suspend {i}")],
              [f"It stops serving until you resume it. Takes about {size_text(e['ram_mb'] * 2**20)} on the datastore."])


# ---------- snapshots ----------
def snap_create(conn, s, e, d):
    n = _text(d.get("name"), 80, "The name")
    if not n:
        raise NotPossible("Give the snapshot a name.")
    if any(x["rdm"] for x in e["disks"]):
        raise NotPossible("The VM uses a physical disk (RDM). Take the snapshot from ESXi itself if it is compatible.")
    mem, still = bool(d.get("memory")) and e["state"] == "powered_on", bool(d.get("still")) and e["state"] == "powered_on" and not d.get("memory")
    if still and not e["tools"]:
        raise NotPossible("Leaving the disks in a consistent state requires VMware Tools inside the VM, and it does not respond.")
    o = f"vim-cmd vmsvc/snapshot.create {e['id']} {q(n)} {q(_text(d.get('description'), 200, 'The description'))} {int(mem)} {int(still)}"
    i = e["id"]
    return dict(_s(f"Take a snapshot of {e['name']}", [_p(f"Create \"{n}\"" + (" with the memory" if mem else ""), f"""A=$({_ids(i)} | wc -l); {o} > $D/order 2>&1
{_tasks(i)}
[ "$({_ids(i)} | wc -l)" -gt "$A" ] || {{ echo 'ESXi did not create the snapshot.'; cat $D/order; return 1; }}""", "", o)],
                   ["While it exists, the disk grows with every change. Delete it when you no longer need it: it is not a backup.", mem and "The VM may pause for a few seconds while the memory is saved."]), limit=6 * 3600)


def _snap(e, d):
    x = next((y for y in e["snapshots"] if y["id"] == str(d.get("snapshot"))), None)
    if not x:
        raise NotPossible("That snapshot no longer exists.")
    return x


def snap_revert(conn, s, e, d):
    x, i = _snap(e, d), e["id"]
    o = f"vim-cmd vmsvc/snapshot.revert {i} {x['id']} 0"
    return dict(_s(f"Revert {e['name']} to the snapshot \"{x['name']}\"", [_p("Go back to that moment", f"{o} > $D/order 2>&1 || {{ cat $D/order; return 1; }}\n{_tasks(i)}\ngrep -iE 'fault|failed|error' $D/order && return 1; true", "", o)],
                   ["Everything done in the VM since that snapshot is lost. If you want to keep it, take another one first.", "It will come back powered on, because it saved the memory." if x["memory"] else "It will be powered off, because that snapshot did not save the memory."], erases=True, confirm=_confirms(e)), limit=3600)


def snap_delete(conn, s, e, d):
    x, i = _snap(e, d), e["id"]
    o = f"vim-cmd vmsvc/snapshot.remove {i} {x['id']}"
    return dict(_s(f"Delete the snapshot \"{x['name']}\" of {e['name']}", [_p("Delete it and merge its data into the disk", f"{o} > $D/order 2>&1\n{_tasks(i)}\n{_ids(i)} | grep -qx {x['id']} && {{ echo 'The snapshot is still there.'; cat $D/order; return 1; }}; true", "", o)],
                   ["The VM stays as it is: you only lose the option of going back to that moment.", "With large disks it can take a while, and the VM will be slower meanwhile."], erases=True), limit=12 * 3600)


# ---------- create ----------
def _hw_version(conn):
    m = re.search(r"ESXi (\d+)\.(\d+)", conn["inv"].get("version", ""))
    v = (int(m[1]), int(m[2])) if m else (0, 0)
    if v[0] < 7:
        raise NotPossible("Creating VMs from the panel needs ESXi 7 or later.")
    return 17 if v[0] == 7 else 20


def vm_create(conn, s, _, d, iso=None):
    n, so = vm_name(d.get("name")), d.get("so")
    if so not in SYSTEMS:
        raise NotPossible("Choose an operating system from the list.")
    c, nu, r, av = _cpu_ram(conn, d)
    gb, whole = _integer(d.get("disk_gb"), 1, 62 * 1024, "The disk size"), d.get("standby") == "whole"
    ds, av2 = _ds_ok(conn, d.get("storage_name"), gb, whole)
    network = _network_ok(conn, d.get("network")) if d.get("network") else None
    iso = iso or (_iso_ok(s, d["iso"]) if d.get("iso") else None)
    hw, (_, ctl, nic) = _hw_version(conn), SYSTEMS[so]
    if n.lower() in {v["name"].lower() for v in conn["inv"].get("vms", [])}:
        raise NotPossible("There is already a VM with that name on this server.")
    dir_ = f"{VOL}/{ds['name']}/{n}"
    if not s.sh(f"[ -e {q(dir_)} ]")[0]:
        raise NotPossible(f"There is already a folder {n} on {ds['name']}. Use another name.")
    x = {".encoding": "UTF-8", "config.version": "8", "virtualHW.version": hw, "displayName": n, "guestOS": so, "memSize": r, "numvcpus": c, "cpuid.coresPerSocket": nu,
         "firmware": "bios" if d.get("firmware") == "bios" else "efi", "nvram": f"{n}.nvram", "pciBridge0.present": "TRUE"}
    for i in range(4, 8):
        x |= {f"pciBridge{i}.present": "TRUE", f"pciBridge{i}.virtualDev": "pcieRootPort", f"pciBridge{i}.functions": 8}
    x |= {"vmci0.present": "TRUE", "hpet0.present": "TRUE", "svga.present": "TRUE", "floppy0.present": "FALSE", "usb_xhci.present": "TRUE", "tools.syncTime": "FALSE",
          "scsi0.present": "TRUE", "scsi0.virtualDev": ctl, "scsi0:0.present": "TRUE", "scsi0:0.deviceType": "scsi-hardDisk", "scsi0:0.fileName": f"{n}.vmdk", "sata0.present": "TRUE"}
    x |= {"sata0:0.present": "TRUE", **_cd(iso, "sata0:0")}
    if network:
        x |= {"ethernet0.present": "TRUE", "ethernet0.virtualDev": nic, "ethernet0.networkName": network, "ethernet0.addressType": "generated"}
    t, f = "\n".join(f'{k} = "{v}"' for k, v in x.items()), f"{dir_}/{n}"
    type = "zeroedthick" if whole else "thin"
    steps = [_p(f"Create the folder {n} on {ds['name']}", f"mkdir {q(dir_)}", f"rmdir {q(dir_)}"),
             _p(f"Create the {gb} GB disk" + (", with all the space reserved" if whole else ", which grows as it is used"), f"vmkfstools -c {gb}G -d {type} {q(f + '.vmdk')}", f"vmkfstools -U {q(f + '.vmdk')}"),
             _p("Write the configuration", f"cat > {q(f + '.vmx')} <<'{END}'\n{t}\n{END}", f"rm -f {q(f + '.vmx')}", f"# {f}.vmx\n{t}"),
             _p("Register it on the server", f"vim-cmd solo/registervm {q(f + '.vmx')} > $D/register 2>&1; tail -n 1 $D/register | grep -qxE '[0-9]+' || {{ cat $D/register; return 1; }}", "", f"vim-cmd solo/registervm {q(f + '.vmx')}")]
    return _plan(f"Create the VM {n}", steps, av + av2 + ["It stays powered off. Power it on whenever you want" + (" and it will boot from the ISO." if iso else "; without an ISO it will have nothing to boot from.")])


def _cd(iso, c):
    return {f"{c}.deviceType": "cdrom-image", f"{c}.fileName": iso, f"{c}.startConnected": "TRUE"} if iso else {f"{c}.deviceType": "atapi-cdrom", f"{c}.fileName": "emptyBackingString", f"{c}.clientDevice": "TRUE", f"{c}.startConnected": "FALSE"}


# ---------- change ----------
def vm_edit(conn, s, e, d):
    _powered_off(e, "change its CPU, memory or name")
    c, nu, r, av = _cpu_ram(conn, d)
    n = vm_name(d.get("name")) if d.get("name") != e["name"] else e["name"]
    x = {k: v for k, v, old in (("displayName", n, e["name"]), ("numvcpus", c, e["cpus"]), ("cpuid.coresPerSocket", nu, e["cores_per_socket"]), ("memSize", r, e["ram_mb"])) if v != old}
    if not x:
        raise NotPossible("You have not changed anything.")
    if e["snapshots"]:
        av.append("Snapshots keep the previous configuration: if you revert to one, its CPU and memory also go back.")
    if "displayName" in x:
        av.append("Changes the visible name. The folder and the files keep the old one.")
    return _plan(f"Change {e['name']}", [_put_vmx(e, x)], av)


def _nics(e):
    return {x["key"]: x for x in e["nics"]}


def nic_network(conn, s, e, d):
    _powered_off(e, "change its network")
    x = _nics(e).get(d.get("key"))
    if not x:
        raise NotPossible("That network adapter no longer exists.")
    r = _network_ok(conn, d.get("network"))
    if r == x["network"]:
        raise NotPossible("It is already on that network.")
    return _plan(f"Move {e['name']} to the network {r}", [_put_vmx(e, {x["key"] + ".networkName": r})])


def nic_add(conn, s, e, d):
    _powered_off(e, "add a network adapter")
    r, used_all = _network_ok(conn, d.get("network")), {k.split(".")[0] for k in e["_vmx"] if k.startswith("ethernet")}
    n = next((i for i in range(10) if f"ethernet{i}" not in used_all), None)
    if n is None:
        raise NotPossible("The VM already has 10 network adapters.")
    m = e["nics"][0]["model"] if e["nics"] else SYSTEMS.get(e["so"], ("", "", "e1000"))[2]
    k = f"ethernet{n}"
    return _plan(f"Add a network adapter to {e['name']}", [_put_vmx(e, {k + ".present": "TRUE", k + ".virtualDev": m, k + ".networkName": r, k + ".addressType": "generated"})])


def nic_remove(conn, s, e, d):
    _powered_off(e, "remove a network adapter")
    x = _nics(e).get(d.get("key"))
    if not x:
        raise NotPossible("That network adapter no longer exists.")
    return _plan(f"Remove a network adapter from {e['name']}", [_put_vmx(e, {}, [x["key"]])], [f"The one on {x['network']} is removed. If you add another one, it will have a different MAC address."], erases=True)


def _disk(e, d):
    x = next((y for y in e["disks"] if y["key"] == d.get("key")), None)
    if not x:
        raise NotPossible("That disk no longer exists.")
    if x["rdm"]:
        raise NotPossible("It is a physical disk (RDM). Change it from ESXi itself.")
    return x


def disk_add(conn, s, e, d):
    _powered_off(e, "add a disk")
    gb, whole = _integer(d.get("disk_gb"), 1, 62 * 1024, "The disk size"), d.get("standby") == "whole"
    dir_ = e["path"].rsplit("/", 1)[0]
    ds, av = _ds_ok(conn, e["path"][len(VOL) + 1:].split("/")[0], gb, whole)
    m, x = e["_vmx"], {}
    used_ones = {k.split(".")[0] for k in m if re.match(DISK, k)}
    ctl = next((k.split(".")[0] for k in sorted(m) if re.fullmatch(r"(scsi|nvme|sata)\d+\.present", k) and m[k].upper() == "TRUE" and (not k.startswith("sata") or not any(y["key"].startswith("scsi") for y in e["disks"]))), None)
    ctl = next((y["key"].split(":")[0] for y in e["disks"] if not y["key"].startswith("ide")), ctl)
    if not ctl:
        ctl, x = "scsi0", {"scsi0.present": "TRUE", "scsi0.virtualDev": SYSTEMS.get(e["so"], ("", "lsilogic"))[1]}
    n = next((i for i in range(16 if ctl.startswith("scsi") else 15) if not (ctl.startswith("scsi") and i == 7) and f"{ctl}:{i}" not in used_ones), None)
    if n is None:
        raise NotPossible("There is no room left on the VM's disk controller.")
    base = e["path"].rsplit("/", 1)[1][:-4]
    f = next(f"{base}_{i}.vmdk" for i in range(1, 999) if f"{base}_{i}.vmdk" not in e["_ls"] and f"{base}_{i}-flat.vmdk" not in e["_ls"])
    k = f"{ctl}:{n}"
    return _plan(f"Add a {gb} GB disk to {e['name']}", [
        _p("Create the disk" + (", with all the space reserved" if whole else ", which grows as it is used"), f"vmkfstools -c {gb}G -d {'zeroedthick' if whole else 'thin'} {q(dir_ + '/' + f)}", f"vmkfstools -U {q(dir_ + '/' + f)}"),
        _put_vmx(e, {**x, k + ".present": "TRUE", k + ".deviceType": {"scsi": "scsi-hardDisk", "sata": "ata-hardDisk", "nvme": "nvme-hardDisk"}[ctl[:4]], k + ".fileName": f})], av + ["It must be formatted from inside the system."])


def disk_expand(conn, s, e, d):
    _powered_off(e, "expand a disk")
    x, gb = _disk(e, d), _integer(d.get("disk_gb"), 1, 62 * 1024, "The disk size")
    if e["snapshots"]:
        raise NotPossible("The VM has snapshots. Delete them first: a disk cannot be expanded while they exist.")
    if not x["bytes"] or gb * GB <= x["bytes"]:
        raise NotPossible(f"The disk already has {x['bytes'] / GB:.0f} GB. It can only grow.")
    _, av = _ds_ok(conn, x["path"][len(VOL) + 1:].split("/")[0], gb - x["bytes"] // GB, False)
    return dict(_s(f"Expand a disk of {e['name']} to {gb} GB", [_p(f"Expand {x['file'].rsplit('/', 1)[-1]}", f"{_st(e['id'])}'Powered off' ] || {{ echo 'The VM is no longer powered off.'; return 1; }}\nvmkfstools -X {gb}G {q(x['path'])} && vim-cmd vmsvc/reload {e['id']}", "", f"vmkfstools -X {gb}G {q(x['path'])}")],
                   av + ["It cannot be shrunk again.", "Afterwards the partition must be extended inside the system."]), limit=6 * 3600)


def disk_remove(conn, s, e, d):
    _powered_off(e, "remove a disk")
    x = _disk(e, d)
    if e["snapshots"]:
        raise NotPossible("The VM has snapshots that include that disk. Delete them first.")
    return _plan(f"Remove a disk from {e['name']}", [_put_vmx(e, {}, [x["key"]])], [f"The file is not deleted: it stays at {x['path']}."] + (["It is its only disk: the VM will not be able to boot."] if len(e["disks"]) == 1 else []), erases=True)


def cd_set(conn, s, e, d):
    _powered_off(e, "change the CD")
    iso, x = _iso_ok(s, d["iso"]) if d.get("iso") else None, {}
    c = e["cd"] and e["cd"]["key"]
    if not c:
        if not iso:
            raise NotPossible("The VM has no CD drive.")
        used_ones = {k.split(".")[0] for k in e["_vmx"] if k.startswith("sata0:")}
        c = next(f"sata0:{i}" for i in range(30) if f"sata0:{i}" not in used_ones)
        x = {"sata0.present": "TRUE"}
    return _plan(f"Insert an ISO into {e['name']}" if iso else f"Eject the ISO from {e['name']}", [_put_vmx(e, {**x, c + ".present": "TRUE", **_cd(iso, c)}, [c])], iso and [f"{iso.rsplit('/', 1)[-1]} is connected at power on."] or [])


# ---------- delete ----------
def vm_unregister(conn, s, e, d):
    _powered_off(e, "remove it from the inventory")
    f = q(e["path"])
    return _plan(f"Remove {e['name']} from the inventory", [_p("Remove it from this server", f"vim-cmd vmsvc/unregister {e['id']}", f"vim-cmd solo/registervm {f}")], ["Its files are not touched: it can be registered again.", f"They are at {e['path'].rsplit('/', 1)[0]}."], erases=True)


def vm_delete(conn, s, e, d):
    _powered_off(e, "delete_it")
    i = e["id"]
    if any(x["rdm"] for x in e["disks"]):
        raise NotPossible("The VM uses a physical disk (RDM). Delete it from ESXi itself.")
    out = [x["path"] for x in e["disks"] if x["file"].startswith("/") and not x["file"].startswith(e["path"].rsplit("/", 1)[0] + "/")]
    if out:
        raise NotPossible("The VM has disks in another folder: " + ", ".join(out) + ". Remove them from the VM first or delete it from ESXi itself.")
    return _s(f"Delete {e['name']} and its disks", [_p("Delete the VM", f"{_st(i)}'Powered off' ] || {{ echo 'The VM is no longer powered off.'; return 1; }}\nvim-cmd vmsvc/destroy {i} > $D/order 2>&1\n{_tasks(i)}\nvim-cmd vmsvc/getallvms | grep -qE '^{i} ' && {{ echo 'ESXi did not delete it.'; cat $D/order; return 1; }}; true", "", f"vim-cmd vmsvc/destroy {i}")],
              [f"Its disks ({len(e['disks'])}, {size_text(sum(x['bytes'] for x in e['disks']))} in total) and its snapshots ({len(e['snapshots'])}) are deleted forever. There is no recycle bin."], erases=True, confirm=_confirms(e))


OPS = {f.__name__: f for f in (vm_power_on, vm_shutdown, vm_reboot, vm_power_off, vm_reset, vm_suspend, snap_create, snap_revert, snap_delete, vm_create, vm_edit, nic_network, nic_add, nic_remove,
                               disk_add, disk_expand, disk_remove, cd_set, vm_unregister, vm_delete)}


def plan_op(conn, op, d):
    with session(conn) as s:
        return OPS[op](conn, s, None if op == "vm_create" else read(conn, s, str(d.get("path"))), d)


def view(conn, path):
    with session(conn) as s:
        return public(read(conn, s, path))


# ---------- console ----------
def ticket(conn, path):
    """Single-use entry to the VM's screen, and the ESXi web certificate read over SSH so as not to trust any other."""
    with session(conn) as s:
        v, _, cur = _find(s, path)
        if cur != "powered_on":
            raise NotPossible("The VM is not powered on: there is no screen to see.")
        t = s.sh(f"vim-cmd vmsvc/acquireticket {v['id']} webmks; echo @@; cat /etc/vmware/ssl/rui.crt", 30)[1]
    a, _, cert = t.partition("@@")
    m = re.search(r'ticket = "([^"]+)"', a)
    if not m or "BEGIN CERTIFICATE" not in cert:
        raise ConnectionFailure("ESXi did not give access to the VM's screen. Open it in its own web interface.")
    p = re.search(r"port = (\d+)", a)
    return dict(id=v["id"], ticket=m[1], port=int(p[1]) if p else 443, cert=cert.strip())
