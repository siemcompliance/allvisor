"""Creating a VM with Linux already installed: the official image, checked, becomes its disk, and on the first start the system configures itself.

Unlike the other changes, several steps are done by the panel itself (download, send, wait), so it runs here and not on the server.
The VM's password never reaches the server: only its hash, on a CD that is deleted as soon as the first start is over.
"""
import re
import secrets
import time

from . import copies, db, esxi_config, esxi_vm, images, proxmox, pve_config, pve_vm, seed
from .db import database, leave
from .esxi_config import NotPossible, _integer, _p, _plan, q
from .ssh import ConnectionFailure

FIRST = 40 * 60        # what the first start may take
KEEP = 7 * 86400       # how long a password made up by the panel waits to be seen
SHARED = ("dir", "nfs", "cifs", "cephfs", "btrfs", "glusterfs")


def options():
    return [dict(id=k, name=v["name"]) for k, v in images.CATALOG.items()]


def _common(conn, d):
    x = images.one(str(d.get("system") or ""))
    e = seed.settings(d)
    e["group"] = x["group"]
    gb = _integer(d.get("disk_gb"), 10, 62 * 1024, "The system disk")
    if e["access"] == "typed" and d.get("guest_password"):
        seed.check_password(str(d["guest_password"]), e["username"])
    s = "0" * 64 if conn["demo"] else images.published(x)
    agent = "open-vm-tools" if conn["type"] == "esxi" else "qemu-guest-agent"
    e["agent"] = agent if e["tools"] and agent not in x["agent"] else ""
    return x, e, gb, s


def _texts(x, e, s, have, conn):
    where = x["url"].split("/")[2]
    n = e["network"]
    first = _p(f"Use the image of {x['name']} that is already on the panel's computer, checking it again" if have else f"Download {x['name']} from {where} and check it against its maker's checksum", s, "", f"{x['url']}{x['file']}\nchecksum {s}")
    told = [f"name {e['hostname']}", f"user {e['username']}, administrator with sudo", {"key": f"access with {len(e['keys'])} SSH key" + ("s" if len(e["keys"]) > 1 else "") + ", without password", "generated": "a password the panel makes up and shows only once, here", "typed": "the password you type"}[e["access"]] + (f", and {len(e['keys'])} SSH key(s)" if e["keys"] and e["access"] != "key" else ""),
            "IP by DHCP" if n["dhcp"] else f"IP {n['ip']}" + (f", gateway {n['gateway']}" if n["gateway"] else "") + (f", DNS {' and '.join(n['dns'])}" if n["dns"] else "")]
    told += [f"time zone {e['timezone']}"] if e["timezone"] else []
    told += [f"disk of {y['gb']} GB in {y['mount']}" for y in e["extra_disks"] if y["mount"]] + ([f"install {e['agent']}"] if e["agent"] else [])
    warn = []
    if e["agent"]:
        warn.append(f"{e['agent']} is installed from the internet on the first start, so that the panel can shut the VM down properly" + (" and see its IP" if conn["type"] == "esxi" else "") + ". If the VM has no way out to the internet, the rest is done all the same.")
    if any(not y["mount"] for y in e["extra_disks"]):
        warn.append("The extra disks without a folder stay empty: they must be formatted from inside.")
    if not n["dhcp"] and not n["gateway"]:
        warn.append("Without a gateway, the VM will only see its own network.")
    if x["id"].endswith("-10") and x["group"] == "wheel":
        warn.append(f"{x['name']} needs a processor with AVX2 (Intel from 2013, AMD from 2015). On an older one it does not start.")
    if conn["demo"]:
        warn.append("Simulated server: nothing is downloaded and there is no system inside.")
    return first, ["The system will have: " + "; ".join(told) + "."] + warn


LAST = (f"Power it on and wait for the first start to finish. It powers itself off when it is done", "Remove the configuration CD and delete it", "Power it on")


# ---------- ESXi ----------
def plan_esxi(conn, d):
    x, e, gb, s_ = _common(conn, d)
    with esxi_config.session(conn) as s:
        n = esxi_vm.vm_name(d.get("name"))
        dir_ = f"{esxi_vm.VOL}/{d.get('storage_name')}/{n}"
        disks = [f"{n}_{i}.vmdk" for i, _ in enumerate(e["extra_disks"], 1)]
        if not d.get("network"):
            raise NotPossible("Choose the network of the VM.")
        p = esxi_vm.vm_create(conn, s, None, dict(d, name=n, so=x["esxi"], disk_gb=gb, standby="thin", firmware="efi", iso=None), iso="first-start.iso")
    mac = d.get("_mac") or "00:50:56:" + ":".join(f"{v:02x}" for v in (secrets.randbelow(0x40), secrets.randbelow(256), secrets.randbelow(256)))
    folder, _, vmx, reg = p["steps"]
    out = vmx["show"].split("\n")
    out = [l for l in out if not l.startswith("ethernet0.addressType")] + ['ethernet0.addressType = "static"', f'ethernet0.address = "{mac}"']
    for i, f in enumerate(disks, 1):
        k = f"scsi0:{i}"
        out += [f'{k}.present = "TRUE"', f'{k}.deviceType = "scsi-hardDisk"', f'{k}.fileName = "{f}"']
    base = f"{dir_}/{n}"
    vmx = _p("Write the configuration", f"cat > {q(base + '.vmx')} <<'{esxi_vm.END}'\n" + "\n".join(out[1:]) + f"\n{esxi_vm.END}", "", "\n".join(out))
    t = q(base + ".vmdk")
    turn = _p(f"Turn the image into its {gb} GB disk, which grows as it is used", f"vmkfstools -i {q(dir_ + '/image.vmdk')} -d thin {t} && rm -f {q(dir_ + '/image.vmdk')} || return 1\nH=$(sed -n 's/^RW \\([0-9]*\\) .*/\\1/p' {t} | head -n 1)\n[ \"${{H:-0}}\" -ge {gb * 2**21} ] || vmkfstools -X {gb}G {t}", "",
              f"vmkfstools -i {q(dir_ + '/image.vmdk')} -d thin {t}\nvmkfstools -X {gb}G {t}")
    more = [_p(f"Create the extra disk of {y['gb']} GB", f"vmkfstools -c {y['gb']}G -d thin {q(dir_ + '/' + f)}", "") for y, f in zip(e["extra_disks"], disks)]
    first, av = _texts(x, e, s_, not conn["demo"] and images.have(x, s_), conn)
    cd = f"{dir_}/first-start.iso"
    steps = [first, folder, _p("Send the image to the server", dir_ + "/image.vmdk", "", f"cat > {q(dir_ + '/image.vmdk')}"), turn, *more, _p("Send the CD with the configuration of the first start", cd, "", f"cat > {q(cd)}"), vmx, reg,
             _p(LAST[0], "", "", "vim-cmd vmsvc/power.on ID"), _p(LAST[1], "", "", f"rm -f {q(cd)}"), _p(LAST[2], "", "", "vim-cmd vmsvc/power.on ID")]
    warn = [w for w in p["warnings"] if not w.startswith("It stays powered off")] + av
    return dict(_plan(f"Create the VM {n} with {x['name']}", steps, warn), no_undo=True, keep=dict(_mac=mac, path=base + ".vmx"), install=dict(system=x["id"], sum=s_, mac=mac, dir=dir_, name=n, path=base + ".vmx", cd=cd, disks=disks, scripts=len(more) + 1, wait=len(steps) - 2))


# ---------- Proxmox ----------
def _version(conn):
    m = re.search(r"(\d+)\.(\d+)", conn["inv"].get("version", ""))
    return (int(m[1]), int(m[2])) if m else (99, 0)


def plan_pve(conn, t, d):
    if _version(conn) < (8, 4):
        raise NotPossible("Creating VMs from an image needs Proxmox VE 8.4 or later: earlier ones do not accept disk images through their API. Update Proxmox, or create the VM with an ISO.")
    perms = pve_config.permissions(conn, t)
    if not (perms["vm"] and perms["iso"] and perms["storage_name"]):
        raise NotPossible("The panel lacks permissions on this Proxmox to upload the image and create the VM. Press \"Permissions\" in its storage tab and grant them again.")
    x, e, gb, s_ = _common(conn, d)
    node = pve_config._node(conn, t, d.get("node"))
    o = pve_vm.options(conn, t, node)
    n = pve_vm._name(d.get("name"))
    if n.lower() in {v["name"].lower() for v in conn["inv"].get("vms", [])}:
        raise NotPossible("There is already a VM with that name on this server.")
    c, r = pve_vm._cpu_ram(o, d)
    a, av = pve_vm._sto(o, d.get("storage_name"), gb + sum(y["gb"] for y in e["extra_disks"]))
    s3 = conn.get("s3", ())
    there = {y["storage"]: y for y in proxmox.api(conn, t, "GET", "/storage")}
    ok = [y for y in proxmox.api(conn, t, "GET", f"/nodes/{node}/storage", dict(enabled=1)) if y.get("active", 1) and y["storage"] not in s3 and there.get(y["storage"], {}).get("type") in SHARED]
    has = lambda y, k: k in str(there[y["storage"]].get("content") or "").split(",")
    isos = [y["storage"] for y in ok if has(y, "iso")]
    if not isos:
        raise NotPossible(f"There is no storage on {node} that accepts ISO images, and the configuration of the first start goes on one.")
    imp = next((y for y in ok if has(y, "import")), None)
    opening = None
    if not imp:
        imp = next((y for k in ("local", None) for y in ok if (y["storage"] == k or k is None) and has(y, "iso")), None)
        before = there[imp["storage"]]["content"]
        opening = pve_config._call(f"Let {imp['storage']} also keep images to import", "PUT", f"/storage/{imp['storage']}", dict(content=before + ",import"))
    if 0 < int(imp.get("avail") or 0) < 2 * 2**30:
        raise NotPossible(f"{imp['storage']} needs at least 2 GB free to receive the image.")
    iso = "local" if "local" in isos else isos[0]
    i = int(proxmox.api(conn, t, "GET", "/cluster/nextid"))
    mac = d.get("_mac") or "BC:24:11:" + ":".join(f"{secrets.randbelow(256):02X}" for _ in range(3))
    mark = f"allvisor-{i}-{mac.replace(':', '')[-6:].lower()}"
    image, cd, s = f"{imp['storage']}:import/{mark}.qcow2", f"{iso}:iso/{mark}.iso", a["name"]
    y = dict(vmid=i, name=n, ostype="l26", cores=c, sockets=1, memory=r, cpu="x86-64-v3" if x["group"] == "wheel" and x["id"].endswith("-10") else "x86-64-v2-AES", scsihw="virtio-scsi-single", agent=1, bios="ovmf", machine="q35", efidisk0=f"{s}:1,efitype=4m",
             scsi0=f"{s}:0,import-from={image},iothread=1", serial0="socket", ide2=f"{cd},media=cdrom", net0=f"virtio={mac}," + pve_vm._network(o, d) + ",firewall=1", boot="order=scsi0")
    for k, z in enumerate(e["extra_disks"], 1):
        y[f"scsi{k}"] = f"{s}:{z['gb']},iothread=1"
    first, more = _texts(x, e, s_, not conn["demo"] and images.have(x, s_), conn)
    up = lambda what, v: f"pvesh create /nodes/{node}/storage/{v.split(':')[0]}/upload --content {what} --filename {v.rsplit('/', 1)[1]}"
    b = f"/nodes/{node}/qemu/{i}"
    steps = [first, *([opening] if opening else []), _p(f"Send the image to {imp['storage']}, on {node}", image, "", up("import", image)), _p("Send the CD with the configuration of the first start", cd, "", up("iso", cd)),
             pve_config._call(f"Create the VM {i} on {node}, with the image as its disk on {s}" + (f" and {len(e['extra_disks'])} more" if e["extra_disks"] else ""), "POST", f"/nodes/{node}/qemu", y), pve_config._call(f"Expand its disk to {gb} GB", "PUT", b + "/resize", dict(disk="scsi0", size=f"{gb}G")),
             pve_config._call("Delete the image from the server: the disk already has it", "DELETE", f"/nodes/{node}/storage/{imp['storage']}/content/{image}"),
             _p(LAST[0], "", "", f"pvesh create {b}/status/start"), _p(LAST[1], "", "", f"pvesh set {b}/config --ide2 none,media=cdrom\npvesh delete /nodes/{node}/storage/{iso}/content/{cd}"), _p(LAST[2], "", "", f"pvesh create {b}/status/start")]
    return dict(_plan(f"Create the VM {n} with {x['name']}", steps, av + more), no_undo=True, keep=dict(_mac=mac, path=f"qemu/{i}"), install=dict(system=x["id"], sum=s_, mac=mac, node=node, base=b, path=f"qemu/{i}", name=n, image=image, cd=cd, opening=bool(opening), wait=len(steps) - 2))


OPS = ("vm_install",)


def plan_op(conn, t, d):
    return plan_esxi(conn, d) if conn["type"] == "esxi" else plan_pve(conn, t, d)


# ---------- running ----------
class _Uncertain(Exception):
    pass


def _until_off(state, demo, say):
    """Waits for the VM to power itself off. A cut in the connection with the server is not the end."""
    finish, seen = time.time() + FIRST, None
    while time.time() < finish:
        try:
            seen = state()
            if seen == "powered_off":
                return
        except ConnectionFailure as e:
            say(f"The server does not answer for now: {e}")
        time.sleep(.5 if demo else 5)
    raise _Uncertain("The VM is created and powered on, but its first start has not finished after 40 minutes. Look at its screen: it may be waiting for a network that does not answer. The CD with its configuration is still connected; it has the hash of the password, so eject it and delete it when you finish.")


def run(i, conn, t, plan, d, secret, progress, say, resume=False):
    """-> (state, text). resume: another copy, or this one before closing, had already powered it on for the first time."""
    z, steps, step = plan["install"], plan["steps"], [0]
    esxi = conn["type"] == "esxi"

    def done(k=1):
        step[0] += k
        progress(step[0])
        say("")

    def part(p):
        from . import changes
        at = step[0]
        copies.start()
        if esxi:
            cur, text = changes._esxi(secrets.token_hex(8), conn, dict(p, limit=3600), "", lambda n: progress(at + n))
        else:
            cur, text = pve_config.execute(conn, t, p["steps"], lambda n, _="": progress(at + n), 3600)
        if cur != "done":
            raise (_Uncertain if cur == "uncertain" else NotPossible)(text or "The server gave no reason.")
        done(len(p["steps"]))

    def state():
        if esxi:
            with esxi_config.session(conn) as s:
                v = next((v for v in s.h.vms() if v["path"] == z["path"]), None)
                if not v:
                    raise NotPossible("The VM is no longer on the server.")
                return esxi_vm.STATE[s.h.state(v["id"])]
        x = proxmox.api(conn, t, "GET", z["base"] + "/status/current")
        return "powered_off" if x.get("status") == "stopped" else "powered_on"

    def power_on():
        if state() != "powered_off":
            return
        o = esxi_vm.plan_op(conn, "vm_power_on", dict(path=z["path"])) if esxi else pve_vm.plan_op(conn, t, "vm_power_on", dict(path=z["path"]))
        at = step[0]
        part(o)
        step[0] = at

    def finish():
        """From the first start to the end. It can be repeated without harm."""
        say("Waiting for the first start to finish. It usually takes from 1 to 5 minutes.")
        _until_off(state, conn["demo"], say)
        done()
        at = step[0]
        if esxi:
            with esxi_config.session(conn) as s:
                e = esxi_vm.read(conn, s, z["path"])
            o = esxi_vm._put_vmx(e, esxi_vm._cd(None, "sata0:0") | {"sata0:0.present": "TRUE"}, ["sata0:0"])
            part(dict(plan, steps=[dict(o, perform=o["perform"] + f" || return 1\nrm -f {q(z['cd'])} {q(z['path'] + '.panel-backup')}", undo="")], risk=False))
        else:
            c = proxmox.api(conn, t, "GET", z["base"] + "/config")
            if z["cd"] in str(c.get("ide2")):
                part(dict(steps=[pve_config._call("", "PUT", z["base"] + "/config", dict(ide2="none,media=cdrom"))]))
            _erase(z["cd"])
        step[0] = at
        done()
        power_on()
        step[0] = len(steps) - 1
        done()

    def _erase(v):
        a = v.split(":")[0]
        there = proxmox.api(conn, t, "GET", f"/nodes/{z['node']}/storage/{a}/content", dict(content=v.split(":")[1].split("/")[0]), timeout=30)
        if v in [y["volid"] for y in there]:
            pve_config.call(conn, t, "DELETE", f"/nodes/{z['node']}/storage/{a}/content/{v}", None)

    def clean():
        """Only before the first start: what is deleted was made here a moment ago."""
        if esxi:
            f = " ".join(q(f"{z['dir']}/{y}") for y in ("image.vmdk", "image.vmdk.uploading", "first-start.iso", "first-start.iso.uploading", z["name"] + ".vmx", z["name"] + ".nvram"))
            with esxi_config.session(conn) as s:
                v = next((v for v in s.h.vms() if v["path"] == z["path"]), None)
                s.sh((f"vim-cmd vmsvc/unregister {v['id']}\n" if v else "") + "".join(f"[ -f {q(z['dir'] + '/' + y)} ] && vmkfstools -U {q(z['dir'] + '/' + y)}\n" for y in [z["name"] + ".vmdk", *z["disks"]]) + f"rm -f {f}\nrmdir {q(z['dir'])}; true", 120)
                if not s.sh(f"[ -e {q(z['dir'])} ]")[0]:
                    raise NotPossible(f"files are left in {z['dir']}.")
            return
        if "vm" in made:
            pve_config.call(conn, t, "DELETE", z["base"], {"destroy-unreferenced-disks": 0})
        for v in (z["image"], z["cd"]):
            _erase(v)
    made = []
    try:
        if resume:
            step[0] = z["wait"] - 1
            power_on()        # it may have closed right before
            finish()
            return "done", ""
        x, e, gb, _ = _common(conn, d)
        password = seed.generate() if e["access"] == "generated" else secret if e["access"] == "typed" else ""
        if e["access"] == "typed" and not password:
            raise NotPossible("Type the password for the VM.")
        cd = seed.disc(e, z["mac"], seed.crypt(password) if password else "", e["agent"])
        if conn["demo"]:
            f = images.DIR / "demo.img"
            images.DIR.mkdir(exist_ok=True, mode=0o700)
            f.write_bytes(b"simulated")
            time.sleep(1)
        else:
            f = images.download(x, z["sum"], say)
        if esxi:
            temp = None
            try:
                if not conn["demo"]:
                    temp = images.DIR / f"{x['id']}-{secrets.token_hex(4)}.part"
                    images.to_vmdk(f, temp, say)
                done()
                copies.start()
                part(dict(plan, steps=[steps[1]]))
                made.append("folder")
                with esxi_config.session(conn) as s:
                    say("Sending the image to the server")
                    copies.start()
                    s.upload(f"{z['dir']}/image.vmdk", temp or f)
                    done()
            finally:
                temp and temp.unlink(missing_ok=True)
            part(dict(plan, steps=steps[3:3 + z["scripts"]]))
            with esxi_config.session(conn) as s:
                copies.start()
                s.upload(z["cd"], cd)
            done()
            part(dict(plan, steps=steps[-5:-3]))
        else:
            done()
            made.append("files")
            if z["opening"]:
                part(dict(steps=[steps[1]]))
            k = 2 if z["opening"] else 1
            say("Sending the image to the server")
            a, n = z["image"].split(":import/")
            copies.start()
            pve_config.upload(conn, t, z["node"], a, n, f, "import", "0" * 64 if conn["demo"] else z["sum"])
            done()
            a, n = z["cd"].split(":iso/")
            copies.start()
            pve_config.upload(conn, t, z["node"], a, n, cd)
            done()
            made.append("vm")
            part(dict(steps=steps[k + 2:k + 5]))
        if e["access"] == "generated":      # before it exists in the VM: if this fails, there is nothing to get into
            with database(write=True) as c:
                leave(c, f"guest:{i}", password, KEEP)
        made.append("on")
        power_on()
        progress(z["wait"] - 1)
        step[0] = z["wait"] - 1
        db.persist(lambda c: c.execute("UPDATE changes SET first_start=1 WHERE id=?", (i,)))
        finish()
        return "done", ""
    except _Uncertain as x:
        return "uncertain", str(x)
    except copies.NotSigned:
        raise
    except (NotPossible, ConnectionFailure) as x:
        if resume or "on" in made:
            return "uncertain", f"{x}\nThe VM is created. Check it, and that its configuration CD ({z['cd']}) is no longer there."
        try:
            made and clean()
        except (NotPossible, ConnectionFailure) as y:
            return "uncertain", f"{x}\nWhat had been created could not be deleted either: {y}"
        return "failed", f"{x}" + ("\nWhat had been created has been deleted." if made else "")
