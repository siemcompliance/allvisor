"""KVM against a real libvirt with real QEMU VMs, over real SSH. Without hardware acceleration: the VMs only have to boot.

Needs Linux, root, sshd, and libvirt with QEMU. Uses 127.0.1.31:2231.
"""
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import pytest

import platforms as pl
import test_prepare as tp
from conftest import ROOT_DIR

sys.path.insert(0, ROOT_DIR)
VIRSH = ["virsh", "-q", "-c", "qemu:///system"]


def v(*a, ok=True):
    r = subprocess.run([*VIRSH, *a], capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"})
    assert r.returncode == 0 or not ok, r.stderr
    return r.stdout.strip()


def _libvirt():
    if not all(map(shutil.which, ("virsh", "qemu-img", "qemu-system-x86_64"))) or getattr(os, "geteuid", lambda: 1)():
        return False
    if subprocess.run([*VIRSH, "version"], capture_output=True).returncode and shutil.which("libvirtd"):
        for d in ("virtlogd", "libvirtd"):      # a container, without systemd
            subprocess.run([d, "-d"], capture_output=True)
        time.sleep(3)
    return not subprocess.run([*VIRSH, "version"], capture_output=True).returncode


pytestmark = pytest.mark.skipif(not os.path.exists("/usr/sbin/sshd") or not _libvirt(), reason="no libvirt lab")
ODD_ONE = "a; b 'z $(id)"
ODD = "odd; name 'x' $(id) ñ"       # with double quotes, AppArmor does not let libvirt start it


@pytest.fixture(scope="module")
def lab(admin):
    d = tempfile.mkdtemp(prefix="kvm-", dir="/var/tmp")
    os.chmod(d, 0o755)
    os.makedirs("/run/sshd", exist_ok=True)
    os.chmod("/run/sshd", 0o755)
    subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-N", "", "-f", d + "/hk"], check=True)
    open(d + "/keys", "w").close()
    open(d + "/conf", "w").write(tp.NO_PENALTY + f"Port 2231\nListenAddress 127.0.1.31\nHostKey {d}/hk\nAuthorizedKeysFile {d}/keys\nStrictModes no\nPidFile none\nPermitRootLogin yes\nUsePAM no\nPasswordAuthentication no\n")
    p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-E", d + "/log", "-f", d + "/conf"])
    n = "av" + secrets.token_hex(3)
    v("pool-create-as", n, "dir", "--target", d)
    from app import gateway
    open(d + "/boot.iso", "wb").write(gateway.image(dict(name="t", ip="10.99.0.5/24", gateway_ip="", dns=[], seed="0" * 64)))      # a small Linux that listens to the power button
    names = {"web": f"{n}-web", "raw": f"{n}-raw", "odd": f"{n} {ODD}", "linux": f"{n}-linux"}
    for k, name in names.items():
        f = "raw" if k == "raw" else "qcow2"
        subprocess.run(["qemu-img", "create", "-q", "-f", f, f"{d}/{k}.img", "8G"], check=True)
        xml = f"""<domain type='qemu'><name>{name.replace('&', '&amp;').replace('"', '&quot;')}</name><memory unit='MiB'>{768 if k == 'linux' else 128}</memory><vcpu>{2 if k == 'linux' else 1}</vcpu>
<os><type arch='x86_64' machine='{'q35' if k == 'linux' else 'pc'}'>hvm</type>{f"<loader readonly='yes' type='pflash'>/usr/share/OVMF/OVMF_CODE_4M.fd</loader><nvram template='/usr/share/OVMF/OVMF_VARS_4M.fd'>{d}/vars.fd</nvram><boot dev='cdrom'/>" if k == 'linux' else ''}</os>
<features><acpi/></features><cpu mode='custom'><model>{'Nehalem' if k == 'linux' else 'qemu64'}</model></cpu><devices><disk type='file' device='disk'><driver name='qemu' type='{f}'/><source file='{d}/{k}.img'/><target dev='vda' bus='virtio'/></disk>
{f"<disk type='file' device='cdrom'><source file='{d}/boot.iso'/><target dev='sda' bus='sata'/><readonly/></disk>" if k == 'linux' else ''}<interface type='user'><mac address='52:54:00:aa:bb:0{len(k)}'/><model type='virtio'/></interface></devices></domain>"""
        open(d + "/x.xml", "w").write(xml)
        v("define", d + "/x.xml")
    try:
        yield dict(d=d, pool=n, names=names, key=d + "/keys")
    finally:
        for name in names.values():
            v("destroy", name, ok=False)
            for s in v("snapshot-list", name, "--name", ok=False).splitlines():
                v("snapshot-delete", name, "--metadata", "--snapshotname", s, ok=False)
            v("undefine", name, "--nvram", ok=False)
        v("pool-destroy", n, ok=False)
        p.kill()
        shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(scope="module")
def cid(admin, lab):
    at = dict(type="kvm", name="KVM 1", address="127.0.1.31", port=2231, user="root")
    assert "does not accept the panel's key" in pl.add(admin, wait=502, **at)
    order = admin("platforms")["kvm"]["command"]       # the very command that is shown to the person
    subprocess.run(["sh", "-c", order.replace("~/.ssh/authorized_keys", lab["key"]).replace("~/.ssh", lab["d"] + "/dot")], check=True)
    assert "libvirt" not in str(admin("connections"))
    return pl.add(admin, **at)


def test_inventory(admin, lab, cid):
    x = pl.server(admin, cid)
    i = x["inventory"]
    assert x["error"] is None and x["platform"] == "KVM (libvirt)" and i["version"].startswith("KVM on ") and "QEMU" in i["version"]
    assert i["machines"][0]["cores_per_socket"] == os.cpu_count() and i["machines"][0]["ram_mb"] > 500
    assert next(d for d in i["datastores"] if d["name"] == lab["pool"])["total"] > 2**30
    for k, n in lab["names"].items():
        w = pl.vm(admin, cid, n)
        assert (w["ds"], w["state"], w["ram_mb"], w["cpus"], w["disks"]) == (lab["pool"], "powered_off", 768 if k == "linux" else 128, 2 if k == "linux" else 1, 1)
    assert "secret_value" not in str(x) and x["ops"] and not x["has_password"]


def test_power(admin, lab, cid):
    for k in ("web", "odd"):
        n = lab["names"][k]
        p = pl.vm(admin, cid, n)["path"]
        r = pl.done(admin, cid, "vm_power_on", path=p)
        assert r["steps"][0]["order"] == f"virsh start {p}"
        assert v("domstate", n) == "running" and pl.vm(admin, cid, n)["state"] == "powered_on"
        assert "already powered on" in pl.refused(admin, cid, "vm_power_on", path=p)
    pl.done(admin, cid, "vm_suspend", path=p)
    assert v("domstate", n) == "paused" and pl.look(admin, cid, p)["state"] == "suspended"
    pl.done(admin, cid, "vm_power_on", path=p)
    assert v("domstate", n) == "running"
    pl.done(admin, cid, "vm_reset", path=p)
    pl.done(admin, cid, "vm_power_off", path=p)
    assert v("domstate", n) == "shut off"
    assert "not powered on" in pl.refused(admin, cid, "vm_shutdown", path=p)


def test_shut_down_in_order(admin, lab, cid):
    p = pl.vm(admin, cid, lab["names"]["linux"])["path"]
    pl.done(admin, cid, "vm_power_on", path=p)
    e = pl.look(admin, cid, p)
    assert e["firmware"] == "efi" and e["cd"]["iso"].endswith("boot.iso") and [d["key"] for d in e["disks"]] == ["vda"] and e["disks"][0]["bytes"] == 8 * 2**30
    end = time.time() + 240
    while time.time() < end and os.path.getsize(lab["d"] + "/linux.img") < 2**20:       # it formats its disk when it has finished booting
        time.sleep(1)
    time.sleep(5)
    pl.done(admin, cid, "vm_shutdown", path=p, limit=400)
    assert v("domstate", lab["names"]["linux"]) == "shut off" and "shutdown" in v("domstate", "--reason", lab["names"]["linux"])


def test_snapshots(admin, lab, cid):
    n = lab["names"]["web"]
    p = pl.vm(admin, cid, n)["path"]
    r = pl.done(admin, cid, "snap_create", path=p, name="before-update", description="it's a \"test\"; reboot")
    assert "stopped while its memory" in " ".join(r["warnings"])
    pl.done(admin, cid, "snap_create", path=p, name="second.2")
    s = pl.look(admin, cid, p)["snapshots"]
    assert [(x["name"], x["memory"], x["level"], x["current"]) for x in s] == [("before-update", True, 0, False), ("second.2", True, 1, True)]
    assert s[0]["description"] == "it's a \"test\"; reboot" and abs(s[0]["when_text"] - time.time()) < 300
    assert "already a snapshot" in pl.refused(admin, cid, "snap_create", path=p, name="before-update")
    assert "letters" in pl.refused(admin, cid, "snap_create", path=p, name="x; destroy") and "letters" in pl.refused(admin, cid, "snap_create", path=p, name="with spaces")
    pl.done(admin, cid, "vm_power_off", path=p)
    pl.done(admin, cid, "snap_revert", path=p, snapshot=s[1]["id"])
    assert v("domstate", n) == "running"         # it kept the memory
    for x in s:
        pl.done(admin, cid, "snap_delete", path=p, snapshot=x["id"])
    assert not pl.look(admin, cid, p)["snapshots"] and v("domstate", n) == "running"
    pl.done(admin, cid, "vm_power_off", path=p)
    v("snapshot-create-as", n, "--name", ODD_ONE)       # another tool has fewer scruples
    for op in ("snap_revert", "snap_delete"):
        pl.done(admin, cid, op, path=p, snapshot=ODD_ONE)
    pl.done(admin, cid, "snap_create", path=p, name="off", memory=True)
    s = pl.look(admin, cid, p)["snapshots"]
    assert not s[0]["memory"]
    pl.done(admin, cid, "vm_power_on", path=p)
    assert "cut off first" in " ".join(pl.done(admin, cid, "snap_revert", path=p, snapshot="off")["warnings"])
    assert v("domstate", n) == "shut off"
    assert "qcow2" in pl.refused(admin, cid, "snap_create", path=pl.vm(admin, cid, lab["names"]["raw"])["path"], name="no")


def test_networks(admin, cid):
    pl.lan(admin, cid, "Only between", name="inside")
    pl.lan(admin, cid, "Its own network", name="nat.1")


def test_what_goes_wrong(admin, lab, cid):
    n = lab["names"]["raw"]
    p = pl.vm(admin, cid, n)["path"]
    os.rename(lab["d"] + "/raw.img", lab["d"] + "/gone.img")
    r = pl.change(admin, cid, "vm_power_on", path=p)
    assert r["state"] == "failed" and "raw.img" in r["output"]
    os.rename(lab["d"] + "/gone.img", lab["d"] + "/raw.img")
    a = pl.plan(admin, cid, "vm_power_on", path=p)          # it changes between looking and applying
    v("start", n)
    assert "already powered on" in str(admin(f"changes/{a['id']}/apply", {}, wait=400))
    v("destroy", n)
    assert "no longer" in pl.refused(admin, cid, "vm_power_on", path="0" * 8 + "-0000-0000-0000-" + "0" * 12)
    assert "no longer" in pl.refused(admin, cid, "vm_power_on", path="x; reboot")
    assert "not available" in str(admin(f"connections/{cid}/config", wait=400))
    assert "not available" in str(admin(f"connections/{cid}/console", dict(path=p), wait=400))


def test_create_and_change(admin, lab, cid):
    n, d = lab["pool"] + "-new", lab["d"]
    net = lab["pool"]
    open(d + "/n.xml", "w").write(f"<network><name>{net}</name><bridge name='{net[:12]}'/></network>")
    v("net-define", d + "/n.xml")
    v("net-start", net)
    try:
        o = admin(f"connections/{cid}/vm-options")
        assert net in [x["name"] for x in o["networks"]] and lab["pool"] in [x["name"] for x in o["storages"]] and [d + "/boot.iso"] == [x["id"] for x in o["isos"] if x["id"].startswith(d)] and o["systems"] and not o["ready"]
        what = dict(name=n, so="linux", firmware="efi", cpus=1, ram_mb=256, disk_gb=2, storage_name=lab["pool"], network=net, iso=d + "/boot.iso")
        for k, bad, why in (("name", "x; reboot", "letters"), ("name", lab["names"]["web"], "already a VM"), ("cpus", 9999, "vCPUs"), ("ram_mb", 2**22, "memory"), ("disk_gb", 0, "disk size"), ("storage_name", "nope", "storage"), ("network", "nope", "network"), ("iso", "/etc/passwd", "ISO"), ("so", "dos", "operating system")):
            assert why in pl.refused(admin, cid, "vm_create", **{**what, k: bad}), k
        r = pl.done(admin, cid, "vm_create", **what)
        assert "stays powered off" in " ".join(r["warnings"]) and v("domstate", n) == "shut off"
        p = pl.vm(admin, cid, n)["path"]
        e = pl.look(admin, cid, p)
        assert (e["cpus"], e["ram_mb"], e["firmware"], e["cd"]["iso"]) == (1, 256, "efi", d + "/boot.iso") and [(x["key"], x["bytes"], x["file"]) for x in e["disks"]] == [("sda", 2 * 2**30, f"{d}/{n}.qcow2")] and [x["network"] for x in e["nics"]] == [net]
        assert "already a VM" in pl.refused(admin, cid, "vm_create", **what)
        for so in ("win10", "other"):         # libvirt accepts every kind
            pl.done(admin, cid, "vm_create", **{**what, "name": f"{n}-{so}", "so": so, "firmware": "efi" if so == "win10" else "bios", "network": "", "iso": ""})
            pl.done(admin, cid, "vm_delete", path=pl.vm(admin, cid, f"{n}-{so}")["path"])
            assert not os.path.exists(f"{d}/{n}-{so}.qcow2")
        # what fails halfway leaves nothing behind
        a = pl.plan(admin, cid, "vm_create", **{**what, "name": n + "-late"})
        v("net-destroy", net)
        assert "Choose a network" in str(admin(f"changes/{a['id']}/apply", {}, wait=400))
        v("net-start", net)
        open(f"{d}/{n}-taken.qcow2", "w").write("somebody else's")
        v("pool-refresh", lab["pool"])
        r = pl.change(admin, cid, "vm_create", **{**what, "name": n + "-taken"})
        assert r["state"] == "failed" and "exists" in r["output"] and open(f"{d}/{n}-taken.qcow2").read() == "somebody else's"

        pl.done(admin, cid, "vm_edit", path=p, name=n + "2", cpus=2, ram_mb=512)
        n += "2"
        e = pl.look(admin, cid, p)
        assert (e["name"], e["cpus"], e["ram_mb"]) == (n, 2, 512) and "not changed anything" in pl.refused(admin, cid, "vm_edit", path=p, name=n, cpus=2, ram_mb=512)
        pl.done(admin, cid, "vm_edit", path=p, name=n, cpus=1, ram_mb=256)
        pl.done(admin, cid, "disk_expand", path=p, key="sda", disk_gb=3)
        assert "only grow" in pl.refused(admin, cid, "disk_expand", path=p, key="sda", disk_gb=3)
        pl.done(admin, cid, "disk_add", path=p, disk_gb=1, storage_name=lab["pool"])
        pl.done(admin, cid, "nic_add", path=p, network=net)
        pl.done(admin, cid, "cd_set", path=p, iso="")
        e = pl.look(admin, cid, p)
        assert [(x["key"], x["bytes"] // 2**30) for x in e["disks"]] == [("sda", 3), ("sdb", 1)] and not e["cd"]["iso"] and len({x["mac"] for x in e["nics"]}) == 2
        # running
        pl.done(admin, cid, "cd_set", path=p, iso=d + "/boot.iso")
        pl.done(admin, cid, "vm_power_on", path=p)
        assert "Shut down" in pl.refused(admin, cid, "vm_edit", path=p, name=n, cpus=2, ram_mb=512) and "Shut down" in pl.refused(admin, cid, "vm_delete", path=p) and "Shut down" in pl.refused(admin, cid, "disk_remove", path=p, key="sdb")
        pl.done(admin, cid, "disk_expand", path=p, key="sdb", disk_gb=2)
        pl.done(admin, cid, "disk_add", path=p, disk_gb=1, storage_name=lab["pool"])
        pl.done(admin, cid, "nic_add", path=p, network=net)
        pl.done(admin, cid, "cd_set", path=p, iso="")
        k = pl.look(admin, cid, p)["nics"][0]["key"]
        assert "already on that network" in pl.refused(admin, cid, "nic_network", path=p, key=k, network=net)
        open(d + "/n2.xml", "w").write(f"<network><name>{net}b</name><bridge name='{net[:11]}b'/></network>")
        v("net-define", d + "/n2.xml")
        v("net-start", net + "b")
        pl.done(admin, cid, "nic_network", path=p, key=k, network=net + "b")
        e = pl.look(admin, cid, p)
        assert e["nics"][0]["network"] == net + "b" and f"network='{net}b'" in v("dumpxml", n, "--inactive")
        pl.done(admin, cid, "vm_power_off", path=p)
        e = pl.look(admin, cid, p)          # and it is all still there after powering it off
        assert [(x["key"], x["bytes"] // 2**30) for x in e["disks"]] == [("sda", 3), ("sdb", 2), ("sdc", 1)] and [x["network"] for x in e["nics"]] == [net + "b", net, net]
        pl.done(admin, cid, "nic_remove", path=p, key=e["nics"][1]["key"])
        r = pl.done(admin, cid, "disk_remove", path=p, key="sdc")
        assert "not deleted" in " ".join(r["warnings"]) and os.path.exists(e["disks"][2]["file"])
        # another VM is built on its disk
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", e["disks"][1]["file"], d + "/child.qcow2"], check=True)
        assert "on top of" in pl.refused(admin, cid, "vm_delete", path=p)
        os.remove(d + "/child.qcow2")
        v("attach-disk", lab["names"]["raw"], e["disks"][1]["file"], "vdz", "--config")
        assert lab["names"]["raw"] in pl.refused(admin, cid, "vm_delete", path=p)
        v("detach-disk", lab["names"]["raw"], "vdz", "--config")
        # its memory was saved: what it had must not change
        v("start", n)
        v("managedsave", n)
        assert "was saved" in pl.refused(admin, cid, "disk_expand", path=p, key="sda", disk_gb=9)
        v("managedsave-remove", n)
        pl.done(admin, cid, "snap_create", path=p, name="one")
        r = pl.done(admin, cid, "vm_delete", path=p)
        assert not [x for x in e["disks"][:2] if os.path.exists(x["file"])] and os.path.exists(e["disks"][2]["file"]) and os.path.exists(d + "/boot.iso")
        assert n not in v("list", "--all", "--name") and n not in [x["name"] for x in pl.server(admin, cid)["inventory"]["vms"]]
    finally:
        for x in v("list", "--all", "--name").split():
            if x.startswith(lab["pool"] + "-new"):
                v("destroy", x, ok=False)
                v("undefine", x, "--nvram", "--managed-save", "--snapshots-metadata", ok=False)
        for x in (net, net + "b"):
            v("net-destroy", x, ok=False)
            v("net-undefine", x, ok=False)


@pytest.fixture(scope="module")
def second(admin, lab, cid):
    """Another server, with its own libvirt, on this same computer."""
    d = tempfile.mkdtemp(prefix="kvm2-", dir="/var/tmp")
    os.chmod(d, 0o755)
    subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-N", "", "-f", d + "/hk"], check=True)
    shutil.copy(lab["key"], d + "/keys")
    p = subprocess.Popen(["sh", ROOT_DIR + "/tests/lab/second_kvm.sh", d, "127.0.1.32", "2232"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-N", "", "-f", d + "/me"], check=True)
    open(d + "/keys", "a").write(open(d + "/me.pub").read())

    def run(c, ok=True):
        r = subprocess.run(["ssh", "-n", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-i", d + "/me", "-p", "2232", "root@127.0.1.32", c], capture_output=True, text=True)
        assert r.returncode == 0 or not ok, r.stderr
        return r.stdout.strip()
    try:
        assert p.stdout.readline() == "READY\n"
        end = time.time() + 20
        while run("virsh -q list; echo $?", False)[-1:] != "0" and time.time() < end:
            time.sleep(.5)
        yield dict(d=d, sh=run, id=pl.add(admin, type="kvm", name="KVM 2", address="127.0.1.32", port=2232, user="root"))
    finally:
        p.stdin.close()
        p.wait(60)
        shutil.rmtree(d, ignore_errors=True)


def test_move_to_another_server(admin, lab, cid, second):
    a, b, n = cid, second["id"], lab["pool"][:6] + "mv%41:ñ"       # it also names the sockets of the way
    there = lambda: second["sh"]("virsh -q list --name --all").split()
    disk = f"{lab['d']}/{n}.qcow2"
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", disk, "2G"], check=True)
    subprocess.run(["qemu-io", "-c", "write -P 7 1M 200M", disk], check=True, capture_output=True)
    net = f"<network><name>{n}</name><bridge name='{n[:8]}1'/></network>"
    open(lab["d"] + "/net.xml", "w").write(net)
    v("net-define", lab["d"] + "/net.xml")
    try:
        v("net-start", n)
        open(lab["d"] + "/x.xml", "w").write(f"""<domain type='qemu'><name>{n}</name><memory unit='MiB'>128</memory><vcpu>1</vcpu><os><type arch='x86_64' machine='q35'>hvm</type></os><cpu mode='custom'><model>qemu64</model></cpu>
<devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='{disk}'/><target dev='vda' bus='virtio'/></disk><interface type='network'><source network='{n}'/><model type='virtio'/></interface></devices></domain>""")
        v("define", lab["d"] + "/x.xml")
        admin(f"connections/{a}/refresh_now", {})
        p = pl.vm(admin, a, n)["path"]
        assert "while it is running" in pl.places(admin, a, p)["move"]["why"] and "while it is running" in pl.refused(admin, a, "vm_migrate", path=p, to=str(b))
        pl.done(admin, a, "vm_power_on", path=p)
        h = lambda: next(x for x in pl.places(admin, a, p)["move"]["hosts"] if x["id"] == str(b))
        assert n in h()["why"] and "network" in h()["why"] and "does not have the network" in pl.refused(admin, a, "vm_migrate", path=p, to=str(b))
        open(second["d"] + "/net.xml", "w").write(net.replace(f"bridge name='{n[:8]}1'", f"bridge name='{n[:8]}2'"))       # both see the same bridges here
        second["sh"](f"virsh net-define {second['d']}/net.xml; virsh net-start {n}")
        assert "It has no storage pool" in h()["why"]
        second["sh"]("virsh pool-create-as images dir --target /var/lib/libvirt/images")
        assert not h()["why"] and [s["id"] for s in h()["storages"]] == ["images"]
        assert "choose the storage" in pl.refused(admin, a, "vm_migrate", path=p, to=str(b)) and "Choose from the list where" in pl.refused(admin, a, "vm_migrate", path=p, to="999")

        # something fails: it goes on where it was, and nothing is left on the other side
        second["sh"]("mount --bind /usr/bin/false /usr/bin/qemu-system-x86_64")
        r = pl.change(admin, a, "vm_migrate", path=p, to=str(b), storage="images")
        assert r["state"] == "failed" and "keeps running on KVM 1" in r["output"], r["output"]
        second["sh"]("umount /usr/bin/qemu-system-x86_64")
        assert v("domstate", n) == "running" and not there() and not second["sh"]("ls /var/lib/libvirt/images; ls -d /run/libvirt/qemu/allvisor-* 2>/dev/null; true")

        # what carries the data is cut in the middle: it must not end up in both, or in none
        def cut():
            while not second["sh"](f"virsh -q domstate {n} 2>/dev/null; true", False):
                time.sleep(.05)
            subprocess.run(["pkill", "-f", "ssh -N -o BatchMode"])
        threading.Thread(target=cut, daemon=True).start()
        r = pl.change(admin, a, "vm_migrate", path=p, to=str(b), storage="images")
        assert r["state"] in ("failed", "uncertain") and v("domstate", n) == "running" and not there(), r["output"]
        second["sh"]("rm -f /var/lib/libvirt/images/*")

        second["sh"](f"touch /var/lib/libvirt/images/{n}.qcow2")       # the name is taken
        r = pl.done(admin, a, "vm_migrate", path=p, to=str(b), storage="images")
        assert "not deleted" in " ".join(r["warnings"]) and "running on KVM 2" in r["output"]
        assert n not in v("list", "--all", "--name").split() and second["sh"](f"virsh -q domstate {n}") == "running"
        there_now = pl.vm(admin, b, n)
        assert there_now["state"] == "powered_on" and there_now["ds"] == "images" and not [w for w in pl.server(admin, a)["inventory"]["vms"] if w["name"] == n]
        assert f"{n}-2.qcow2" in second["sh"](f"virsh dumpxml {n} --inactive") and os.path.exists(disk)
        assert "read 209715200" in second["sh"](f"qemu-io -U -r -c 'read -P 7 1M 200M' /var/lib/libvirt/images/{n}-2.qcow2") and not second["sh"]("ls -d /run/libvirt/qemu/allvisor-* 2>/dev/null; true")
        assert int(second["sh"](f"du -m /var/lib/libvirt/images/{n}-2.qcow2").split()[0]) < 400

        # and back, straight from one server to the other
        r = pl.done(admin, b, "vm_migrate", path=p, to=str(a), storage=lab["pool"], way="direct")
        assert "without encryption" in " ".join(r["warnings"]) and v("domstate", n) == "running" and not there() and pl.vm(admin, a, n)["state"] == "powered_on"
    finally:
        for c in (("destroy", n), ("undefine", n), ("net-destroy", n), ("net-undefine", n)):
            v(*c, ok=False)


def test_goes_away(admin, lab, cid):       # the last one: the panel loses its key
    open(lab["key"], "w").close()
    admin(f"connections/{cid}/refresh_now", {})
    assert "SSH" in pl.server(admin, cid)["error"]
    admin(f"connections/{cid}/remove", {})
    assert not [x for x in admin("connections") if x["id"] == cid]
