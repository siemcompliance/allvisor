"""KVM against a real libvirt with real QEMU VMs, over real SSH. Without hardware acceleration: the VMs only have to boot.

Needs Linux, root, sshd, and libvirt with QEMU. Uses 127.0.1.31:2231.
"""
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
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
ODD = "odd; name \"q\" 'x' $(id) ñ"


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
    r = pl.done(admin, cid, "snap_create", path=p, name="before update", description="it's a \"test\"; reboot")
    assert "stopped while its memory" in " ".join(r["warnings"])
    v("snapshot-create-as", n, "--name", ODD_ONE)       # another tool has fewer scruples
    s = pl.look(admin, cid, p)["snapshots"]
    assert [(x["name"], x["memory"], x["level"], x["current"]) for x in s] == [("before update", True, 0, False), (ODD_ONE, True, 1, True)]
    assert s[0]["description"] == "it's a \"test\"; reboot" and abs(s[0]["when_text"] - time.time()) < 300
    assert "already a snapshot" in pl.refused(admin, cid, "snap_create", path=p, name="before update")
    assert "letters" in pl.refused(admin, cid, "snap_create", path=p, name="x; destroy")
    pl.done(admin, cid, "vm_power_off", path=p)
    pl.done(admin, cid, "snap_revert", path=p, snapshot=s[1]["id"])
    assert v("domstate", n) == "running"         # it kept the memory
    for x in s:
        pl.done(admin, cid, "snap_delete", path=p, snapshot=x["id"])
    assert not pl.look(admin, cid, p)["snapshots"] and v("domstate", n) == "running"
    pl.done(admin, cid, "vm_power_off", path=p)
    pl.done(admin, cid, "snap_create", path=p, name="off", memory=True)
    s = pl.look(admin, cid, p)["snapshots"]
    assert not s[0]["memory"]
    pl.done(admin, cid, "vm_power_on", path=p)
    assert "cut off first" in " ".join(pl.done(admin, cid, "snap_revert", path=p, snapshot="off")["warnings"])
    assert v("domstate", n) == "shut off"
    assert "qcow2" in pl.refused(admin, cid, "snap_create", path=pl.vm(admin, cid, lab["names"]["raw"])["path"], name="no")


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
    assert "not available" in pl.refused(admin, cid, "vm_delete", path=p)
    for r in ("config", "vm-options"):
        assert "not available" in str(admin(f"connections/{cid}/{r}", wait=400))
    assert "not available" in str(admin(f"connections/{cid}/console", dict(path=p), wait=400))


def test_goes_away(admin, lab, cid):
    open(lab["key"], "w").close()
    admin(f"connections/{cid}/refresh_now", {})
    assert "SSH" in pl.server(admin, cid)["error"]
    admin(f"connections/{cid}/remove", {})
    assert not [x for x in admin("connections") if x["id"] == cid]
