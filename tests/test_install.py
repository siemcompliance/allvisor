"""New VMs with Linux already installed: plan, creation, first start and cleaning up, against the simulated servers. The disk and the CD, against real tools."""
import base64
import glob
import json
import os
import re
import shutil
import struct
import subprocess
import time

import pytest

from test_config import active, cfg, ids, no, perform, wait_for  # noqa: F401

KEY = "ssh-ed25519 " + base64.b64encode(struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes(32)).decode() + " me@laptop"
BASE = dict(system="ubuntu-24.04", name="web-01", cpus=2, ram_mb=2048, disk_gb=20, username="ana", access="generated", dhcp=False, ip="10.0.0.60/24", gateway_ip="10.0.0.1", dns="10.0.0.1, 1.1.1.1", timezone="Europe/Madrid", tools=True)
ESX = dict(BASE, storage_name="demo-shared", network="Production", extra_disks=[dict(gb=50, mount="/data"), dict(gb=10)])
PVE = dict(BASE, node="pve-demo", storage_name="demo-nfs", network="vmbr0", vlan=20, extra_disks=[dict(gb=50, mount="/data")])


def inv(admin, i, name):
    return next((v for v in next(c for c in admin("connections") if c["id"] == i)["inventory"]["vms"] if v["name"] == name), None)


def test_what_is_refused(admin, ids):     # noqa: F811
    i = ids["esxi-demo-2"]
    for bad, says in ((dict(system="x"), "system"), (dict(username="root"), "keeps for itself"), (dict(username="Ana"), "lower case"), (dict(username="a;b"), "lower case"), (dict(access="key"), "SSH key"), (dict(ssh_keys="-----BEGIN PRIVATE"), "public SSH key"),
                      (dict(ip="10.0.0.60"), "prefix"), (dict(ip=""), "prefix"), (dict(gateway_ip="10.9.0.1"), "same network"), (dict(disk_gb=5), "system disk"), (dict(timezone="x y"), "time zone"), (dict(extra_disks=[dict(gb=1, mount="/etc")]), "folder"),
                      (dict(extra_disks=[dict(gb=1, mount="/home")]), "folder"), (dict(extra_disks=[dict(gb=1, mount="/a b")]), "folder"), (dict(access="typed", guest_password="short"), "10 characters"), (dict(network=None), "network"), (dict(name="demo-mail"), "already"),
                      (dict(hostname="a_b"), "inside the system"), (dict(extra_disks=[dict(gb=1, mount="/a"), dict(gb=1, mount="/a")]), "same folder")):
        assert says in no(admin, i, "vm_install", **{**ESX, **bad}), bad


def _created(admin, i, d, wait="done"):
    c = admin(f"connections/{i}/changes", dict(op="vm_install", data=d))
    admin(f"changes/{c['id']}/apply", {})
    r = wait_for(admin, c["id"], 90)
    assert r["state"] == wait, r
    return c, r


def test_esxi(panel, admin, ids):     # noqa: F811
    i = ids["esxi-demo-2"]
    c, r = _created(admin, i, ESX)
    t = json.dumps(c)
    assert "10.0.0.60/24" in t and "50 GB in /data" in t and "Simulated" in t and r["step"] == len(c["steps"]) and r["password"]
    v = inv(admin, i, "web-01")
    e = admin(f"connections/{i}/vm?path={v['path']}")
    assert (e["state"], e["cpus"], e["ram_mb"], [d["bytes"] >> 30 for d in e["disks"]], e["cd"]["iso"]) == ("powered_on", 2, 2048, [20, 50, 10], "")
    assert re.fullmatch(r"00:50:56:[0-3][0-9a-f]:..:..", e["nics"][0]["mac"])
    f = {os.path.basename(x) for x in glob.glob(f"{panel.data}/demo/ds/uuid-common/web-01/*")}
    assert not [x for x in f if "iso" in x or "image" in x or "uploading" in x or "backup" in x], f
    p = admin(f"changes/{c['id']}/password", {})
    assert p["username"] == "ana" and len(p["password"]) == 23 and "is no longer here" in admin(f"changes/{c['id']}/password", {}, wait=404)["error"]
    assert not panel.stored(p["password"]) and p["password"] not in json.dumps([admin("audit_log"), admin(f"changes/{c['id']}")])


def test_proxmox(panel, admin, ids):     # noqa: F811
    i = ids["pve-demo"]
    assert "ermission" in no(admin, i, "vm_install", **PVE)
    admin(f"connections/{i}/permissions", {})
    c, r = _created(admin, i, dict(PVE, access="typed", guest_password="Correct-Horse-9", ssh_keys=KEY))
    assert not r["password"] and any("keep images to import" in s["text"] for s in c["steps"]) and "Correct-Horse-9" not in json.dumps([c, r, admin("audit_log")]) and not panel.stored("Correct-Horse-9")
    d = json.load(open(f"{panel.data}/demo/pve.json"))
    v = next(v for v in d["vm"].values() if v["config"].get("name") == "web-01")
    assert (v["status"], v["config"]["ide2"], v["config"]["scsi1"].split("size=")[1]) == ("running", "none,media=cdrom", "50G") and "size=20G" in v["config"]["scsi0"] and "tag=20" in v["config"]["net0"]
    assert not d.get("isos") and "import" in d["storage_name"]["local"]["content"]
    c2 = admin(f"connections/{i}/changes", dict(op="vm_install", data=dict(PVE, name="web-02", access="key", ssh_keys=KEY, dhcp=True)))
    assert not any("keep images to import" in s["text"] for s in c2["steps"]) and "DHCP" in json.dumps(c2)


def test_closed_during_the_first_start(panel, admin, ids):     # noqa: F811
    """The VM is starting for the first time and the panel is closed: on opening, it waits for it and removes its CD."""
    i = ids["esxi-demo-1"]
    c = admin(f"connections/{i}/changes", dict(op="vm_install", data=dict(ESX, name="web-03", extra_disks=[])))
    admin(f"changes/{c['id']}/apply", {})
    end = time.time() + 60
    while time.time() < end and not panel.sql("SELECT first_start FROM changes WHERE id=?", c["id"])[0][0]:
        time.sleep(.1)
    panel.p.kill()
    panel.p.wait()
    panel.start_up()
    r = wait_for(admin, c["id"], 60)
    assert r["state"] == "done", r
    assert "during the change" in r["output"] and r["password"]
    assert not glob.glob(f"{panel.data}/demo/ds/*/web-03/*.iso") and inv(admin, i, "web-03")["state"] == "powered_on"


def test_fails_halfway(panel, admin, ids):     # noqa: F811
    """Whatever had been made is deleted, and nothing else."""
    i, d = ids["esxi-demo-2"], f"{panel.data}/demo/ds/uuid-common"
    f = f"{panel.data}/demo/bin/vmkfstools"
    good = open(f).read()
    try:
        open(f, "w").write('#!/bin/sh\n[ "$1" = -i ] && { echo "No space left (simulated)"; exit 1; }\n' + good.split("\n", 1)[1])
        c, r = _created(admin, i, dict(ESX, name="web-04"), "failed")
    finally:
        open(f, "w").write(good)
    assert "No space left" in r["output"] and "has been deleted" in r["output"] and not os.path.exists(d + "/web-04") and os.path.exists(d + "/web-01") and not r["password"]


# ---------- the pieces, against real tools ----------
@pytest.fixture
def pieces(tmp_path, monkeypatch):
    monkeypatch.setenv("ALLVISOR_DATA", str(tmp_path / "data"))
    from app import images, iso, seed
    return images, iso, seed


@pytest.mark.skipif(not shutil.which("openssl"), reason="no openssl")
def test_password_hash(pieces):
    for p in ("a", "Correct-Horse-9", "x" * 70, "ñandú"):
        assert pieces[2].crypt(p, "saltstring12", 5000) == subprocess.run(["openssl", "passwd", "-6", "-salt", "rounds=5000$saltstring12", p], capture_output=True, text=True).stdout.strip()


def test_checksums(pieces):
    f, h, k = pieces[0].find_sum, "ab" * 32, "cd" * 64
    t = f"{'00' * 32} *x.img.zsync\n{h} *x.img\n{k}  y.qcow2\n# z.qcow2: 10 bytes\nSHA256 (z.qcow2) = {h}\n"
    assert (f(t, "x.img"), f(t, "y.qcow2"), f(t, "z.qcow2"), f(t, "x_img"), f(t, "img")) == (h, k, h, None, None)


def test_what_the_first_start_runs(pieces, tmp_path):
    """Valid for sh, and with what each family needs."""
    images, _, seed = pieces
    assert all(x["url"].startswith("https://") and x["sums"] and x["group"] in ("sudo", "wheel") for x in images.CATALOG.values())
    e = seed.settings(dict(name="a", username="ana", ssh_keys=KEY, extra_disks=[dict(gb=1, mount="/data")]))
    s = seed._script(e, "qemu-guest-agent")
    assert all(x in s for x in ("apt-get -y install", "zypper --non-interactive install", "dnf -y install", "Defaults:ana !targetpw", "restorecon /data"))
    assert subprocess.run(["sh", "-n"], input=s, text=True).returncode == 0


@pytest.mark.skipif(not shutil.which("qemu-img"), reason="no qemu-img")
@pytest.mark.parametrize("compressed", [True, False])
def test_vmdk(pieces, tmp_path, compressed):
    raw, a, b = (tmp_path / n for n in ("a.raw", "a.qcow2", "a.vmdk"))
    with open(raw, "wb") as o:      # empty stretches, repeated text and noise, up to an odd size
        for at, c in ((0, b"start" * 9000), (5 * 2**20 + 512, os.urandom(300000)), (70 * 2**20, b"far" * 50000), (99 * 2**20, os.urandom(1024))):
            o.seek(at)
            o.write(c)
        o.truncate(100 * 2**20 + 1024)
    subprocess.run(["qemu-img", "convert", "-O", "qcow2", *(["-c"] if compressed else []), raw, a], check=True)
    pieces[0].to_vmdk(a, b)
    subprocess.run(["qemu-img", "compare", "-f", "raw", "-F", "vmdk", raw, b], check=True)
    assert b"streamOptimized" in open(b, "rb").read(4096)


@pytest.mark.skipif(not shutil.which("xorriso"), reason="no xorriso")
def test_cd(pieces, tmp_path):
    _, _, seed = pieces
    e = dict(seed.settings(dict(ESX, username="ana", ssh_keys=KEY)), group="sudo")
    (tmp_path / "s.iso").write_bytes(seed.disc(e, "00:50:56:00:00:01", "$6$x$y", "open-vm-tools"))
    subprocess.run(["xorriso", "-osirrox", "on", "-indev", tmp_path / "s.iso", "-extract", "/", tmp_path / "out"], check=True, capture_output=True)
    u = (tmp_path / "out" / "user-data").read_text()
    n = json.loads((tmp_path / "out" / "network-config").read_text())
    assert u.startswith("#cloud-config\n") and json.loads(u.split("\n", 1)[1])["users"][0]["passwd"] == "$6$x$y"
    assert n["config"][0]["subnets"] == [dict(type="static", address="10.0.0.60/24", gateway="10.0.0.1")] and n["config"][1]["address"] == ["10.0.0.1", "1.1.1.1"]
