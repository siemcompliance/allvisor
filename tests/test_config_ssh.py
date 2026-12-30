"""The same change engine over real SSH: the network is cut with iptables and the server has to recover by itself.

Needs Linux, root, sshd and iptables. Uses 127.0.1.1:22.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import pytest

import test_config as tc
import test_ha_ssh as th
import test_prepare as tp

pytestmark = tp.lab_only
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR + "/app/demo")
import machine   # noqa: E402

ORDER = """#!/bin/bash
if [ "$1 $2 $3" = "hardware cpu list" ] || [[ "$*" == *"hardware "* ]] || [[ "$*" == *"vm process"* ]]; then exec /simbin/esxcli-base "$@"; fi
exec python3 -B -c "import sys; sys.path.insert(0, '/simbin'); import machine; n = sys.argv.pop(1); sys.exit(dict(esxcli=machine.esxcli, partedUtil=machine.parted, vmkfstools=machine.vmkfs)[n]('esxi-demo-1', sys.argv[1:]))" $(basename $0) "$@"
"""


@pytest.fixture(scope="module")
def lab(panel, admin):
    d = tempfile.mkdtemp(prefix="lab-", dir="/tmp")
    os.chmod(d, 0o755)
    h = th.Host(d, 1, admin("ssh-key")["key"])
    sim = f"{h.d}/sim"
    os.makedirs(f"{sim}/esxi-demo-1/volumes")
    os.makedirs(f"{sim}/ds")
    machine.create(sim, ["esxi-demo-1"])
    os.makedirs(f"{h.d}/vol/devices/disks")
    r = json.load(open(f"{sim}/esxi-demo-1/network.json"))
    r["vmk"]["vmk0"].update(ip=h.ip, more="255.255.255.255")
    json.dump(r, open(f"{sim}/esxi-demo-1/network.json", "w"))
    shutil.move(f"{h.d}/bin/esxcli", f"{h.d}/bin/esxcli-base")
    shutil.copy(ROOT_DIR + "/app/demo/machine.py", f"{h.d}/bin/machine.py")
    for n in ("esxcli", "partedUtil", "vmkfstools"):
        open(f"{h.d}/bin/{n}", "w").write(ORDER)
        os.chmod(f"{h.d}/bin/{n}", 0o755)
    c = open(f"{h.d}/etcssh/sshd_config").read()
    open(f"{h.d}/etcssh/sshd_config", "w").write(c.replace("SetEnv PATH=/simbin:/usr/bin:/bin", "SetEnv PATH=/simbin:/usr/bin:/bin ALLVISOR_DEMO=/simhost"))
    real = subprocess.Popen
    h.p = real(["unshare", "-m", "-p", "-f", "--kill-child", "sh", "-c", f"""mkdir -p /vmfs /simhost /simbin; mount -t proc proc /proc
mount --bind {h.d}/vol /vmfs; mount --bind {sim}/disks /vmfs/devices/disks; mount --bind {sim} /simhost; mount --bind {h.d}/bin /simbin; mount --bind {h.d}/shadow /etc/shadow; mount --bind {h.d}/etcssh /etc/ssh
exec /usr/sbin/sshd -D -E {h.d}/sshd.log -f /etc/ssh/sshd_config"""])
    time.sleep(1)
    machine.DIR = sim
    h.sim, h.cuts, h.delay, finish = sim, 0, 0, threading.Event()

    def cable():        # the lab network obeys the simulated configuration
        cut = False
        while not finish.is_set():
            try:
                goes = machine.reachable("esxi-demo-1")
            except ValueError:
                goes = not cut
            if goes == cut:
                time.sleep(0 if goes else h.delay)
                h.network(goes)
                cut = not goes
                h.cuts += cut
            elif h.cut() is cut:
                pass
            else:           # something else on this computer changed the rules: leave them as the configuration says
                h.network(goes)
            time.sleep(.1)
        if cut:
            h.network(True)
    t = threading.Thread(target=cable)
    t.start()
    yield h
    finish.set()
    t.join()
    h.power_off()
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(scope="module")
def cid(admin, lab):
    x = dict(type="esxi", address=lab.ip, port=22)
    i = admin("connections", dict(x, name="lab", fingerprint=admin("connections/identity", x)["fingerprint"]))["id"]
    c = next(c for c in admin("connections") if c["id"] == i)
    assert not c["error"], c
    return i


@pytest.mark.parametrize("delay", [0, 3])
def test_change_and_cutoff(admin, lab, cid, delay):
    """The cut may be felt a few seconds after the change: getting in just once, right away, proves nothing."""
    lab.cuts, lab.delay = 0, delay
    e = tc.cfg(admin, cid)
    assert e["enters_by"] == lab.ip and tc._of(e["vmk"], "vmk0")["management"]
    if not delay:
        tc.perform(admin, cid, "switch_create", name="vSwitch2", mtu=9000, actives=["vmnic3"], teaming="portid")
        tc.perform(admin, cid, "switch_edit", name="vSwitch0", mtu=1500, actives=["vmnic0"], standby=["vmnic1"], teaming="portid")
    assert lab.cuts == 0
    before = tc._of(tc.cfg(admin, cid)["switches"], "vSwitch0")
    try:
        r = tc.perform(admin, cid, "switch_edit", want="undone", name="vSwitch0", actives=["vmnic1"], standby=["vmnic0"], teaming="explicit")
    except AssertionError:      # did the server not undo it, or did the network not come back?
        print(lab.order("for f in /tmp/.panel-change-*/*; do echo \"== $f\"; cat $f; done; ps -ef; cat /simhost/esxi-demo-1/network.json"))
        print(subprocess.run(["iptables", "-S"], capture_output=True, text=True).stdout, open(f"{lab.d}/sshd.log").read()[-3000:])
        raise
    assert lab.cuts == 1 and "undid it on its own" in r["output"]
    assert tc._of(tc.cfg(admin, cid)["switches"], "vSwitch0") == before
    assert r["id"] not in lab.order("ls -a /tmp")


def test_chap_and_processes(admin, lab, cid):
    """The secret travels through standard input: it does not appear in this computer's processes while it is applied."""
    s, seen, finish = "Secret;$(x)'\"9", [], threading.Event()
    tc.perform(admin, cid, "iscsi_enable")
    c = admin(f"connections/{cid}/changes", dict(op="iscsi_target", data=dict(address="10.0.30.11", chap_user="panel", chap_password=s)))

    def look():
        while not finish.is_set():
            t = subprocess.run(["ps", "-eo", "args"], capture_output=True, text=True).stdout
            seen.extend(l for l in t.splitlines() if s in l and l.startswith("ssh "))
    t = threading.Thread(target=look)
    t.start()
    admin(f"changes/{c['id']}/apply", {})
    r = tc.wait_for(admin, c["id"])
    finish.set()
    t.join()
    assert r["state"] == "done" and not seen, (r, seen)
    assert json.load(open(f"{lab.sim}/esxi-demo-1/network.json"))["iscsi"]["chap"] == {"10.0.30.11:3260": "panel"}


def test_format(admin, lab, cid):
    d = next(x for x in tc.cfg(admin, cid)["disks"] if x["transport"] == "iscsi")
    f = f"{lab.sim}/disks/{d['id']}"
    with open(f, "r+b") as h:       # a single byte in the middle of the disk, in one of the samples
        h.seek((d["total"] // 2**20 // 2) * 2**20 + 77)
        h.write(b"x")
    assert "contains data" in tc.no(admin, cid, "vmfs_create", disk=d["id"], name="head")
    with open(f, "r+b") as h:
        h.seek((d["total"] // 2**20 // 2) * 2**20 + 77)
        h.write(b"\0")
    tc.perform(admin, cid, "vmfs_create", disk=d["id"], name="head")
    assert tc._of(tc.cfg(admin, cid)["datastores"], "head")
    assert not subprocess.run(["pgrep", "-f", "ssh-agent.*pm-"], capture_output=True).stdout


def test_upload_file(panel, lab, cid):
    """A large binary file over SSH: it arrives whole, or nothing is left."""
    script = """
import os, sys
from app import changes, db, esxi_config, ssh
db.init()
x, _ = changes._connection(int(sys.argv[1]))
d = os.urandom(15 * 2**20)
with esxi_config.session(x) as s:
    s.upload("/vmfs/volumes/with space.iso", d)
    assert s.sh("cat '/vmfs/volumes/with space.iso' | wc -c")[1].strip() == str(len(d))
    try:
        s.upload("/vmfs/not-there/a.iso", d)
    except ssh.ConnectionFailure as e:
        print("good", e)
    assert s.sh("ls /vmfs/volumes | grep uploading")[1] == ""
"""
    r = subprocess.run([sys.executable, "-B", "-c", script, str(cid)], cwd=ROOT_DIR, env={**os.environ, "ALLVISOR_DATA": panel.data}, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0 and "good" in r.stdout, r.stderr
