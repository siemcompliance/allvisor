"""The copy that was moving a VM falls or freezes. Two copies, PostgreSQL, Apache and two simulated ESXi hosts over real SSH."""
import json
import os
import signal
import time

import pytest

import several
import test_migrator as sim
from several import until

pytestmark = several.needed
lab = sim.lab


@pytest.fixture(scope="module")
def panel():
    p = several.Several()
    yield p
    p.finish()


@pytest.fixture
def two(panel, admin, lab):
    """The two hosts, connected, with a VM running on the first one."""
    sim.new_vm("common", mem=1024)
    open(sim.R + "/key.pub", "a").write(admin("ssh-key")["key"] + "\n")
    ids = {}
    for n, p in (("a", 2201), ("b", 2202)):
        x = dict(type="esxi", address="127.0.0.1", port=p)
        ids[n] = admin("connections", dict(x, name=n, fingerprint=admin("connections/identity", x)["fingerprint"]))["id"]
    yield ids
    for c in panel.copies:
        c.p.poll() is None or c.start()
    panel.sql("UPDATE jobs SET reviewed='test' WHERE reviewed IS NULL")
    panel.sql("DELETE FROM connections")


def begin(admin, ids):
    t = admin.job("prechecks", dict(source=ids["a"], target=ids["b"], vm="my vm"))
    assert t["state"] == "correct", t["output"]
    return admin("migrations", dict(check_result=t["id"], confirmation="my vm"))["id"]


def journal(c, tid):
    f = c.data + "/journal/my_vm.jsonl"
    return [json.loads(l)["step"] for l in open(f).read().splitlines() if l.endswith("}")] if os.path.exists(f) else []


def seen(admin, tid):
    r = admin.c.get("jobs/" + tid)
    return r.json() if r.status_code == 200 else {}


def test_power_cut_during_the_pause(panel, admin, two):
    """The whole computer goes: the other copy says how far it got, repeats nothing and does not let it be called reviewed too soon."""
    sim.flag("b", "slow_on")
    a = panel.serving(admin)
    tid = begin(admin, two)
    until(lambda: "boot_order" in journal(a, tid) or "pause" in journal(a, tid), 60, lambda: journal(a, tid))
    until(lambda: panel.sql("SELECT 1 FROM job_files WHERE job_id=? AND journal LIKE '%pause%'", tid), 10)
    a.kill()
    t = until(lambda: (x := seen(admin, tid)).get("state") not in (None, "running") and x, 40)
    assert t["state"] == "halted" and t["lost"] and t["output"] and t["steps"], t
    assert panel.serving(admin) is not a
    assert "review it from" in admin(f"jobs/{tid}/reviewed", dict(note="I looked at it"), wait=409)["error"]
    # nor can another one of the same VM be started meanwhile
    ch = admin.c.post("prechecks", json=dict(source=two["a"], target=two["b"], vm="my vm"))
    if ch.status_code == 200:
        until(lambda: seen(admin, ch.json()["id"]).get("state") != "running", 60)
        assert admin.c.post("migrations", json=dict(check_result=ch.json()["id"], confirmation="my vm")).status_code in (400, 409)
    steps = len(journal(a, tid))
    time.sleep(3)
    assert len(journal(a, tid)) == steps
    a.start()
    until(lambda: (x := seen(admin, tid)).get("state") == "halted" and not x["lost"] and x, 40, lambda: seen(admin, tid))     # it is back and tells the rest
    admin(f"jobs/{tid}/reviewed", dict(note="I looked at it"))      # from the other copy: the journal is put away on this one
    until(lambda: not os.path.exists(a.data + "/journal/my_vm.jsonl"), 20)


def test_only_the_panel_falls(panel, admin, two):
    """The migration goes on by itself on that computer. When the panel opens again there, its real result is known."""
    sim.flag("b", "slow_on")
    a = panel.serving(admin)
    tid = begin(admin, two)
    until(lambda: "pause" in journal(a, tid), 60)
    a.p.kill()
    a.p.wait()
    until(lambda: "completed" in journal(a, tid), 60, lambda: journal(a, tid))
    until(lambda: seen(admin, tid).get("lost"), 40)
    a.start()
    t = until(lambda: (x := seen(admin, tid)).get("state") == "correct" and x, 40, lambda: seen(admin, tid))
    assert t["result"]["pause"] and not t["lost"]
    sim.continues(["a", "b"])


def test_asleep_before_the_pause(panel, admin, two):
    """The computer freezes before pausing the VM. When it wakes up, the others no longer count on it: the VM is not touched."""
    a = panel.serving(admin)
    tid = begin(admin, two)
    a.freeze()
    a.children(signal.SIGSTOP)
    assert "pause" not in journal(a, tid)
    b = panel.other(a)
    until(lambda: panel.sql("SELECT 1 FROM jobs WHERE id=? AND lost IS NOT NULL", tid), 40)
    assert panel.watching() is b
    a.children(signal.SIGCONT)
    until(lambda: "cancelled_before_pause" in journal(a, tid), 90, lambda: journal(a, tid))
    a.wake()
    until(a.health)
    until(lambda: seen(admin, tid).get("state") == "failed", 40, lambda: seen(admin, tid))
    sim.continues(["a"])
    assert "my vm" not in sim.ssh("b", "vim-cmd vmsvc/getallvms")
