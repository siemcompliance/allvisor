"""A copy falls or freezes in the middle of a change on a server. Two copies, PostgreSQL, Apache and a simulated ESXi host over real SSH."""
import concurrent.futures
import os
import shutil
import time

import pytest

import several
import test_config as tc
import test_config_ssh as ts
from several import until

pytestmark = [several.needed, ts.tp.lab_only]
cid = ts.cid
ESXCLI = """#!/bin/bash
echo "$*" >> /simhost/calls
[[ "$*" != *"switch standard add"* ]] || while [ -e /simhost/slow ]; do sleep .2; done
exec /simbin/esxcli-now "$@"
"""
DATE = """#!/bin/bash
if [ "$1" = +%s ] && [ -e /simhost/late ]; then
  n=$(($(cat /simhost/late) + 1)); echo $n > /simhost/late
  [ $n = 1 ] || { echo $(($(/usr/bin/date +%s) + 100)); exit; }
fi
if [ "$1" = +%s ] && [ -e /simhost/hold ]; then /usr/bin/date +%s; touch /simhost/asked; sleep 3; rm -f /simhost/hold; exit; fi
exec /usr/bin/date "$@"
"""


@pytest.fixture(scope="module")
def panel():
    p = several.Several()
    yield p
    p.finish()


@pytest.fixture(scope="module")
def lab(panel, admin):
    g = ts.lab.__wrapped__(panel, admin) if hasattr(ts.lab, "__wrapped__") else ts.lab.__pytest_wrapped__.obj(panel, admin)
    h = next(g)
    shutil.move(f"{h.d}/bin/esxcli", f"{h.d}/bin/esxcli-now")
    s = open(f"{h.d}/bin/esxcli-now").read().replace("$(basename $0)", "esxcli")
    open(f"{h.d}/bin/esxcli-now", "w").write(s)
    for n, x in (("esxcli", ESXCLI), ("date", DATE)):
        open(f"{h.d}/bin/{n}", "w").write(x)
        os.chmod(f"{h.d}/bin/{n}", 0o755)
    h.flag = lambda n: f"{h.sim}/{n}"
    yield h
    next(g, None)


def sent(lab, what):
    return [l for l in open(lab.flag("calls")).read().splitlines() if what in l]


def begin(admin, cid, op, **d):
    c = admin(f"connections/{cid}/changes", dict(op=op, data=d))
    admin(f"changes/{c['id']}/apply", {})
    return c["id"]


def result(admin, i, t=90):
    def once():
        r = admin.c.get("changes/" + i)
        return r.status_code == 200 and r.json()["state"] not in ("prepared", "applying") and r.json()
    return until(once, t)


@pytest.mark.parametrize("how", ["kill", "freeze"])
def test_the_change_ends_once(panel, admin, lab, cid, how):
    """It was already running on the server: another copy follows it to the end, and nobody repeats it."""
    n = f"vSwitch-{how}"
    open(lab.flag("slow"), "w")
    a = panel.serving(admin)
    i = begin(admin, cid, "switch_create", name=n, mtu=1500, actives=[], teaming="portid")
    until(lambda: sent(lab, n), 20)
    getattr(a, how)()
    b = panel.other(a)
    until(lambda: panel.sql("SELECT 1 FROM changes WHERE id=? AND node LIKE ?", i, b.name + ".%"), 40)
    if how == "freeze":
        a.wake()
        until(a.health)
    os.remove(lab.flag("slow"))
    r = result(admin, i)
    assert r["state"] == "done" and f"The copy {a.name} stopped" in r["output"], r
    time.sleep(2)
    assert len(sent(lab, f"vswitch standard add -v {n}")) == 1, sent(lab, n)
    assert tc._of(tc.cfg(admin, cid)["switches"], n)
    assert panel.sql("SELECT count(*) FROM audit_log WHERE action='Result of a change' AND detail LIKE ?", f"%{n}%") == [(1,)]
    how == "kill" and a.start()


def test_frozen_just_before_giving_the_order(panel, admin, lab, cid):
    """When it wakes up it has been struck off: the order does not go out."""
    a = panel.serving(admin)
    open(lab.flag("hold"), "w")
    i = begin(admin, cid, "switch_create", name="vSwitch-late", mtu=1500, actives=[], teaming="portid")
    until(lambda: os.path.exists(lab.flag("asked")), 20)
    a.freeze()
    b = panel.other(a)
    until(lambda: panel.sql("SELECT 1 FROM changes WHERE id=? AND node LIKE ?", i, b.name + ".%"), 40)
    a.wake()
    r = result(admin, i)
    assert r["state"] == "uncertain" and "either finished or not started" in r["output"], r
    assert not sent(lab, "vswitch standard add -v vSwitch-late")
    until(a.health)


def test_an_order_that_arrives_late_is_discarded_there(panel, admin, lab, cid):
    open(lab.flag("late"), "w").write("0")
    r = result(admin, begin(admin, cid, "switch_create", name="vSwitch-slow", mtu=1500, actives=[], teaming="portid"))
    os.remove(lab.flag("late"))
    assert r["state"] == "failed" and "did not let the change start" in r["output"], r
    assert not sent(lab, "vswitch standard add -v vSwitch-slow")


def test_twice_at_the_same_time(panel, admin, lab, cid):
    """The same change confirmed through both copies, and two different ones on the same server."""
    cs = [admin(f"connections/{cid}/changes", dict(op="switch_create", data=dict(name=f"vSwitch-{x}", mtu=1500, actives=[], teaming="portid")))["id"] for x in "xy"]
    k = [panel.direct(c, admin) for c in panel.copies]
    open(lab.flag("slow"), "w")
    with concurrent.futures.ThreadPoolExecutor() as e:
        r = list(e.map(lambda x: x[0].post(f"changes/{x[1]}/apply", json={}).status_code, [(k[0], cs[0]), (k[1], cs[0]), (k[0], cs[1]), (k[1], cs[1])]))
    os.remove(lab.flag("slow"))
    assert sorted(r) == [200, 409, 409, 409], r
    [x.close() for x in k]
    done = cs[0] if 200 in r[:2] else cs[1]
    assert result(admin, done)["state"] == "done"
    assert len(sent(lab, "vswitch standard add -v vSwitch-x") + sent(lab, "vswitch standard add -v vSwitch-y")) == 1
