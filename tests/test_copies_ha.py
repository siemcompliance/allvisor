"""The copy that is starting the VMs of a fallen server falls or freezes too. Never may a VM be running on two servers.

Two copies, PostgreSQL, Apache, three simulated ESXi hosts over real SSH and fake Redfish controllers.
"""
import json
import os
import time

import httpx
import pytest

import several
import test_ha_ssh as th
from several import until

pytestmark = [several.needed, th.pytestmark]
VMCMD = """#!/bin/bash
if [ "$1" = vmsvc/power.on ]; then echo "$2" >> /simhost/ons; while [ -e /simhost/hold ]; do sleep .2; done; fi
exec /simbin/vim-cmd-now "$@"
"""
VMS = ("mail ñ", "web, with comma")


@pytest.fixture(scope="module")
def panel():
    p = several.Several()
    yield p
    p.finish()


@pytest.fixture(scope="module")
def lab(panel, admin):
    g = th.lab.__pytest_wrapped__.obj(panel, admin) if hasattr(th.lab, "__pytest_wrapped__") else th.lab.__wrapped__(panel, admin)
    hs = next(g)
    for h in hs:
        os.rename(f"{h.d}/bin/vim-cmd", f"{h.d}/bin/vim-cmd-now")
        open(f"{h.d}/bin/vim-cmd", "w").write(VMCMD)
        os.chmod(f"{h.d}/bin/vim-cmd", 0o755)
    yield hs
    next(g, None)


@pytest.fixture(scope="module")
def k(admin, lab):
    for n in VMS:
        th.vm(lab[0], n)
    ids = []
    for h in lab:
        x = dict(type="esxi", address=h.ip, port=22)
        ids.append(admin("connections", dict(x, name=f"h{h.ip[-1]}", fingerprint=admin("connections/identity", x)["fingerprint"]))["id"])
    k = admin("clusters", dict(name="K", datacenter_id=admin("datacenters", dict(name="C"))["id"]))["id"]
    for i, h in zip(ids, lab):
        admin(f"connections/{i}/locate", dict(cluster_id=k))
        b = dict(address=h.ip.replace("127.0.1", "127.0.2"), port=8443)
        admin(f"connections/{i}/bmc", dict(b, user="ha", password="se&cr'eto", fingerprint=admin("bmc/identity", b)["fingerprint"]))
    admin(f"ha/{k}", dict(mode="confirm", wait=60))
    until(lambda: all(r["ok"] for r in admin(f"ha/{k}")["requirements"]), 150)
    admin(f"ha/{k}", dict(mode="auto", wait=60))
    return k


def where(lab):
    return {n: [h.ip[-1] for h in lab if not h.fall and n in h.order("esxcli --formatter=csv vm process list")] for n in VMS}


def ons(lab):
    return {h.ip[-1]: len(open(f"{h.d}/sim/ons").read().split()) if os.path.exists(f"{h.d}/sim/ons") else 0 for h in lab}


def flags(lab, on):
    for h in lab:
        f = f"{h.d}/sim/hold"
        open(f, "w") if on else os.path.exists(f) and os.remove(f)


def incident(admin, k, *states):
    try:
        r = admin.c.get(f"ha/{k}", timeout=8)
    except httpx.HTTPError:      # it was talking to the frozen one
        return None
    return next((i for i in r.json()["incidents"] if i["state"] in states), None) if r.status_code == 200 else None


@pytest.mark.parametrize("how", ["kill", "freeze"])
def test_the_one_acting_falls(panel, admin, lab, k, how):
    one = next(h for h in lab if h.ip[-1] in where(lab)[VMS[0]])
    # both VMs on the same server to begin with
    until(lambda: all(q["ok"] for q in admin(f"ha/{k}")["requirements"]) and not admin("ha/alerts"), 150)
    before, mine = ons(lab), [n for n, w in where(lab).items() if w == [one.ip[-1]]]
    assert mine
    flags(lab, True)
    one.no_power(locked=1)
    c = until(lambda: ons(lab) != before and panel.watching(), 150)
    getattr(c, how)()                                     # the server already has the order; whoever gave it is gone
    d = panel.other(c)
    until(lambda: panel.watching() is d, 40)
    until(lambda: "stopped while it was acting" in (panel.sql("SELECT reason FROM incidents ORDER BY id DESC LIMIT 1")[0][0] or ""), 20)
    if how == "freeze":
        c.wake()
        until(c.health, 40)
    flags(lab, False)
    y = until(lambda: (i := incident(admin, k, "done", "partial", "duplicated", "waiting")) and i["state"] in ("done", "partial") and i, 150, lambda: json.dumps(admin(f"ha/{k}"))[:3000])
    r = where(lab)
    assert y["state"] == "done" and all(len(w) == 1 and w != [one.ip[-1]] for w in r.values()), (y, r)
    after = ons(lab)
    assert sum(after.values()) - sum(before.values()) == len(mine), (before, after)      # each one was ordered once
    how == "kill" and c.start()
    one.network(True)
    one.power_on()
    until(lambda: not admin("ha/alerts"), 90)
    assert where(lab) == r


def test_turned_off_from_the_other_copy(panel, admin, lab, k):
    w = panel.watching()
    other = panel.other(w)
    with panel.direct(other, admin) as h:
        r = h.post(f"ha/{k}", json=dict(mode="off", wait=60))
        if r.status_code == 403:
            h.post("step_up", json=dict(code=admin.code()))
            r = h.post(f"ha/{k}", json=dict(mode="off", wait=60))
        assert r.status_code == 200, r.text
    until(lambda: not os.path.exists(lab[0].common + "/.panel-ha") and not th.glob_on(), 90, lambda: th.glob_on())
    assert panel.watching() is w
    before = ons(lab)
    time.sleep(8)
    assert ons(lab) == before
