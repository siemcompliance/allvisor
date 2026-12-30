"""Migrations from start to finish with the demonstration. Works on Linux and on Mac."""
import subprocess
import time

import pytest


@pytest.fixture(scope="module", autouse=True)
def active(admin):
    admin("demo", dict(active=True))


def _conn(admin):
    return {c["name"]: c for c in admin("connections")}


def _powered_on(admin, vm):
    for c in _conn(admin).values():
        admin(f"connections/{c['id']}/refresh_now", {})
    return [c["name"] for c in _conn(admin).values() for v in c["inventory"]["vms"]
            if v["name"] == vm and v["state"] == "powered_on"]


def test_full_demo(panel, admin):
    conn = _conn(admin)
    i = {k: v["id"] for k, v in conn.items()}
    assert len(conn) == 4 and all(c["demo"] and not c["error"] for c in conn.values())
    A, B, C = i["esxi-demo-1"], i["esxi-demo-2"], i["esxi-demo-3"]
    # shared: estimate without measuring, measurement and migration
    x = dict(source=A, target=B, vm="demo-web-01")
    t = admin.job("prechecks", x)
    assert t["state"] == "correct" and t["result"]["shared"] and not t["foreseen"]["measured"], t
    assert _powered_on(admin, "demo-web-01") == ["esxi-demo-1"]
    m = admin.job("measurements", dict(connection=A, datastore="demo-shared"))
    assert 0.5 < m["result"]["gbs"] < 2.1, m   # it simulates 2 GB/s; starting the processes takes more or less depending on the computer
    t = admin("jobs/" + t["id"])
    assert t["foreseen"]["measured"]
    admin("migrations", dict(check_result=t["id"], confirmation="other_one"), wait=400)
    g = admin.job("migrations", dict(check_result=t["id"], confirmation="demo-web-01"))
    p = g["options"]["foreseen"]
    assert g["state"] == "correct" and p["min"] - 1 <= g["result"]["pause"] <= p["max"] + 1, g
    assert _powered_on(admin, "demo-web-01") == ["esxi-demo-2"]
    admin("migrations", dict(check_result=t["id"], confirmation="demo-web-01"), wait=409)  # one check, once
    # rejections
    t = admin.job("prechecks", dict(source=A, target=C, vm="demo-erp", target_datastore="demo-local"))
    assert t["state"] == "failed" and "Different CPUs" in t["result"]["problems"][0]
    admin("migrations", dict(check_result=t["id"], confirmation="demo-erp"), wait=409)
    t = admin.job("prechecks", dict(source=A, target=B, vm="demo-with-snapshot"))
    assert any("snapshots" in p for p in t["result"]["problems"])
    admin("prechecks", dict(source=A, target=i["pve-demo"], vm="demo-erp"), wait=400)


def test_demo_rollback(admin):
    i = {k: v["id"] for k, v in _conn(admin).items()}
    t = admin.job("prechecks", dict(source=i["esxi-demo-1"], target=i["esxi-demo-2"], vm="demo-fails-on-resume"))
    g = admin.job("migrations", dict(check_result=t["id"], confirmation=t["vm"]))
    assert g["state"] == "failed" and g["result"]["rollback_plan"], g
    assert _powered_on(admin, t["vm"]) == ["esxi-demo-1"]


def test_local_disks_and_closed_panel(panel, admin):
    """The migration goes on even if the panel closes halfway."""
    i = {k: v["id"] for k, v in _conn(admin).items()}
    t = admin.job("prechecks", dict(source=i["esxi-demo-1"], target=i["esxi-demo-2"], vm="demo-erp", target_datastore="demo-local"))
    assert t["state"] == "correct" and not t["result"]["shared"], t
    tid = admin("migrations", dict(check_result=t["id"], confirmation="demo-erp"))["id"]
    admin("demo", dict(active=False), wait=409)
    admin("prechecks", dict(source=i["esxi-demo-1"], target=i["esxi-demo-2"], vm="demo-erp"), wait=409)
    time.sleep(1)
    panel.p.kill()
    panel.p.wait()
    time.sleep(3)
    panel.start_up()
    finish = time.time() + 60
    while (g := admin("jobs/" + tid))["state"] == "running" and time.time() < finish:
        time.sleep(.3)
    assert g["state"] == "correct", g
    p = g["options"]["foreseen"]
    print("cutoff", g["result"], p)
    assert p["min"] <= g["result"]["pause"] <= p["max"]
    assert _powered_on(admin, "demo-erp") == ["esxi-demo-2"]


def test_cut_during_pause_requires_review(panel, admin):
    i = {k: v["id"] for k, v in _conn(admin).items()}
    x = dict(source=i["esxi-demo-2"], target=i["esxi-demo-1"], vm="demo-mail")
    t = admin.job("prechecks", x)
    tid = admin("migrations", dict(check_result=t["id"], confirmation="demo-mail"))["id"]
    while not any(p["step"] == "pause" for p in admin("jobs/" + tid)["steps"]):
        time.sleep(.05)
    subprocess.run(["pkill", "-9", "-f", f"jobs/{tid}"])   # runner
    subprocess.run(["pkill", "-9", "-f", f"{panel.data}/journal-demo"])   # migrator
    while (g := admin("jobs/" + tid))["state"] == "running":
        time.sleep(.3)
    assert g["state"] == "halted", g
    admin("prechecks", x, wait=409)
    admin(f"jobs/{tid}/reviewed", dict(note="looked at both"))
    assert admin.job("prechecks", x)["state"] in ("correct", "failed")
