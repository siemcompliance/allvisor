"""High availability with the demonstration: failures, network cuts and ambiguous faults. Works on Linux and on Mac.

The rule checked in every case: no VM ends up running on two servers.
"""
import json
import subprocess
import time

import pytest


@pytest.fixture(scope="module", autouse=True)
def fast():
    import os
    os.environ["ALLVISOR_HA_CYCLE"] = "0.5"      # the 60 s wait becomes 3 s
    yield
    del os.environ["ALLVISOR_HA_CYCLE"]


@pytest.fixture
def k(panel, admin):
    """A freshly made demonstration cluster, with HA off."""
    for x in admin("datacenters")["clusters"]:
        admin(f"ha/{x['id']}", dict(mode="off"))
    admin("demo", dict(active=True))
    i = admin("datacenters")["clusters"][0]["id"]
    return i


def conn(admin):
    return {c["name"]: c for c in admin("connections")}


def failure(admin, n, which, no_bmc=False):
    admin("demo/failure", dict(connection=conn(admin)[n]["id"], failure=which, no_bmc=no_bmc))


def all_on(panel):
    """What is really on the simulated servers: VM -> servers where it is powered on."""
    r = {}
    for n in "123":
        for v in json.load(open(f"{panel.data}/demo/esxi-demo-{n}/inventory.json"))["vms"].values():
            if v["state"] == "Powered on":
                r.setdefault(v["path"].split("/")[1], []).append(f"esxi-demo-{n}")
    assert all(len(x) == 1 for x in r.values()), r
    return {a: b[0] for a, b in r.items()}


def until(panel, f, wait=25, what=""):
    finish = time.time() + wait
    while time.time() < finish:
        all_on(panel)            # the rule, at all times
        x = f()
        if x:
            return x
        time.sleep(.15)
    raise AssertionError(what or "did not happen in time")


def activate(panel, admin, k, mode):
    admin(f"ha/{k}", dict(mode="confirm", wait=60))
    if mode == "auto":
        until(panel, lambda: all(r["ok"] for r in admin(f"ha/{k}")["requirements"]), what="requirements")
        admin(f"ha/{k}", dict(mode="auto", wait=60))


def inc(admin, k, *states):
    return lambda: next((i for i in admin(f"ha/{k}")["incidents"] if i["state"] in states), None)


def still(panel, admin, k, before, t=6):
    finish = time.time() + t
    while time.time() < finish:
        assert all_on(panel) == before
        time.sleep(.2)


def test_off_by_default_and_requirements(panel, admin, k):
    h = admin(f"ha/{k}")
    assert h["mode"] == "off" and not h["incidents"]
    r = admin(f"ha/{k}", dict(mode="auto", wait=60), wait=409)["error"]
    assert "automatic mode" in r and "Heartbeat" in r        # without having checked it before, it is not enabled
    admin(f"ha/{k}", dict(mode="confirm", wait=5), wait=400)
    before = all_on(panel)
    failure(admin, "esxi-demo-1", "panel")
    still(panel, admin, k, before, 5)
    assert not admin("ha/alerts")
    # what would happen if each one fails, touching nothing
    failure(admin, "esxi-demo-1", "")
    p = {v["name"]: v for v in next(x for x in admin(f"ha/{k}")["hosts"] if x["name"] == "esxi-demo-1")["if_down"]}
    assert p["demo-web-01"]["a"] and p["demo-erp"]["state"] == "no_space" and "storage" in p["demo-erp"]["reason"]


def test_automatic_with_controller(panel, admin, k):
    vm = next(v["vm"] for v in admin(f"ha/{k}")["vms"] if v["name"] == "demo-fails-on-resume")
    admin(f"ha/{k}/priority", dict(vm=vm, priority="never"))
    activate(panel, admin, k, "auto")
    assert all_on(panel)["demo-web-01"] == "esxi-demo-1"
    failure(admin, "esxi-demo-1", "fall")
    i = until(panel, inc(admin, k, "done", "partial"))
    p = {v["name"]: v for v in i["plan"]}
    e = all_on(panel)
    assert p["demo-web-01"]["state"] == "powered_on" and e["demo-web-01"] == p["demo-web-01"]["a"] != "esxi-demo-1", i
    assert p["demo-fails-on-resume"]["state"] == "excluded" and "demo-fails-on-resume" not in e
    assert p["demo-erp"]["state"] == "no_space" and i["state"] == "partial" and i["off_state"] == "controller"
    assert admin("ha/alerts")[0]["id"] == i["id"]
    # the server comes back: its inventory is cleaned and the VM stays where it was
    failure(admin, "esxi-demo-1", "")
    until(panel, inc(admin, k, "closed"))
    admin(f"connections/{conn(admin)['esxi-demo-1']['id']}/refresh_now", {})
    assert "demo-web-01" not in [v["name"] for v in conn(admin)["esxi-demo-1"]["inventory"]["vms"]]
    assert all_on(panel)["demo-web-01"] == e["demo-web-01"] and not admin("ha/alerts")


@pytest.mark.parametrize("which,verdict", [("panel", "panel"), ("isolated", "isolated"), ("ssh", "no_ssh")])
def test_ambiguous_failures_move_nothing(panel, admin, k, which, verdict):
    """The server is still alive: it is not powered off and nothing is started, even in automatic mode."""
    activate(panel, admin, k, "auto")
    before = all_on(panel)
    failure(admin, "esxi-demo-1", which)
    until(panel, lambda: next(h for h in admin(f"ha/{k}")["hosts"] if h["name"] == "esxi-demo-1")["state"] == verdict)
    still(panel, admin, k, before)
    alp = admin("ha/alerts")
    assert len(alp) == (which == "isolated")
    if alp:      # and a person cannot start them either by declaring that it is off
        r = admin(f"incidents/{alp[0]['id']}/bring_up", dict(name="esxi-demo-1", declared_off=True), wait=409)
        assert "is on" in r["error"] and all_on(panel) == before
    failure(admin, "esxi-demo-1", "")
    until(panel, lambda: not admin("ha/alerts"))


def test_panel_without_network(panel, admin, k):
    """The panel stops seeing all of them: the isolated one is the panel."""
    activate(panel, admin, k, "auto")
    before = all_on(panel)
    for n in "123":
        failure(admin, f"esxi-demo-{n}", "panel")
    until(panel, lambda: len(admin("ha/alerts")) == 3)
    still(panel, admin, k, before)
    assert all(a["verdict"] == "uncertain" for a in admin("ha/alerts"))


def test_silent_controller_needs_a_person(panel, admin, k):
    activate(panel, admin, k, "auto")
    failure(admin, "esxi-demo-2", "fall", no_bmc=True)       # power cut: the controller does not respond either
    i = until(panel, lambda: next((a for a in admin("ha/alerts") if "not known to be off" in (a["reason"] or "")), None))
    before = all_on(panel)
    assert "demo-mail" not in before
    still(panel, admin, k, before, 4)
    admin(f"incidents/{i['id']}/bring_up", dict(name="other", declared_off=True), wait=400)
    admin(f"incidents/{i['id']}/bring_up", dict(name="esxi-demo-2", declared_off=True))
    j = until(panel, inc(admin, k, "done", "partial"))
    assert all_on(panel)["demo-mail"] != "esxi-demo-2" and j["off_state"].startswith("declared"), j


def test_confirm_and_maintenance(panel, admin, k):
    activate(panel, admin, k, "confirm")
    c = conn(admin)["esxi-demo-3"]["id"]
    admin(f"connections/{c}/maintenance", dict(yes=True))
    failure(admin, "esxi-demo-3", "fall")
    before = all_on(panel)
    still(panel, admin, k, before)
    assert not admin("ha/alerts")
    failure(admin, "esxi-demo-1", "fall")
    i = until(panel, inc(admin, k, "waiting"))
    before = all_on(panel)
    still(panel, admin, k, before, 4)                         # in this mode it waits for someone to decide
    assert "high availability enabled" in admin(f"connections/{c}/locate", {}, wait=409)["error"]
    admin(f"incidents/{i['id']}/bring_up", dict(name="esxi-demo-1"))
    j = until(panel, inc(admin, k, "done", "partial"))
    assert {p["a"] for p in j["plan"] if p["a"]} == {"esxi-demo-2"}, json.dumps(j)      # never on the one in maintenance


def test_comes_back_and_runs_on_both(panel, admin, k):
    """If it appears twice, it warns and touches neither. It is forced by hand: the file lock would already prevent it."""
    activate(panel, admin, k, "auto")
    failure(admin, "esxi-demo-1", "fall")
    until(panel, inc(admin, k, "done", "partial"))
    f = f"{panel.data}/demo/esxi-demo-1/inventory.json"
    d = json.load(open(f))
    for v in d["vms"].values():
        if "demo-web-01" in v["path"]:
            v["state"] = "Powered on"
    json.dump(d, open(f, "w"))
    failure(admin, "esxi-demo-1", "")
    finish = time.time() + 20
    while not (i := inc(admin, k, "duplicated")()) and time.time() < finish:
        time.sleep(.2)
    assert i and "demo-web-01" in i["reason"]
    d = json.load(open(f))
    for v in d["vms"].values():
        if "demo-web-01" in v["path"]:
            assert v["state"] == "Powered on"
            v["state"] = "Powered off"
    json.dump(d, open(f, "w"))
    until(panel, inc(admin, k, "closed"))


def test_panel_closes_halfway(panel, admin, k):
    activate(panel, admin, k, "confirm")
    failure(admin, "esxi-demo-1", "fall")
    i = until(panel, inc(admin, k, "waiting"))
    panel.p.terminate()
    panel.p.wait()
    panel.sql("UPDATE incidents SET state='starting' WHERE id=?", i["id"])
    panel.start_up()
    j = until(panel, inc(admin, k, "waiting"))
    assert "while it was acting" in j["reason"]
    admin(f"incidents/{i['id']}/bring_up", dict(name="esxi-demo-1"))
    until(panel, inc(admin, k, "done", "partial"))
    assert "demo-web-01" in all_on(panel)


def test_a_server_that_falls_while_answering_says_nothing(panel, admin, k):
    """Otherwise it could say that it has no VMs on, just when they have been powered off by its own fall: there would be nothing to start elsewhere."""
    h = "esxi-demo-1"
    p = subprocess.Popen([f"{panel.data}/demo/bin/ssh", h, "echo ready; sleep 2; esxcli --formatter=csv vm process list"], stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline() == "ready\n"
    failure(admin, h, "fall")
    p.communicate(timeout=20)
    assert p.returncode == 255
    failure(admin, h, "")
