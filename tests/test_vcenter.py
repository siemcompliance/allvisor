"""vCenter against vcsim, the simulator of VMware's own govmomi project. It answers with the real API, but no VM runs behind."""
import shutil
import subprocess
import time

import pytest

import platforms as pl
from app import proxmox
from app.platforms import vcenter as v

pytestmark = pytest.mark.skipif(not shutil.which("vcsim"), reason="vcsim is not installed")
PASS, IP, PORT = "Pä.ss'\"$x`&<9 %z", "127.0.0.1", 18989
AT = dict(type="vcenter", address=IP, port=PORT, user="panel")


@pytest.fixture(scope="module")
def sim():
    p = subprocess.Popen(["vcsim", "-l", f"{IP}:{PORT}", "-username", "panel", "-password", PASS, "-dc", "2", "-vm", "1"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    next(x for x in p.stdout if "GOVC_URL" in x)
    yield dict(AT, demo=0, fingerprint=proxmox.read_fingerprint(IP, PORT))
    p.terminate()
    p.wait()


def fix(sim, path, **k):
    """vcsim changes any property of a VM through its extra configuration."""
    with v.session(sim, PASS) as s:
        s.do(20, "ReconfigVM_Task", v._ref("VirtualMachine", path) + "<spec>" + "".join(f'<extraConfig xsi:type="OptionValue"><key>SET.{a.replace("__", ".")}</key><value xmlns:xsd="http://www.w3.org/2001/XMLSchema" xsi:type="xsd:string">{b}</value></extraConfig>' for a, b in k.items()) + "</spec>")


@pytest.fixture(scope="module")
def cid(admin, sim):
    assert "rejected the user or the password" in pl.add(admin, wait=502, name="VC", secret_value="bad", **AT)
    assert not admin("connections")
    return pl.add(admin, name="VC", secret_value=PASS, **AT)


def test_inventory(admin, panel, cid):
    x = pl.server(admin, cid)
    i = x["inventory"]
    assert x["error"] is None and x["nodes"] and x["platform"] == "vCenter" and i["version"].startswith("VMware vCenter Server")
    assert {m["name"] for m in i["machines"]} >= {"DC0_H0", "DC0_C0_H0", "DC1_C0_H2"} and all(m["is_powered_on"] and m["cores_per_socket"] == 2 for m in i["machines"])
    assert len({d["name"] for d in i["datastores"]}) == 2 and {n["name"] for n in i["networks"]} == {"VM Network", "DC0_DVPG0", "DC1_DVPG0"}
    assert {a["name"] for a in i["vms"]} == {"DC0_H0_VM0", "DC0_C0_RP0_VM0", "DC1_H0_VM0", "DC1_C0_RP0_VM0"}
    a = pl.vm(admin, cid, "DC0_H0_VM0")
    assert (a["state"], a["node"], a["networks"], a["disks"], a["cpus"]) == ("powered_on", "DC0_H0", ["DC0_DVPG0"], 1, 1) and a["uid"]
    e = pl.look(admin, cid, a["path"])
    assert (e["node"], e["disks"][0]["bytes"], e["nics"][0]["network"], e["snapshots"]) == ("DC0_H0", 10 * 2**30, "DC0_DVPG0", []) and e["uid"] == a["uid"]
    assert not panel.stored(PASS)


def test_power(admin, sim, cid):
    p = pl.vm(admin, cid, "DC0_H0_VM0")["path"]
    assert "does not have VMware Tools running" in pl.refused(admin, cid, "vm_shutdown", path=p)
    fix(sim, p, guest__toolsRunningStatus="guestToolsRunning")
    for op, state in (("vm_suspend", "suspended"), ("vm_power_on", "powered_on"), ("vm_reset", "powered_on"), ("vm_reboot", "powered_on"), ("vm_shutdown", "powered_off"), ("vm_power_on", "powered_on"), ("vm_power_off", "powered_off")):
        pl.done(admin, cid, op, path=p)
        assert pl.look(admin, cid, p)["state"] == pl.vm(admin, cid, "DC0_H0_VM0")["state"] == state
    assert "already powered off" in pl.refused(admin, cid, "vm_power_off", path=p)
    assert "no longer on the server" in pl.refused(admin, cid, "vm_power_on", path="vm-9999")


def test_snapshots(admin, cid):
    p = pl.vm(admin, cid, "DC1_H0_VM0")["path"]
    pl.done(admin, cid, "snap_create", path=p, name="before <&> ñ", description="d & <e>", memory=True)
    pl.done(admin, cid, "snap_create", path=p, name="second")
    a, b = pl.look(admin, cid, p)["snapshots"]
    assert (a["name"], a["description"], a["level"], a["memory"], a["current"]) == ("before <&> ñ", "d & <e>", 0, True, False) and abs(a["when_text"] - time.time()) < 100
    assert (b["name"], b["level"], b["parent"], b["memory"], b["current"]) == ("second", 1, a["id"], False, True)
    pl.done(admin, cid, "snap_delete", path=p, snapshot=b["id"])
    pl.done(admin, cid, "snap_revert", path=p, snapshot=a["id"])
    assert [(x["name"], x["current"]) for x in pl.look(admin, cid, p)["snapshots"]] == [("before <&> ñ", True)]
    assert "no longer exists" in pl.refused(admin, cid, "snap_delete", path=p, snapshot=b["id"])


def test_cannot_be_ordered(admin, sim, cid):
    p = pl.vm(admin, cid, "DC1_C0_RP0_VM0")["path"]
    e = v.read(sim, PASS, p)
    for more, text in ((dict(template=True), "template"), (dict(_by="com.vmware.vim.eam"), "belongs to vCenter itself"), (dict(question="Moved or copied?"), "waiting for an answer")):
        with pytest.raises(v.NotPossible, match=text):
            v.order(dict(e, **more), "vm_reset", {})
    with pytest.raises(v.ConnectionFailure, match="no longer in the state"):       # it changed after being reviewed
        v.perform(sim, PASS, dict(do="PowerOnVM_Task", vm=p, uid=e["uid"]), 20)
    with pytest.raises(v.NotPossible, match="no longer the one"):
        v.perform(sim, PASS, dict(do="PowerOffVM_Task", vm=p, uid="other"), 20)


def test_an_esxi_host_is_not_a_vcenter():
    p = subprocess.Popen(["vcsim", "-esx", "-l", f"{IP}:{PORT + 1}"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        next(x for x in p.stdout if "GOVC_URL" in x)
        with pytest.raises(v.ConnectionFailure, match="Add it as ESXi"):
            v.inventory(dict(AT, port=PORT + 1, fingerprint=proxmox.read_fingerprint(IP, PORT + 1)), PASS)
    finally:
        p.terminate()
        p.wait()
