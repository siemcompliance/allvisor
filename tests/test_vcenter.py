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


def test_move_and_high_availability(admin, sim, cid):
    p, node = pl.vm(admin, cid, "DC0_C0_RP0_VM0")["path"], lambda: pl.vm(admin, cid, "DC0_C0_RP0_VM0")["node"]
    o = pl.places(admin, cid, p)
    h = {x["name"]: x for x in o["move"]["hosts"]}
    assert node() not in h and "DC0_H0" in h and not h["DC0_H0"]["why"] and h["DC0_H0"]["storages"] is None and "does not have the network" in h["DC1_H0"]["why"]
    to = next(n for n in h if n.startswith("DC0_C0"))
    assert "does not have the network" in pl.refused(admin, cid, "vm_migrate", path=p, to=h["DC1_H0"]["id"])
    for t in (to, "DC0_H0", to):       # inside its cluster, out of it and back
        pl.done(admin, cid, "vm_migrate", path=p, to=h[t]["id"])
        assert node() == t and pl.vm(admin, cid, "DC0_C0_RP0_VM0")["state"] == "powered_on"
    a = o["ha"]
    assert a["value"] == "clusterRestartPriority" and not a["on"] and "vSphere HA is off" in a["note"]
    for value in ("high", "disabled"):
        pl.done(admin, cid, "vm_ha", path=p, value=value)
        assert pl.places(admin, cid, p)["ha"]["value"] == value
    assert "not in a cluster" in pl.places(admin, cid, pl.vm(admin, cid, "DC0_H0_VM0")["path"])["ha"]["why"]


def test_create_and_change(admin, sim, cid):
    o = admin(f"connections/{cid}/vm-options?node=DC1_C0_H1")
    assert o["node"] == "DC1_C0_H1" and "DC0_H0" in o["nodes"] and {x["name"] for x in o["networks"]} == {"VM Network", "DC1_DVPG0"} and len(o["storages"]) == 1
    ds = o["storages"][0]["name"]
    what = dict(name="new ñ & <1>", node="DC1_C0_H1", so="linux", firmware="efi", cpus=2, ram_mb=1024, disk_gb=10, storage_name=ds, network="DC1_DVPG0", iso="")
    assert "multiple of 4" in pl.refused(admin, cid, "vm_create", **{**what, "ram_mb": 1023}) and "not available" in pl.refused(admin, cid, "vm_create", **{**what, "node": "nope"})
    pl.done(admin, cid, "vm_create", **what)
    p = pl.vm(admin, cid, what["name"])["path"]
    e = pl.look(admin, cid, p)
    assert (e["node"], e["cpus"], e["ram_mb"], e["firmware"], e["cd"]["iso"]) == ("DC1_C0_H1", 2, 1024, "efi", "") and [x["bytes"] // 2**30 for x in e["disks"]] == [10] and [(x["network"], x["model"]) for x in e["nics"]] == [("DC1_DVPG0", "vmxnet3")]
    pl.done(admin, cid, "vm_edit", path=p, name="new2", cpus=1, ram_mb=2048)
    pl.done(admin, cid, "disk_expand", path=p, key=e["disks"][0]["key"], disk_gb=20)
    pl.done(admin, cid, "disk_add", path=p, disk_gb=5, storage_name=ds)
    pl.done(admin, cid, "nic_add", path=p, network="VM Network")
    pl.done(admin, cid, "nic_network", path=p, key=e["nics"][0]["key"], network="VM Network")
    e = pl.look(admin, cid, p)
    assert (e["name"], e["cpus"], e["ram_mb"]) == ("new2", 1, 2048) and [x["bytes"] // 2**30 for x in e["disks"]] == [20, 5] and [x["network"] for x in e["nics"]] == ["VM Network"] * 2 and len({x["mac"] for x in e["nics"]}) == 2
    pl.done(admin, cid, "vm_power_on", path=p)
    pl.done(admin, cid, "disk_add", path=p, disk_gb=1, storage_name=ds)
    for op, more in (("vm_edit", dict(name="z", cpus=1, ram_mb=512)), ("disk_remove", dict(key=e["disks"][0]["key"])), ("vm_delete", {})):
        assert "Shut down" in pl.refused(admin, cid, op, path=p, **more)
    pl.done(admin, cid, "vm_power_off", path=p)
    assert "The data is not deleted" in " ".join(pl.done(admin, cid, "disk_remove", path=p, key=e["disks"][1]["key"])["warnings"])
    pl.done(admin, cid, "nic_remove", path=p, key=e["nics"][1]["key"])
    e = pl.look(admin, cid, p)
    assert [x["bytes"] // 2**30 for x in e["disks"]] == [20, 1] and len(e["nics"]) == 1
    r = pl.done(admin, cid, "vm_delete", path=p)
    assert "new2" not in [x["name"] for x in pl.server(admin, cid)["inventory"]["vms"]]


def test_networks(admin, cid):
    pl.lan(admin, cid, "DVS0, the distributed", name="dist & <1>", vlan=30, kept="Management Network")
    pl.lan(admin, cid, "vSwitch0 of DC0_H0", name="std ñ", vlan=31, busy="DC0_DVPG0")
    r = pl.change(admin, cid, "net_create", name="everywhere", on="all:vSwitch0", vlan=5)       # the simulator only takes a name once in each datacenter, and that shows that nothing is left halfway
    assert r["state"] == "failed" and "DuplicateName" in r["output"] and "everywhere" not in pl.networks(admin, cid)
    pl.lan(admin, cid, "vSwitch0 of DC1_C0_H1", name="one", vlan=0)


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
