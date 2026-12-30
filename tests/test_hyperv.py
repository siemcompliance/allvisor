"""Hyper-V over a simulated WinRM: real NTLM, real PowerShell, and a stand-in for Microsoft's Hyper-V module.

Needs PowerShell 7 (pwsh). What it cannot prove is said in docs/testing.md.
"""
import json
import os
import shutil
import sys
import tempfile
import uuid

import pytest

import platforms as pl
import test_prepare as tp

sys.path.insert(0, tp.LAB)
pytestmark = pytest.mark.skipif(not shutil.which("pwsh"), reason="no PowerShell")
PASS = "Pä.ss'\"$x`&<9 %z"
IP = "127.0.0.21"


def machine(name, **k):
    return dict(dict(id=str(uuid.uuid4()), name=name, state="Off", cpus=2, memory=4 * 2**30, generation=2, clustered=False, disks=["D:\\VMs\\a.vhdx"], switches=["External ñ"], tools=True, checkpoints="Production", current=None, snapshots=[], nostart=False, fails=None), **k)


class Lab:
    def __init__(self):
        from winrm import WinRM
        self.d, self.http = tempfile.mkdtemp(prefix="hv-", dir="/tmp"), WinRM
        self.f = self.d + "/vms.json"
        open(self.d + "/users", "w").write(f":Administrator:{PASS}\n")
        os.environ["NTLM_USER_FILE"] = self.d + "/users"
        WinRM.env = {"FAKE_HYPERV": self.f}
        self.put(machine("web ñ"), machine("odd'); Stop-VM * #$(1) \"q\""), machine("clustered", clustered=True), machine("no tools", tools=False, state="Running", generation=1, checkpoints="Standard", disks=["\\\\nas\\vms\\missing.vhdx", "C:\\ClusterStorage\\Volume1\\b.vhdx"]))
        self.s = tp.serve_up(WinRM, IP)
        self.port = self.s.server_address[1]

    def put(self, *vms):
        json.dump(dict(vms=list(vms)), open(self.f, "w"))

    def vm(self, name):
        return next(v for v in json.load(open(self.f))["vms"] if v["name"] == name)

    def set(self, name, **k):
        d = json.load(open(self.f))
        next(v for v in d["vms"] if v["name"] == name).update(k)
        json.dump(d, open(self.f, "w"))

    def log(self):
        open(self.f + ".log", "a").close()
        r = open(self.f + ".log").read().splitlines()
        os.remove(self.f + ".log")
        return r


@pytest.fixture(scope="module")
def hv():
    x = Lab()
    yield x
    x.s.shutdown()
    shutil.rmtree(x.d)


@pytest.fixture(scope="module")
def cid(admin, hv):
    at = dict(type="hyperv", name="HV 1", address=IP, port=hv.port)
    assert "rejected the user or the password" in pl.add(admin, wait=502, user="Administrator", secret_value="wrong", **at)
    assert "looks like" in pl.add(admin, wait=400, user="a b/c", secret_value="x", **at)
    assert "password" in pl.add(admin, wait=400, user="Administrator", secret_value="", **at)
    f = admin("connections/identity", dict(type="hyperv", address=IP, port=hv.port))["fingerprint"]
    signs = hv.http.signs
    assert admin("connections", dict(at, user="Administrator", secret_value=PASS, fingerprint=f[:-2] + "00"), wait=409) and hv.http.signs == signs      # another identity: not even a sign-in
    assert not admin("connections")
    return pl.add(admin, user="Administrator", secret_value=PASS, **at)


def test_inventory(admin, panel, hv, cid):
    x = pl.server(admin, cid)
    i = x["inventory"]
    assert x["error"] is None and x["platform"] == "Hyper-V" and x["has_password"] and i["version"] == "Windows Server 2025 Standard (Hyper-V)"
    assert i["machines"][0] == dict(name="HV1", cpu="Xeon", cores_per_socket=16, signature=None, ram_mb=65536, is_powered_on=True, vendor="Dell Inc.", model="R650")
    assert [(d["name"], d["type"], d["total"]) for d in i["datastores"]] == [("C:", "NTFS", 100 * 2**30), ("D:", "ReFS", 1000 * 2**30)]
    assert i["networks"] == [dict(name="External ñ", vlan=0, switch="External")]
    v = pl.vm(admin, cid, "web ñ")
    assert (v["ds"], v["state"], v["ram_mb"], v["cpus"], v["networks"], v["disks"], v["ha"]) == ("D:", "powered_off", 4096, 2, ["External ñ"], 1, None)
    v = pl.vm(admin, cid, "no tools")
    assert (v["ds"], v["state"], v["disks"]) == ("\\\\nas\\vms", "powered_on", 2) and pl.vm(admin, cid, "clustered")["ha"]
    assert not panel.stored(PASS) and "secret" not in str(x) and not hv.http.shells        # every shell is closed
    assert PASS not in "".join(hv.http.seen)


def test_view(admin, hv, cid):
    e = pl.look(admin, cid, pl.vm(admin, cid, "no tools")["path"])
    assert (e["firmware"], e["tools"], e["ip"], e["node"]) == ("bios", False, ["10.0.0.9"], None)
    assert [(d["file"], d["bytes"]) for d in e["disks"]] == [("\\\\nas\\vms\\missing.vhdx", 0), ("C:\\ClusterStorage\\Volume1\\b.vhdx", 40 * 2**30)]
    assert e["nics"] == [dict(key="Network Adapter", network="External ñ", vlan=30, model="synthetic", mac="00:15:5D:01:02:03")]
    assert not [k for k in e if k.startswith("_")]


def test_power(admin, hv, cid):
    for n in ("web ñ", hv_odd := "odd'); Stop-VM * #$(1) \"q\""):
        p = pl.vm(admin, cid, n)["path"]
        hv.log()
        r = pl.done(admin, cid, "vm_power_on", path=p)
        assert r["steps"][0]["order"] == f"Get-VM -Id {p} | Start-VM"
        assert pl.vm(admin, cid, n)["state"] == "powered_on"
        assert "already powered on" in pl.refused(admin, cid, "vm_power_on", path=p)
        for op in ("vm_suspend", "vm_power_on", "vm_reboot", "vm_reset", "vm_shutdown"):
            pl.done(admin, cid, op, path=p)
        assert hv.log() == [f"{o} {n}" for o in ("start", "suspend", "resume", "shutdown", "start", "reset", "shutdown")]
    assert hv.vm("no tools")["state"] == "Running" and hv.vm(hv_odd)["state"] == "Off"
    hv.set("web ñ", state="Saved")
    p = pl.vm(admin, cid, "web ñ")["path"]
    assert "thrown away" in " ".join(pl.done(admin, cid, "vm_power_off", path=p)["warnings"]) and hv.log() == ["discard web ñ"]
    assert "does not say that it is listening" in " ".join(pl.plan(admin, cid, "vm_shutdown", path=pl.vm(admin, cid, "no tools")["path"])["warnings"])


def test_cluster(admin, hv, cid):
    p = pl.vm(admin, cid, "clustered")["path"]
    for op in ("vm_power_on",):
        assert "failover cluster" in pl.refused(admin, cid, op, path=p)
    hv.set("clustered", state="Running")
    for op in ("vm_shutdown", "vm_power_off", "vm_suspend"):
        assert "failover cluster" in pl.refused(admin, cid, op, path=p)


def test_snapshots(admin, hv, cid):
    p = pl.vm(admin, cid, "no tools")["path"]
    odd = "it's $(x) \"q\" ñ; %s"
    assert "standard checkpoint" in " ".join(pl.done(admin, cid, "snap_create", path=p, name=odd)["warnings"])
    assert "does not keep a description" in " ".join(pl.done(admin, cid, "snap_create", path=p, name="second", description="x")["warnings"])
    s = pl.look(admin, cid, p)["snapshots"]
    assert [(x["name"], x["memory"], x["level"], x["current"], x["when_text"]) for x in s] == [(odd, True, 0, False, 1798624800), ("second", True, 1, True, 1798624800)]
    assert "already a snapshot" in pl.refused(admin, cid, "snap_create", path=p, name=odd)
    pl.done(admin, cid, "snap_revert", path=p, snapshot=s[0]["id"])
    pl.done(admin, cid, "snap_delete", path=p, snapshot=s[0]["id"])
    assert [x["name"] for x in pl.look(admin, cid, p)["snapshots"]] == ["second"]
    assert [x.split()[0] for x in hv.log()] == ["checkpoint", "checkpoint", "restore", "remove"]
    hv.set("web ñ", checkpoints="Disabled")
    assert "turned off" in pl.refused(admin, cid, "snap_create", path=pl.vm(admin, cid, "web ñ")["path"], name="x")
    assert "no longer exists" in pl.refused(admin, cid, "snap_revert", path=p, snapshot="nope")


def test_what_goes_wrong(admin, hv, cid):
    p = pl.vm(admin, cid, "web ñ")["path"]
    hv.set("web ñ", fails="There is not enough memory in the system to start the virtual machine.")
    r = pl.change(admin, cid, "vm_power_on", path=p)
    assert r["state"] == "failed" and "not enough memory" in r["output"]
    hv.set("web ñ", fails=None, state="Running", nostart=True)
    r = pl.change(admin, cid, "vm_reboot", path=p)
    assert r["state"] == "failed" and "did not start again: Not enough memory" in r["output"]
    hv.set("web ñ", nostart=False, state="Off")
    hv.http.cut_after = "Start-VM -VM $v"        # from here it is not known whether it was done, and it is said so
    r = pl.change(admin, cid, "vm_power_on", path=p)
    assert r["state"] == "uncertain" and "was cut" in r["output"]
    hv.http.deny = True
    admin(f"connections/{cid}/refresh_now", {})
    assert "does not let this user run PowerShell" in pl.server(admin, cid)["error"]
    hv.http.deny = False
    assert "no longer" in pl.refused(admin, cid, "vm_power_on", path="'; Stop-VM *")


def test_change_the_password(admin, panel, hv, cid):
    open(hv.d + "/users", "w").write(":Administrator:other-one\nDOM:ana:x-9\n")
    admin(f"connections/{cid}/refresh_now", {})
    assert "rejected the user" in pl.server(admin, cid)["error"]
    admin(f"connections/{cid}/prepare", dict(user="Administrator", secret_value="bad"), wait=502)
    admin(f"connections/{cid}/prepare", dict(user="DOM\\ana", secret_value="x-9"))
    x = pl.server(admin, cid)
    assert x["error"] is None and x["user"] == "DOM\\ana"


def test_another_server_answers(admin, hv, cid):
    """The certificate changes: not a word is said to whoever is there."""
    from winrm import WinRM
    hv.s.shutdown()
    hv.s.server_close()
    signs = WinRM.signs
    hv.s = tp.serve_up(WinRM, IP, hv.port)
    admin(f"connections/{cid}/refresh_now", {})
    assert "certificate of the server has changed" in pl.server(admin, cid)["error"] and WinRM.signs == signs
