"""XCP-ng and XenServer against a simulated XAPI, over real HTTPS. What it cannot prove is said in docs/testing.md."""
import sys
import time

import pytest

import platforms as pl
import test_mcp as tm
import test_prepare as tp

sys.path.insert(0, tp.LAB)
PASS, IP = "Pä.ss'\"$x`&<9 %z", "127.0.0.22"


class Lab:
    def __init__(self, ip=IP):
        from xapi import XAPI, Pool
        self.http, self.p = type("H", (XAPI,), dict(seen=[])), Pool(PASS)
        self.http.pool, p = self.p, self.p
        self.web, self.db = p.vm("web ñ & <1>"), p.vm("db", "Running", p.local[1])
        p.disk(self.db, p.nas, 1)
        p.vm("template", is_a_template=True)
        p.vm("Control domain", "Running", is_control_domain=True)
        self.s = tp.serve_up(self.http, ip)
        self.at = dict(type="xen", address=ip, port=self.s.server_address[1], user="root")

    def state(self, ref):
        return self.p.db["VM"][ref]["power_state"]

    def log(self):
        r, self.p.log[:] = list(self.p.log), []
        return r


@pytest.fixture(scope="module")
def xen():
    x = Lab()
    yield x
    x.s.shutdown()


@pytest.fixture(scope="module")
def cid(admin, xen):
    assert "rejected the user or the password" in pl.add(admin, wait=502, name="Pool", secret_value="bad", **xen.at)
    xen.p.slave = "10.0.0.1"
    assert "Add the master instead: 10.0.0.1" in pl.add(admin, wait=502, name="Pool", secret_value=PASS, **xen.at)
    xen.p.slave = ""
    assert not admin("connections")
    return pl.add(admin, name="Pool", secret_value=PASS, **xen.at)


def path(admin, cid, xen, ref):
    return xen.p.db["VM"][ref]["uuid"]


def test_inventory(admin, panel, xen, cid):
    x = pl.server(admin, cid)
    i = x["inventory"]
    assert x["error"] is None and x["nodes"] and i["version"] == "XCP-ng 8.3"
    assert [(m["name"], m["cores_per_socket"], m["ram_mb"], m["is_powered_on"]) for m in i["machines"]] == [("xcp1", 32, 131072, True), ("xcp2", 32, 131072, True)]
    assert {d["name"]: d["node"] for d in i["datastores"]} == {"Shared NAS": None, "Local storage (xcp1)": "xcp1", "Local storage (xcp2)": "xcp2"} and i["datastores"][0]["free_space"] == 600 * 2**30
    assert [(n["name"], n["vlan"]) for n in i["networks"]] == [("Pool-wide ñ", 0)]
    assert {v["name"]: (v["state"], v["node"], v["ds"], v["disks"], v["networks"]) for v in i["vms"]} == {"web ñ & <1>": ("powered_off", None, "Shared NAS", 1, ["Pool-wide ñ"]), "db": ("powered_on", "xcp2", "Local storage (xcp2)", 2, ["Pool-wide ñ"])}
    assert not panel.stored(PASS) and not xen.p.sessions       # it always signs out
    e = pl.look(admin, cid, pl.vm(admin, cid, "db")["path"])
    assert (e["node"], e["firmware"], e["so"], e["tools"], e["ip"], e["cd"]) == ("xcp2", "efi", "Debian 13", True, ["10.0.0.7"], dict(key="3", iso=""))
    assert [(d["key"], d["file"], d["bytes"]) for d in e["disks"]] == [("xvda", "disk 0 (Local storage (xcp2))".replace(" (xcp2)", ""), 20 * 2**30), ("xvdb", "disk 1 (Shared NAS)", 20 * 2**30)]


def test_power(admin, xen, cid):
    p = path(admin, cid, xen, xen.web)
    r = pl.done(admin, cid, "vm_power_on", path=p)
    assert r["steps"][0]["order"] == f"xe vm-start uuid={p}" and pl.vm(admin, cid, "web ñ & <1>")["node"] == "xcp1"
    assert "already powered on" in pl.refused(admin, cid, "vm_power_on", path=p)
    for op, state in (("vm_suspend", "Suspended"), ("vm_power_on", "Running"), ("vm_reboot", "Running"), ("vm_reset", "Running"), ("vm_shutdown", "Halted")):
        pl.done(admin, cid, op, path=p)
        assert xen.state(xen.web) == state
    assert [x.split()[0] for x in xen.log()] == [f"VM.{o}" for o in ("start", "suspend", "resume", "clean_reboot", "hard_reboot", "clean_shutdown")]
    assert not xen.p.tasks


def test_snapshots(admin, xen, cid):
    p, before = path(admin, cid, xen, xen.db), len(xen.p.db["VDI"])
    pl.done(admin, cid, "snap_create", path=p, name="disks <only>", description="ñ & co")
    pl.done(admin, cid, "snap_create", path=p, name="with memory", memory=True)
    s = pl.look(admin, cid, p)["snapshots"]
    assert [(x["name"], x["description"], x["memory"], x["level"], x["current"]) for x in s] == [("disks <only>", "ñ & co", False, 0, False), ("with memory", "", True, 1, True)]
    assert abs(s[0]["when_text"] - time.time()) < 60
    assert "come back suspended" in " ".join(pl.done(admin, cid, "snap_revert", path=p, snapshot=s[1]["id"])["warnings"])
    assert xen.state(xen.db) == "Suspended"
    for x in s:
        pl.done(admin, cid, "snap_delete", path=p, snapshot=x["id"])
    assert len(xen.p.db["VDI"]) == before and not pl.look(admin, cid, p)["snapshots"]       # neither a disk left behind, nor one too many
    pl.done(admin, cid, "vm_power_on", path=p)


def test_what_goes_wrong(admin, xen, cid):
    p = path(admin, cid, xen, xen.web)
    xen.p.fails["start"] = ["NO_HOSTS_AVAILABLE"]
    r = pl.change(admin, cid, "vm_power_on", path=p)
    assert r["state"] == "failed" and "No machine of the pool" in r["output"]
    xen.p.fails["start"] = ["SOMETHING_NEW", "OpaqueRef:1", "detail"]
    assert pl.change(admin, cid, "vm_power_on", path=p)["output"] == "Something new. detail"
    xen.p.fails.clear()
    xen.http.cut = "Async.VM.start"
    r = pl.change(admin, cid, "vm_power_on", path=p)
    assert r["state"] == "uncertain", r
    xen.p.slow, xen.http.cut = 2, "task.get_record"
    r = pl.change(admin, cid, "vm_power_on", path=p)
    assert r["state"] == "uncertain" and "not known how it ended" in r["output"]
    time.sleep(2)
    xen.p.slow = .1
    assert xen.state(xen.web) == "Running"
    xen.p.db["VM"][xen.web]["current_operations"] = {"t": "pool_migrate"}
    assert "changing state" in pl.refused(admin, cid, "vm_shutdown", path=p)
    xen.p.db["VM"][xen.web]["current_operations"] = {}
    u = next(v["uuid"] for v in xen.p.db["VM"].values() if v["is_control_domain"])
    assert "can be managed" in pl.refused(admin, cid, "vm_shutdown", path=u)
    assert "no longer" in pl.refused(admin, cid, "vm_shutdown", path="nope")


def test_connections_that_are_closed(admin, xen, cid):
    """The server may close after each answer: each new connection is checked again."""
    xen.http.closes = True
    pl.done(admin, cid, "vm_shutdown", path=path(admin, cid, xen, xen.web))
    xen.http.closes = False


def test_never_twice(admin, xen, cid):
    """The same VM known by two servers, as with a replica or a copy: it is not started if the other one has it, nor if that is not known."""
    other = Lab("127.0.0.23")
    other.p.db["VM"][other.web]["uuid"] = path(admin, cid, xen, xen.web)
    c2 = pl.add(admin, name="Replica", secret_value=PASS, **other.at)
    p = path(admin, cid, xen, xen.web)
    a = pl.plan(admin, cid, "vm_power_on", path=p)
    pl.done(admin, c2, "vm_power_on", path=p)
    assert "already in use on Replica" in str(admin(f"changes/{a['id']}/apply", {}, wait=400))        # it is looked at again when applying
    assert "already in use on Replica" in pl.refused(admin, cid, "vm_power_on", path=p)
    pl.done(admin, c2, "vm_shutdown", path=p)
    other.s.shutdown()
    other.s.server_close()
    assert "does not respond" in pl.refused(admin, cid, "vm_power_on", path=p) and xen.state(xen.web) == "Halted"
    admin(f"connections/{c2}/remove", {})
    pl.done(admin, cid, "vm_power_on", path=p)


def test_the_rest_of_the_panel(admin, xen, cid):
    """The parts that only know ESXi and Proxmox say so, instead of treating it as one of them."""
    p = path(admin, cid, xen, xen.web)
    for r in ("config", "vm-options"):
        assert "not available on XCP-ng" in str(admin(f"connections/{cid}/{r}", wait=400))
    assert "not available" in str(admin(f"connections/{cid}/console", dict(path=p), wait=400))
    assert "not available" in str(admin(f"gateways/options?connection={cid}", wait=400))
    for op in ("vm_create", "vm_install", "vm_delete", "network_create", "switch_create", "nonsense"):
        assert "not available" in pl.refused(admin, cid, op, path=p)
    for r in ("permissions", "browse"):
        admin(f"connections/{cid}/{r}", {} if r == "browse" else None, wait=400)
    d = admin("datacenters", dict(name="DC"))["id"]
    k = admin("clusters", dict(name="K", datacenter_id=d))["id"]
    admin(f"connections/{cid}/locate", dict(cluster_id=k))
    assert admin(f"ha/{k}")["mode"] == "off"
    assert "between ESXi hosts" in str(admin(f"ha/{k}", dict(mode="confirm", wait=60), wait=409))


def test_roles(admin, panel, xen, cid):
    admin("users", dict(name="op", password="another-horse-9", role="operator"))
    c = panel.client()
    c("enter", dict(name="op", password="another-horse-9"))
    c.enroll_totp()
    assert c("connections")[0]["platform"]
    c("platforms", wait=403)
    p = path(admin, cid, xen, xen.web)
    pl.done(c, cid, "snap_create", path=p, name="by the operator")
    pl.plan(c, cid, "snap_revert", wait=403, path=p, snapshot="x")


def test_mcp(admin, panel, xen, cid):
    tm.rules(admin)
    ai = tm.access(panel, admin, "Claude")
    x = next(s for s in ai("list_servers") if s["name"] == "Pool")
    assert x["platform"] == "XCP-ng or XenServer" and x["can_do"][0] == "power_vm: on" and "create_snapshot" in x["can_do"] and len(x["machines"]) == 2
    v = next(v for v in ai("list_vms", server="Pool")["vms"] if v["name"] == "db")
    assert v["machine"] == "xcp1" and ai("get_vm", server="Pool", vm="db")["state"] == "powered_on"
    r = ai("create_snapshot", server="Pool", vm="db", name="by the assistant")
    assert r["state"] == "waiting_for_approval"
    tm.decide(admin, r["request_id"])
    assert ai.ends(r["request_id"])["state"] == "done" and "by the assistant" in str(ai("get_vm", server="Pool", vm="db"))
    assert "not available on XCP-ng" in ai.no("get_server_config", server="Pool")
    assert "not available on XCP-ng" in ai.no("get_creation_options", server="Pool")
    assert "not available on XCP-ng" in ai.no("change_network", server="Pool", operation="create_bridge", name="x")
    assert "not available on XCP-ng" in str(ai.raw("delete_vm", server="Pool", vm="db"))
