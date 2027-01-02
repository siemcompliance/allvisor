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
    assert [(n["name"], n["vlan"]) for n in i["networks"]] == [("Pool-wide ñ", 0), ("Second", 0)]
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


def test_move_and_high_availability(admin, xen, cid):
    p, n, w = path(admin, cid, xen, xen.db), "db", xen.p
    now = lambda: pl.vm(admin, cid, n)["node"]
    if now() == "xcp1":
        w.db["VM"][xen.db]["resident_on"] = w.h[1]
        admin(f"connections/{cid}/refresh_now", {})
    h, = pl.places(admin, cid, p)["move"]["hosts"]       # one of its disks is only in xcp2
    assert h["name"] == "xcp1" and not h["why"] and {s["name"] for s in h["storages"]} == {"Shared NAS", "Local storage (xcp1)"}
    assert "choose the storage" in pl.refused(admin, cid, "vm_migrate", path=p, to=h["id"])
    xen.log()
    pl.done(admin, cid, "vm_migrate", path=p, to=h["id"], storage=next(s["id"] for s in h["storages"] if s["name"] == "Shared NAS"))
    assert now() == "xcp1" and xen.log() == ["VM.migrate_send db"] and all("Shared NAS" in d["file"] for d in pl.look(admin, cid, p)["disks"])
    h, = pl.places(admin, cid, p)["move"]["hosts"]
    assert h["storages"] is None and not h["why"]
    w.fails["VM.assert_can_boot_here"] = ["HOST_NOT_ENOUGH_FREE_MEMORY", "1", "2"]
    assert "not enough free memory" in pl.places(admin, cid, p)["move"]["hosts"][0]["why"] and "not enough free memory" in pl.refused(admin, cid, "vm_migrate", path=p, to=h["id"])
    del w.fails["VM.assert_can_boot_here"]
    w.db["host"][w.h[1]]["enabled"] = False
    assert "maintenance" in pl.places(admin, cid, p)["move"]["hosts"][0]["why"]
    w.db["host"][w.h[1]]["enabled"] = True
    pl.done(admin, cid, "vm_migrate", path=p, to=h["id"])
    assert now() == "xcp2" and xen.log() == ["VM.pool_migrate db"]
    a = pl.places(admin, cid, p)["ha"]
    assert a["value"] == "" and not a["on"] and "is off in this pool" in a["note"]
    assert "no effect yet" in " ".join(pl.done(admin, cid, "vm_ha", path=p, value="restart")["warnings"]) and w.db["VM"][xen.db]["ha_restart_priority"] == "restart"
    w.fails["VM.set_ha_restart_priority"] = ["HA_OPERATION_WOULD_BREAK_FAILOVER_PLAN"]
    assert "enough free memory to guarantee" in pl.change(admin, cid, "vm_ha", path=p, value="best-effort")["output"]
    del w.fails["VM.set_ha_restart_priority"]
    pl.done(admin, cid, "vm_ha", path=p, value="")
    xen.log()


def test_create_and_change(admin, xen, cid):
    db, before = xen.p.db, {k: len(xen.p.db[k]) for k in ("VM", "VDI", "VBD")}
    o = admin(f"connections/{cid}/vm-options")
    assert [x["name"] for x in o["isos"]] == ["debian.iso"] and {x["name"] for x in o["networks"]} == {"Pool-wide ñ", "Second"} and len(o["storages"]) == 3
    what = dict(name="new ñ", so="linux", firmware="efi", cpus=3, ram_mb=512, disk_gb=10, storage_name="Local storage (xcp2)", network="Second", iso=o["isos"][0]["id"])
    r = pl.done(admin, cid, "vm_create", **what)
    p = pl.vm(admin, cid, "new ñ")["path"]
    e = pl.look(admin, cid, p)
    assert (e["state"], e["cpus"], e["ram_mb"], e["firmware"], e["cd"]["iso"]) == ("powered_off", 3, 512, "efi", "debian.iso") and [(d["key"], d["bytes"] // 2**30) for d in e["disks"]] == [("xvda", 10)] and [(n["key"], n["network"]) for n in e["nics"]] == [("eth0", "Second")]
    v = next(v for v in db["VM"].values() if v["uuid"] == p)
    assert v["HVM_boot_params"] == {"order": "cdn", "firmware": "uefi"} and v["platform"]["device-model"] == "qemu-upstream-uefi" and v["platform"]["viridian"] == "true"
    pl.done(admin, cid, "vm_create", **{**what, "name": "w11", "so": "win11", "network": "", "iso": ""})
    assert len(db["VTPM"]) == 1
    pl.done(admin, cid, "vm_delete", path=pl.vm(admin, cid, "w11")["path"])
    mid = {k: len(db[k]) for k in before}
    for m in ("VIF.create", "provision", "VTPM.create"):       # nothing is left halfway
        xen.p.fails[m] = ["BAD_THING"]
        r = pl.change(admin, cid, "vm_create", **{**what, "name": "half", "so": "win11"})
        assert r["state"] == "failed" and mid == {k: len(db[k]) for k in before}, r
        xen.p.fails.clear()
    pl.done(admin, cid, "vm_edit", path=p, name="new2", cpus=1, ram_mb=2048)
    e = pl.look(admin, cid, p)
    assert (e["name"], e["cpus"], e["ram_mb"]) == ("new2", 1, 2048)
    pl.done(admin, cid, "disk_expand", path=p, key="xvda", disk_gb=20)
    pl.done(admin, cid, "disk_add", path=p, disk_gb=5, storage_name="Shared NAS")
    pl.done(admin, cid, "nic_add", path=p, network="Second")
    pl.done(admin, cid, "nic_network", path=p, key="eth0", network="Pool-wide ñ")
    pl.done(admin, cid, "cd_set", path=p, iso="")
    pl.done(admin, cid, "cd_set", path=p, iso=o["isos"][0]["id"])
    e = pl.look(admin, cid, p)
    assert [(d["key"], d["bytes"] // 2**30) for d in e["disks"]] == [("xvda", 20), ("xvdb", 5)] and [(n["key"], n["network"]) for n in e["nics"]] == [("eth0", "Pool-wide ñ"), ("eth1", "Second")] and e["cd"]["iso"] == "debian.iso"
    pl.done(admin, cid, "vm_power_on", path=p)
    pl.done(admin, cid, "disk_add", path=p, disk_gb=1, storage_name="Shared NAS")
    pl.done(admin, cid, "nic_add", path=p, network="Second")
    for op, more in (("vm_edit", dict(name="z", cpus=1, ram_mb=512)), ("disk_expand", dict(key="xvda", disk_gb=90)), ("vm_delete", {})):
        assert "Shut down" in pl.refused(admin, cid, op, path=p, **more)
    pl.done(admin, cid, "vm_power_off", path=p)
    r = pl.done(admin, cid, "disk_remove", path=p, key="xvdb")
    assert "stays in its storage" in " ".join(r["warnings"])
    pl.done(admin, cid, "nic_remove", path=p, key="eth1")
    pl.done(admin, cid, "snap_create", path=p, name="s")
    v["blocked_operations"]["destroy"] = ""
    assert "protected" in pl.refused(admin, cid, "vm_delete", path=p)
    v["blocked_operations"].clear()
    pl.done(admin, cid, "vm_delete", path=p)
    assert {k: len(db[k]) for k in before} == {**before, "VDI": before["VDI"] + 1}         # only the disk that was taken out
    assert [x["name_label"] for x in db["VDI"].values()].count("debian.iso") == 1
    xen.p.log.clear()


def test_networks(admin, xen, cid):
    pl.lan(admin, cid, "Only between", name="inside", kept="Pool-wide ñ")
    assert "needs a VLAN" in pl.refused(admin, cid, "net_create", name="x", on=next(x["id"] for x in admin(f"connections/{cid}/networks")["on"] if x["id"] != "only"))
    pl.lan(admin, cid, "The NIC of Pool-wide", name="vlan 30", vlan=30, kept="Pool-wide ñ")
    xen.p.fails["create_VLAN_from_PIF"] = ["PIF_VLAN_EXISTS", "x"]
    r = pl.change(admin, cid, "net_create", name="half", on=next(x["id"] for x in admin(f"connections/{cid}/networks")["on"] if x["id"] != "only"), vlan=5)
    xen.p.fails.clear()
    assert r["state"] == "failed" and "half" not in pl.networks(admin, cid)


def test_what_goes_wrong(admin, xen, cid):
    p = path(admin, cid, xen, xen.web)
    xen.p.fails["start"] = ["NO_HOSTS_AVAILABLE"]
    r = pl.change(admin, cid, "vm_power_on", path=p)
    assert r["state"] == "failed" and "No machine of the pool" in r["output"]
    xen.p.fails["VM.assert_can_boot_here"] = ["VM_HVM_REQUIRED", "OpaqueRef:1"]
    r = pl.change(admin, cid, "vm_power_on", path=p)
    assert r["state"] == "failed" and "xcp1: The hardware virtualization of its processor is off" in r["output"], r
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
    assert "not available on XCP-ng" in str(admin(f"connections/{cid}/config", wait=400))
    assert "not available" in str(admin(f"connections/{cid}/console", dict(path=p), wait=400))
    assert "not available" in str(admin(f"gateways/options?connection={cid}", wait=400))
    for op in ("vm_install", "network_create", "switch_create", "nonsense"):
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
    assert v["machine"] in ("xcp1", "xcp2") and ai("get_vm", server="Pool", vm="db")["state"] == "powered_on"
    r = ai("create_snapshot", server="Pool", vm="db", name="by the assistant")
    assert r["state"] == "waiting_for_approval"
    tm.decide(admin, r["request_id"])
    assert ai.ends(r["request_id"])["state"] == "done" and "by the assistant" in str(ai("get_vm", server="Pool", vm="db"))
    assert "not available on XCP-ng" in ai.no("get_server_config", server="Pool")
    assert ai("get_creation_options", server="Pool")["storages"] and "create_vm" in x["can_do"]
    r = ai("create_vm", server="Pool", name="by-ai", system="linux", cpus=1, memory_mb=512, storage="Shared NAS", disk_gb=1)
    tm.decide(admin, r["request_id"])
    assert ai.ends(r["request_id"])["state"] == "done"
    n = ai("get_vm_networks", server="Pool")
    assert "create_vm_network" in x["can_do"] and n["goes_on"][-1]["id"] == "only" and next(y for y in n["networks"] if y["name"] == "Pool-wide ñ")["cannot_be_deleted"]
    r = ai("create_vm_network", server="Pool", name="ai lan", goes_on=n["goes_on"][0]["name"], vlan=77)
    tm.decide(admin, r["request_id"])
    assert ai.ends(r["request_id"])["state"] == "done"
    r = ai("delete_vm_network", server="Pool", name="ai lan")
    tm.decide(admin, r["request_id"])
    assert ai.ends(r["request_id"])["state"] == "done" and "no network with that name" in ai.no("delete_vm_network", server="Pool", name="gone") and "has to be one of" in ai.no("create_vm_network", server="Pool", name="z", goes_on="z")
    assert "not available on XCP-ng" in ai.no("change_network", server="Pool", operation="create_bridge", name="x")
    w = ai("get_vm_places", server="Pool", vm="db")
    assert {"move_vm", "set_vm_high_availability"} <= set(x["can_do"]) and len(w["can_move_to"]) == 1 and w["if_its_server_fails"]["now"] == ""
    t = w["can_move_to"][0]
    r = ai("move_vm", server="Pool", vm="db", to=t["name"], **({"storage": t["storages"][0]["name"]} if t.get("storages") else {}))
    tm.decide(admin, r["request_id"])
    assert ai.ends(r["request_id"])["state"] == "done" and ai("get_vm", server="Pool", vm="db")["node"] == t["name"] and "It can go to" in ai.no("move_vm", server="Pool", vm="db", to="z")
    r = ai("set_vm_high_availability", server="Pool", vm="db", value="restart")
    tm.decide(admin, r["request_id"])
    assert ai.ends(r["request_id"])["state"] == "done"
    assert "Shut down" in str(ai.raw("delete_vm", server="Pool", vm="db"))
