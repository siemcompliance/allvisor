"""Nutanix, oVirt and KubeVirt against simulated APIs, over real HTTPS. What it cannot prove is said in docs/testing.md."""
import sys
import time

import pytest

import platforms as pl
import test_prepare as tp
from app import proxmox
from app.platforms import kubevirt, nutanix, ovirt

sys.path.insert(0, tp.LAB)
import rest as lab  # noqa: E402

PASS, TOKEN = "Pä.ss'\"$x`&<9 %z", "eyJhbGciOi." + "x" * 1200 + ".sig-_"
MAKE = dict(nutanix=(lab.Prism, ("admin", PASS), "127.0.0.41"), ovirt=(lab.Engine, ("admin@internal", PASS), "127.0.0.42"), kubevirt=(lab.Cluster, (TOKEN,), "127.0.0.43"))


class Lab:
    def __init__(self, type_):
        cls, who, ip = MAKE[type_]
        self.w, self.type = cls(*who), type_
        self.http = type("H", (lab.Rest,), dict(w=self.w))
        self.s = tp.serve_up(self.http, ip)
        self.at, self.secret = dict(type=type_, address=ip, port=self.s.server_address[1], user=who[0] if len(who) > 1 else "*"), who[-1]
        new = lambda n, on: self.w.vm("prod", n, on) if type_ == "kubevirt" else self.w.vm(n, on) if type_ == "nutanix" else self.w.vm(n, "up" if on else "down")
        self.web, self.db = new("web", False), new("db", True)

    def state(self, i):
        v = self.w.vms[i]
        return {"ON": "on", "OFF": "off", "up": "on", "down": "off", "suspended": "paused", "Running": "on", "Stopped": "off", "Paused": "paused"}[v.get("powerState") or v["status"] if self.type != "kubevirt" else v["status"]["printableStatus"]]

    def orders(self):
        r, self.w.log[:] = [x for x in self.w.log if not x.startswith("GET")], []
        return r


@pytest.fixture(scope="module", params=list(MAKE))
def x(request, admin):
    x = Lab(request.param)
    assert "rejected the" in pl.add(admin, wait=502, name=x.type, secret_value="bad", **x.at)
    x.cid = pl.add(admin, name=x.type, secret_value=x.secret, **x.at)
    x.orders()
    yield x
    admin(f"connections/{x.cid}/remove", {})
    x.s.shutdown()


def path(admin, x, n="web"):
    return pl.vm(admin, x.cid, n)["path"]


def test_inventory(admin, panel, x):
    c = pl.server(admin, x.cid)
    i = c["inventory"]
    assert c["error"] is None and c["nodes"] and not panel.stored(x.secret)
    assert i["version"] == dict(nutanix="Prism Central pc.2024.3", ovirt="oVirt Engine 4.5.6-1.el9", kubevirt="KubeVirt v1.8.1 on OpenShift")[x.type]
    assert [(m["name"], m["cores_per_socket"], m["ram_mb"] // 1024, m["is_powered_on"]) for m in i["machines"]] == dict(nutanix=[("ahv1", 64, 256, True), ("ahv2", 64, 256, True)], ovirt=[("ovirt1", 32, 128, True), ("ovirt2", 32, 128, True)], kubevirt=[("node1", 32, 128, True), ("node2", 32, 128, True), ("node3", 32, 128, True)])[x.type]
    assert [(d["name"], d["free_space"] // lab.GB, d["total"] // lab.GB) for d in i["datastores"]] == dict(nutanix=[("default", 600, 1000)], ovirt=[("data1", 600, 1000)], kubevirt=[("ceph-block", 0, 0)])[x.type]
    net = dict(nutanix=["VLAN 20"], ovirt=["ovirtmgmt ñ"], kubevirt=["Pod network", "prod/vlan20"])[x.type]
    a, b = pl.vm(admin, x.cid, "web"), pl.vm(admin, x.cid, "db")
    assert (a["state"], a["node"], a["cpus"], a["ram_mb"], a["disks"], a["networks"], a["ds"]) == ("powered_off", None, 4, 4096, 1, net, i["datastores"][0]["name"])
    assert (b["state"], b["node"]) == ("powered_on", i["machines"][0]["name"])
    e, f = pl.look(admin, x.cid, a["path"]), pl.look(admin, x.cid, b["path"])
    assert (e["firmware"], e["cpus"], e["ram_mb"], e["tools"], e["ip"], e["disks"][0]["bytes"], e["nics"][-1]["network"]) == ("efi", 4, 4096, x.type == "nutanix", ["10.0.0.9"] if x.type == "nutanix" else [], 20 * lab.GB, net[-1])
    assert f["tools"] and f["node"] == b["node"] and "Debian" in f["so"] and f["ip"] == [dict(nutanix="10.0.0.9", ovirt="10.0.0.8", kubevirt="10.244.0.5")[x.type]]
    assert "_shared" not in str(e) and not x.orders()


def test_power(admin, x):
    p = path(admin, x)
    ops = [("vm_power_on", "on"), ("vm_suspend", "paused"), ("vm_power_on", "on"), ("vm_reboot", "on"), ("vm_reset", "on"), ("vm_shutdown", "off"), ("vm_power_on", "on"), ("vm_power_off", "off")]
    for op, state in ops if x.type != "nutanix" else ops[:1] + ops[3:]:
        pl.done(admin, x.cid, op, path=p)
        assert x.state(x.web) == state
    assert [y.rpartition("/")[2] for y in x.orders()] == dict(nutanix=["power-on", "reboot", "reset", "shutdown", "power-on", "power-off"], ovirt=["start", "suspend", "start", "reboot", "reset", "shutdown", "start", "stop"], kubevirt=["start", "pause", "unpause", "restart", "reset", "stop", "start", "stop"])[x.type]
    assert "already powered off" in pl.refused(admin, x.cid, "vm_power_off", path=p)
    assert "no longer on the server" in pl.refused(admin, x.cid, "vm_power_on", path="prod/none" if x.type == "kubevirt" else lab.U())
    assert "no longer on the server" in pl.refused(admin, x.cid, "vm_power_on", path="../../hosts")
    if x.type == "nutanix":
        assert "not available on Nutanix AHV" in pl.refused(admin, x.cid, "vm_suspend", path=path(admin, x, "db"))


def test_move_and_high_availability(admin, x, monkeypatch):
    p, q = path(admin, x), path(admin, x, "db")
    assert "while it is running" in pl.places(admin, x.cid, p)["move"]["why"] and "while it is running" in pl.refused(admin, x.cid, "vm_migrate", path=p, to="z")
    o = pl.places(admin, x.cid, q)
    first, there = pl.vm(admin, x.cid, "db")["node"], dict(nutanix="ahv2", ovirt="ovirt2", kubevirt="node3")[x.type]
    h = {y["name"]: y for y in o["move"]["hosts"]}
    assert there in h and first not in h and "node2" not in h and all(y["storages"] is None and not y["why"] for y in h.values())
    assert "Choose from the list" in pl.refused(admin, x.cid, "vm_migrate", path=q, to="z")
    m = dict(ovirt=ovirt, kubevirt=kubevirt).get(x.type)
    monkeypatch.setattr(ovirt, "SETTLE", 1)
    monkeypatch.setattr(kubevirt, "WAIT", 1)

    def perform(to):       # here, and not in the panel, not to wait so long
        c = dict(x.at, demo=0, fingerprint=proxmox.read_fingerprint(x.at["address"], x.at["port"]))
        e = m.read(c, x.secret, q)
        m.place_perform(c, x.secret, dict(m.move_order(c, e, dict(id=to), None, "")[1], place="vm_migrate"), 30, [])
    if m:
        x.w.fails["migrate"] = "no room there"
        with pytest.raises(proxmox.ConnectionFailure, match="keeps running where it was"):
            perform(h[there]["id"])
        admin(f"connections/{x.cid}/refresh_now", {})
        assert pl.vm(admin, x.cid, "db")["node"] == first
    r = pl.done(admin, x.cid, "vm_migrate", path=q, to=h[there]["id"])
    assert "keeps running while it moves" in " ".join(r["warnings"]) and pl.vm(admin, x.cid, "db")["node"] == there and pl.look(admin, x.cid, q)["state"] == "powered_on"
    if x.type == "kubevirt":
        x.w.run[q]["status"]["nodeName"] = first
        x.w.old = True
        assert "does not let the node be chosen" in pl.change(admin, x.cid, "vm_migrate", path=q, to="node3")["output"]
        x.w.old = False
        x.w.fails["migrate"] = "pending"       # nobody has room for it: it is withdrawn
        with pytest.raises(proxmox.ConnectionFailure, match="did not find a node"):
            perform("any")
        assert not x.w.moving
        x.w.run[q]["status"]["conditions"].append(dict(type="LiveMigratable", status="False", message="the volume is not shared"))
        assert "the volume is not shared" in pl.places(admin, x.cid, q)["move"]["why"]
    if x.type == "ovirt":
        assert o["ha"]["value"] == "" and "already like that" in pl.refused(admin, x.cid, "vm_ha", path=q, value="") and "Choose from the list" in pl.refused(admin, x.cid, "vm_ha", path=q, value="z")
        pl.done(admin, x.cid, "vm_ha", path=q, value="100")
        assert pl.places(admin, x.cid, q)["ha"]["value"] == "100" and x.w.vms[q]["high_availability"] == dict(enabled=True, priority=100)
        pl.done(admin, x.cid, "vm_ha", path=q, value="")
        assert not x.w.vms[q]["high_availability"]["enabled"]
        x.w.vms[q]["placement_policy"] = dict(affinity="pinned")
        assert "pinned" in pl.places(admin, x.cid, q)["move"]["why"]
        x.w.vms[q].update(placement_policy={}, host=dict(id=x.w.host["id"]))
    else:
        assert o["ha"] is None and "not available" in pl.refused(admin, x.cid, "vm_ha", path=q, value="z")
    if x.type == "nutanix":
        x.w.vms[q]["host"] = dict(extId=x.w.host[0]["extId"])
    x.orders()


def test_snapshots(admin, x):
    p, q = path(admin, x), path(admin, x, "db")
    r = pl.done(admin, x.cid, "snap_create", path=q, name="one", description="lost", memory=True)
    assert "do not have a description" in " ".join(r["warnings"])
    s, = pl.look(admin, x.cid, q)["snapshots"]
    assert s["name"] == "one" and s["memory"] == (x.type == "ovirt") and abs(s["when_text"] - time.time()) < 60
    assert "powered off" in pl.refused(admin, x.cid, "snap_revert", path=q, snapshot=s["id"]) and "already a snapshot" in pl.refused(admin, x.cid, "snap_create", path=q, name="one")
    for n in ("a", "b"):
        time.sleep(1.1)       # their dates only have seconds
        pl.done(admin, x.cid, "snap_create", path=p, name=n)
    a, b = pl.look(admin, x.cid, p)["snapshots"]
    r = pl.done(admin, x.cid, "snap_revert", path=p, snapshot=a["id"])
    left = [y["name"] for y in pl.look(admin, x.cid, p)["snapshots"]]
    assert left == (["a"] if x.type == "ovirt" else ["a", "b"]) and ("also deletes the snapshot" in str(r["warnings"])) == (x.type == "ovirt") and x.state(x.web) == "off"
    pl.done(admin, x.cid, "snap_delete", path=p, snapshot=a["id"])
    assert "a" not in [y["name"] for y in pl.look(admin, x.cid, p)["snapshots"]]
    assert "no longer exists" in pl.refused(admin, x.cid, "snap_revert", path=p, snapshot=a["id"])
    assert [y["name"] for y in pl.look(admin, x.cid, q)["snapshots"]] == ["one"]


def test_create_and_change(admin, x):
    k = x.type
    o = admin(f"connections/{x.cid}/vm-options")
    node = dict(nutanix="C1", ovirt="Default", kubevirt="prod")[k]
    assert (o["node"], o["node_label"]) == (node, "Namespace" if k == "kubevirt" else "Cluster") and len(o["isos"]) == 1 and o["threads"] == 32 * (2 if k == "nutanix" else 1)
    a, b = dict(nutanix=("Storage", "VLAN 20"), ovirt=("storage", "ovirtmgmt ñ"), kubevirt=("Pod network",) * 2)[k]
    ds, iso, odd = o["storages"][0]["name"], o["isos"][0]["id"], "new-1" if k == "kubevirt" else "new.1"
    what = dict(name=odd, node=node, so="linux", firmware="efi", cpus=2, ram_mb=1024, disk_gb=10, storage_name=ds, network=a, iso=iso)
    assert "not available" in pl.refused(admin, x.cid, "vm_create", **{**what, "node": "nope"}) and "name" in pl.refused(admin, x.cid, "vm_create", **{**what, "name": " "}) and "already a VM" in pl.refused(admin, x.cid, "vm_create", **{**what, "name": "web"})
    pl.done(admin, x.cid, "vm_create", **what)
    p = path(admin, x, odd)
    look = lambda: pl.look(admin, x.cid, p)
    sizes = lambda e: [y["bytes"] // lab.GB for y in e["disks"]]
    e = look()
    assert (e["state"], e["cpus"], e["ram_mb"], e["firmware"], sizes(e), [y["network"] for y in e["nics"]]) == ("powered_off", 2, 1024, "efi", [10], [a]) and e["cd"]["iso"]
    if k != "kubevirt":
        pl.done(admin, x.cid, "vm_edit", path=p, name="new2", cpus=4, ram_mb=2048)
        pl.done(admin, x.cid, "nic_add", path=p, network=b)
        assert [y["network"] for y in look()["nics"]] == [a, b]
        pl.done(admin, x.cid, "nic_network", path=p, key=e["nics"][0]["key"], network=b)
    else:
        assert "cannot be changed" in pl.refused(admin, x.cid, "vm_edit", path=p, name="new2", cpus=4, ram_mb=2048) and "only have one" in pl.refused(admin, x.cid, "nic_add", path=p, network=b)
        pl.done(admin, x.cid, "vm_edit", path=p, name=odd, cpus=4, ram_mb=2048)
        pl.done(admin, x.cid, "nic_remove", path=p, key=e["nics"][0]["key"])
        for _ in "ab":
            assert x.w.vms[p]["spec"]["template"]["spec"]["domain"]["devices"]["autoattachPodInterface"] is False
            pl.done(admin, x.cid, "nic_add", path=p, network=b)
            pl.done(admin, x.cid, "nic_remove", path=p, key="nic0")
        pl.done(admin, x.cid, "nic_add", path=p, network=b)
    pl.done(admin, x.cid, "disk_expand", path=p, key=e["disks"][0]["key"], disk_gb=20)
    pl.done(admin, x.cid, "disk_add", path=p, disk_gb=5, storage_name=ds)
    pl.done(admin, x.cid, "cd_set", path=p, iso="")
    e = look()
    assert (e["cpus"], e["ram_mb"], sizes(e), {y["network"] for y in e["nics"]}) == (4, 2048, [20, 5], {b}) and not (e["cd"] and e["cd"]["iso"])
    pl.done(admin, x.cid, "cd_set", path=p, iso=iso)
    pl.done(admin, x.cid, "vm_power_on", path=p)
    assert "Shut down" in pl.refused(admin, x.cid, "vm_edit", path=p, name="z", cpus=1, ram_mb=512) and "Shut down" in pl.refused(admin, x.cid, "vm_delete", path=p)
    live = pl.server(admin, x.cid)["live"]
    pl.done(admin, x.cid, "disk_expand", path=p, key=e["disks"][0]["key"], disk_gb=21) if "disk_expand" in live else pl.refused(admin, x.cid, "disk_expand", path=p, key=e["disks"][0]["key"], disk_gb=21)
    if "cd_set" in live:
        pl.done(admin, x.cid, "cd_set", path=p, iso="")
        pl.done(admin, x.cid, "cd_set", path=p, iso=iso)
        pl.done(admin, x.cid, "disk_add", path=p, disk_gb=1, storage_name=ds)
    pl.done(admin, x.cid, "vm_power_off", path=p)
    e = look()
    r = pl.done(admin, x.cid, "disk_remove", path=p, key=e["disks"][1]["key"], **({"confirm": e["name"]} if k == "nutanix" else {}))
    assert ("deletes it with all its data" if k == "nutanix" else "The data is not deleted") in " ".join(r["warnings"])
    pl.done(admin, x.cid, "nic_remove", path=p, key=e["nics"][-1]["key"])
    f = look()
    assert len(f["disks"]) == len(e["disks"]) - 1 and len(f["nics"]) == len(e["nics"]) - 1
    if k == "ovirt":       # nothing is left halfway
        x.w.fails["nics"] = "MAC pool is empty"
        r = pl.change(admin, x.cid, "vm_create", **{**what, "name": "half"})
        assert r["state"] == "failed" and "MAC pool" in r["output"] and "half" not in [v["name"] for v in x.w.vms.values()]
    if k == "kubevirt":
        left = lambda: {c["metadata"]["name"] for c in x.w.pvc}
        assert f"{odd}-disk1" in left()
        pl.done(admin, x.cid, "disk_add", path=p, disk_gb=1, storage_name=ds)       # with the old one still there
        assert f"{odd}-disk1-2" in left()
        for x.w.cdi in (False, True):
            x.w.fails["virtualmachines"] = "admission webhook denied the request"
            r = pl.change(admin, x.cid, "vm_create", **{**what, "name": "half"})
            assert r["state"] == "failed" and "webhook denied" in r["output"] and "half-disk0" not in left() and not x.w.data
        pl.done(admin, x.cid, "vm_create", **{**what, "name": "two", "so": "win11"})
        assert "two-disk0" in left() and "two-disk0" in str(x.w.data)
        x.w.vms["prod/web"]["spec"]["template"]["spec"]["volumes"][1] = dict(name="ci", persistentVolumeClaim=dict(claimName="two-disk0"))       # shared
        r = pl.done(admin, x.cid, "vm_delete", path="prod/two")
        assert "also used by other VMs" in str(r["warnings"]) and "two-disk0" in left()
        x.w.vms["prod/web"]["spec"]["template"]["spec"]["volumes"][1] = dict(name="ci", cloudInitNoCloud={})
        x.w.cdi = False
    pl.done(admin, x.cid, "vm_delete", path=p)
    assert e["name"] not in [y["name"] for y in pl.server(admin, x.cid)["inventory"]["vms"]] and (k != "kubevirt" or f"{odd}-disk0" not in left() and "debian-iso" in left())


def test_networks(admin, x):
    if x.type == "nutanix":
        pl.lan(admin, x.cid, "C1", vlan=30, busy="VLAN 20")
    elif x.type == "ovirt":
        assert "needs a VLAN" in pl.refused(admin, x.cid, "net_create", name="lan30", on=x.w.net["id"])
        pl.lan(admin, x.cid, "The same NICs as ovirtmgmt", name="lan30", vlan=30, kept="ovirtmgmt ñ")
        x.w.fails["setup"] = "Bridge name already exists"
        r = pl.change(admin, x.cid, "net_create", name="half", on=x.w.net["id"], vlan=5)
        assert r["state"] == "failed" and "Bridge name" in r["output"] and "half" not in [n["name"] for n in x.w.nets]
    else:
        assert "Multus" in str(admin(f"connections/{x.cid}/networks", wait=400))
        x.w.nads = [dict(metadata=dict(name="vlan20", namespace="prod"), spec=dict(config='{"plugins": [{"type": "bridge", "bridge": "br1", "vlan": 20}]}')), dict(metadata=dict(name="odd", namespace="prod"), spec=dict(config="[1"))]
        o = admin(f"connections/{x.cid}/networks")
        assert o["extra"]["known"] == ["br1"] and [(n["name"], n["vlan"]) for n in o["networks"]] == [("prod/odd", 0), ("prod/vlan20", 20)]
        assert "Enter the name of a Linux bridge" in pl.refused(admin, x.cid, "net_create", name="made", on="prod", extra="a b")
        pl.lan(admin, x.cid, "The namespace prod", vlan=30, extra="br1", busy="prod/vlan20")
        x.w.nads = None


def test_goes_wrong(admin, x):
    p = path(admin, x)
    x.w.cut = True
    r = pl.change(admin, x.cid, "vm_power_on", path=p)
    assert r["state"] == "uncertain" and "was cut" in r["output"]
    time.sleep(.6)
    pl.done(admin, x.cid, "vm_power_off", path=p)
    x.orders()
    name = dict(nutanix="recovery-points", ovirt="snapshot", kubevirt="virtualmachinesnapshots")[x.type]
    x.w.fails[name] = "No space left"
    r = pl.change(admin, x.cid, "snap_create", path=p, name="full")
    assert r["state"] == "failed" and ("No space left" in r["output"] or x.type == "ovirt") and len(x.orders()) == 1


@pytest.mark.parametrize("type_,m", [("nutanix", nutanix), ("ovirt", ovirt)])
def test_does_not_listen(type_, m, monkeypatch):
    cls, who, ip = MAKE[type_]
    w = cls(*who)
    i = w.vm("deaf", True if type_ == "nutanix" else "up")
    w.deaf.add(i)
    s = tp.serve_up(type("H", (lab.Rest,), dict(w=w)), ip)
    c = dict(address=ip, port=s.server_address[1], user=who[0])
    c["fingerprint"] = proxmox.read_fingerprint(ip, c["port"])
    monkeypatch.setattr(m, "SHUTDOWN", 2)
    with pytest.raises(m.ConnectionFailure, match="still on"):
        m.perform(c, PASS, dict(do="shutdown", vm=i), 60)
    s.shutdown()


def test_nutanix_details(admin, x):
    if x.type != "nutanix":
        pytest.skip("only Nutanix")
    p = path(admin, x)
    s = x.w.point("nightly", x.web, x.db)
    assert "also keeps other VMs" in pl.refused(admin, x.cid, "snap_delete", path=p, snapshot=s)
    x.w.no_filter = True
    assert "nightly" in [y["name"] for y in pl.look(admin, x.cid, p)["snapshots"]]
    for k in range(230):
        x.w.vm(f"many{k}")
    pl.done(admin, x.cid, "vm_power_on", path=p)
    assert len(pl.server(admin, x.cid)["inventory"]["vms"]) == 232
    plan = pl.plan(admin, x.cid, "vm_reset", path=p)       # someone deletes it before it is applied
    v = x.w.vms.pop(x.web)
    assert "no longer on the server" in str(admin(f"changes/{plan['id']}/apply", {}, wait=400))
    x.w.vms[x.web] = v


def test_ovirt_details(admin, x):
    if x.type != "ovirt":
        pytest.skip("only oVirt")
    e = x.w.vm("HostedEngine", "up", origin="managed_hosted_engine")
    p = path(admin, x)
    pl.done(admin, x.cid, "vm_power_on", path=p)       # reads the list again
    assert "is the engine itself" in pl.refused(admin, x.cid, "vm_power_off", path=e)
    pl.done(admin, x.cid, "snap_create", path=p, name="m", memory=True)
    s = pl.look(admin, x.cid, p)["snapshots"][-1]
    pl.done(admin, x.cid, "vm_power_off", path=p)
    r = pl.done(admin, x.cid, "snap_revert", path=p, snapshot=s["id"])
    assert "goes on from that moment" in str(r["warnings"]) and x.state(x.web) == "paused"
    assert pl.done(admin, x.cid, "vm_power_on", path=p)["title"].startswith("Resume")
    x.w.vms[x.web]["status"] = "image_locked"
    assert "doing something else" in str(pl.plan(admin, x.cid, "snap_create", wait=400, path=p, name="z"))
    x.w.vms[x.web]["status"] = "down"


def test_kubevirt_details(admin, x):
    if x.type != "kubevirt":
        pytest.skip("only KubeVirt")
    p = path(admin, x)
    x.w.fails["start"] = "0/2 nodes are available: Insufficient memory."
    r = pl.change(admin, x.cid, "vm_power_on", path=p)
    assert r["state"] == "failed" and "Insufficient memory" in r["output"] and "cut its power" in r["output"]
    assert "Insufficient memory" in pl.look(admin, x.cid, p)["locked"]
    pl.done(admin, x.cid, "vm_power_off", path=p)       # so that it does not start on its own later
    x.w.vms[p]["spec"]["instancetype"] = dict(name="u1.large")
    e = pl.look(admin, x.cid, p)
    assert (e["cpus"], e["ram_mb"]) == (8, 16384)
    del x.w.vms[p]["spec"]["instancetype"]
    x.w.old = True       # without a reset of its own
    x.orders()
    pl.done(admin, x.cid, "vm_reset", path=path(admin, x, "db"))
    assert x.orders()[0].endswith("/restart")
    x.w.vms[p]["status"]["volumeSnapshotStatuses"] = [dict(name="root", enabled=False), dict(name="ci", enabled=False)]       # the real one says it of every volume that is not a claim
    assert "cannot take snapshots: root" in pl.refused(admin, x.cid, "snap_create", path=p, name="n")
    del x.w.vms[p]["status"]["volumeSnapshotStatuses"]
    assert "lowercase" in pl.refused(admin, x.cid, "snap_create", path=p, name="No valid")
    x.w.denied.add("/stop$")
    r = pl.change(admin, x.cid, "vm_power_off", path=path(admin, x, "db"))
    assert r["state"] == "failed" and "has no permission" in r["output"]
    x.w.denied.clear()
    x.w.vm("other", "far")
    conn = dict(x.at, user="prod", demo=0, fingerprint=pl.server(admin, x.cid)["fingerprint"])
    x.w.denied |= {"/nodes$", "/storageclasses$"}       # an account limited to its namespace
    i = kubevirt.inventory(conn, TOKEN)
    assert {v["name"] for v in i["vms"]} == {"web", "db"} and i["machines"] == [] == i["datastores"]
    x.w.denied.clear()
    assert {v["name"] for v in kubevirt.inventory(dict(conn, user="*"), TOKEN)["vms"]} == {"web", "db", "far"}


def test_amounts():
    assert [kubevirt._amount(a) for a in ("4Gi", "500M", "1500m", "2", "1e3", "", None, "x")] == [4 * 2**30, 500 * 10**6, 1, 2, 1000, 0, 0, 0]
