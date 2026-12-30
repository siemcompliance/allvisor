"""Networks and storage on the simulated servers: plans, rollbacks and what it refuses to do."""
import json
import os
import time

import pytest


@pytest.fixture(scope="module", autouse=True)
def active(admin):
    admin("demo", dict(active=True))


@pytest.fixture(scope="module")
def ids(admin, active):
    return {c["name"]: c["id"] for c in admin("connections")}


def cfg(admin, i):
    return admin(f"connections/{i}/config")


def no(admin, i, op, wait=400, **d):
    return admin(f"connections/{i}/changes", dict(op=op, data=d), wait=wait)["error"]


def wait_for(admin, k, limit=100):
    finish = time.time() + limit
    while time.time() < finish:
        c = admin("changes/" + k)
        if c["state"] not in ("prepared", "applying"):
            return c
        time.sleep(.3)
    raise AssertionError(c)


def perform(admin, i, op, want="done", **d):
    c = admin(f"connections/{i}/changes", dict(op=op, data=d))
    assert c["state"] == "prepared" and c["steps"]
    admin(f"changes/{c['id']}/apply", dict(confirmation=(c["confirm"] or {}).get("text")))
    r = wait_for(admin, c["id"])
    assert r["state"] == want, r
    return r


def _of(l, n):
    return next(x for x in l if x["name"] == n)


def test_read(admin, ids):
    e = cfg(admin, ids["esxi-demo-1"])
    assert e["enters_by"] == "10.0.10.11" and _of(e["vmk"], "vmk0")["management"] and _of(e["switches"], "vSwitch0")["management"]
    assert not _of(e["switches"], "vSwitch1")["management"] and _of(e["groups"], "Production")["vlan"] == 20
    assert {d["usage"] for d in e["disks"]} == {"boot", "datastore", "free_space"} and not e["iscsi"]["is_active"]
    assert _of(e["datastores"], "demo-local")["disks"]


def test_network(admin, ids, panel):
    i = ids["esxi-demo-1"]
    assert "at least one active NIC" in no(admin, i, "switch_edit", name="vSwitch0", actives=["vmnic3"])
    r = perform(admin, i, "switch_create", name="vSwitch2", mtu=9000, actives=["vmnic1"], standby=["vmnic3"], teaming="mac")
    assert any("uplink add -v vSwitch2 -u vmnic1" in p["order"] for p in r["steps"])
    s = _of(cfg(admin, i)["switches"], "vSwitch2")
    assert (s["mtu"], s["actives"], s["standby"], s["teaming"]) == (9000, ["vmnic1"], ["vmnic3"], "mac")
    perform(admin, i, "portgroup_create", name="VM network 30", switch="vSwitch2", vlan=30)
    perform(admin, i, "vmk_create", group="iSCSI A", switch="vSwitch2", vlan=0, ip="10.0.30.11", netmask="255.255.255.0", mtu=9000, services=["VMotion"])
    v = _of(cfg(admin, i)["vmk"], "vmk1")
    assert (v["ip"], v["mtu"], v["group"], v["labels"], v["management"]) == ("10.0.30.11", 9000, "iSCSI A", ["VMotion"], False)
    perform(admin, i, "vmk_edit", name="vmk1", ip="10.0.30.12", netmask="255.255.255.0", mtu=1500)
    assert _of(cfg(admin, i)["vmk"], "vmk1")["ip"] == "10.0.30.12"
    inv = next(c for c in admin("connections") if c["id"] == i)["inventory"]
    assert "VM network 30" in [r["name"] for r in inv["networks"]]       # the inventory is brought up to date by itself
    perform(admin, i, "nic_edit", name="vmnic2", speed="10000")
    assert not _of(cfg(admin, i)["nics"], "vmnic2")["auto"]
    # what it refuses to do
    assert "management" in no(admin, i, "vmk_delete", name="vmk0")
    assert "management" in no(admin, i, "vmk_edit", name="vmk0", ip="10.0.10.99", netmask="255.255.255.0")
    assert "is already in vSwitch2" in no(admin, i, "switch_edit", name="vSwitch0", actives=["vmnic0", "vmnic1"])
    assert "MTU" in no(admin, i, "switch_edit", name="vSwitch2", mtu=1000, actives=["vmnic1"])
    assert "vmk1" in no(admin, i, "portgroup_delete", name="iSCSI A")
    assert "demo-web-01" in no(admin, i, "portgroup_delete", name="VM Network")
    assert "groups" in no(admin, i, "switch_delete", name="vSwitch2")
    assert "is already used" in no(admin, i, "vmk_create", group="x", switch="vSwitch2", ip="10.0.10.11", netmask="255.255.255.0")
    assert "accepts" in no(admin, i, "portgroup_create", name="a'; reboot #", switch="vSwitch2")
    assert "does not exist" in no(admin, i, "__init__")
    # and it is undone by hand
    perform(admin, i, "vmk_delete", name="vmk1")
    perform(admin, i, "portgroup_delete", name="iSCSI A")
    perform(admin, i, "portgroup_delete", name="VM network 30")
    perform(admin, i, "switch_delete", name="vSwitch2")
    e = cfg(admin, i)
    assert [s["name"] for s in e["switches"]] == ["vSwitch0", "vSwitch1"] and [v["name"] for v in e["vmk"]] == ["vmk0"]


def test_rollback_if_server_is_lost(admin, ids):
    """vmnic1 is on another network: when management moves there, the server is cut off and recovers by itself."""
    i = ids["esxi-demo-2"]
    before = cfg(admin, i)
    c = admin(f"connections/{i}/changes", dict(op="switch_edit", data=dict(name="vSwitch0", actives=["vmnic1"], standby=["vmnic0"], teaming="explicit")))
    assert c["risk"] and any("contact is lost" in a for a in c["warnings"])
    admin(f"changes/{c['id']}/apply", {})
    time.sleep(5)
    admin(f"connections/{i}/config", wait=502)                      # it really does not respond
    assert admin("changes/" + c["id"])["state"] == "applying"
    r = wait_for(admin, c["id"])
    assert r["state"] == "undone", r
    d = cfg(admin, i)
    assert _of(d["switches"], "vSwitch0") == _of(before["switches"], "vSwitch0")
    assert _of(d["nics"], "vmnic1")["switch"] is None
    # the same switch, with a good change, is confirmed through a new connection
    r = perform(admin, i, "switch_edit", name="vSwitch0", actives=["vmnic0"], standby=["vmnic1"], teaming="portid")
    assert _of(cfg(admin, i)["switches"], "vSwitch0")["standby"] == ["vmnic1"]
    # wrong VLAN on management: same thing
    perform(admin, i, "portgroup_edit", want="undone", name="Management Network", vlan=50)
    assert _of(cfg(admin, i)["groups"], "Management Network")["vlan"] == 0
    reg = [r["action"] + " " + (r["detail"] or "") for r in admin("audit_log")] if isinstance(admin("audit_log"), list) else json.dumps(admin("audit_log"))
    assert "contact was lost and it was undone" in str(reg)


def test_iscsi_and_datastores(admin, ids, panel):
    i, j = ids["esxi-demo-1"], ids["esxi-demo-2"]
    assert "Enable software iSCSI first" in no(admin, i, "iscsi_target", address="10.0.30.10")
    for k in (i, j):
        perform(admin, k, "iscsi_enable")
        perform(admin, k, "iscsi_target", address="10.0.30.10", port=3260)
    e = cfg(admin, i)
    lun = {d["lun"]: d for d in e["disks"] if d["transport"] == "iscsi"}
    assert set(lun) == {1, 2, 3} and lun[1]["target"] == "iqn.2020-01.demo:array" and e["iscsi"]["iqn"].endswith("esxi-demo-1")
    # data, partitions and boot: no
    assert "contains data" in no(admin, i, "vmfs_create", disk=lun[2]["id"], name="x1")
    assert "partitions" in no(admin, i, "vmfs_create", disk=lun[3]["id"], name="x1")
    assert "boot" in no(admin, i, "vmfs_create", disk=next(d["id"] for d in e["disks"] if d["usage"] == "boot"), name="x1")
    assert "It already has" in no(admin, i, "vmfs_create", disk=_of(e["datastores"], "demo-shared")["disks"][0], name="x1")
    # typed confirmation
    c = admin(f"connections/{i}/changes", dict(op="vmfs_create", data=dict(disk=lun[1]["id"], name="array-01")))
    assert c["erases"] and lun[1]["id"] in c["confirm"]["asks"]
    admin(f"changes/{c['id']}/apply", dict(confirmation="other_one"), wait=400)
    # if someone writes to the LUN between seeing the plan and applying it, it is not formatted
    f = f"{panel.data}/demo/disks/{lun[1]['id']}"
    with open(f, "r+b") as h:
        h.seek(5000)
        h.write(b"x")
    admin(f"changes/{c['id']}/apply", dict(confirmation=c["confirm"]["text"]), wait=400)
    with open(f, "r+b") as h:
        h.seek(5000)
        h.write(b"\0")
    # a failure while formatting leaves the disk as it was
    av = f"{panel.data}/demo/esxi-demo-1/breakdown"
    open(av, "w").write("vmkfstools")
    r = perform(admin, i, "vmfs_create", want="failed", disk=lun[1]["id"], name="array-01")
    assert "Input/output" in r["output"]
    os.remove(av)
    assert next(d for d in cfg(admin, i)["disks"] if d["id"] == lun[1]["id"])["usage"] == "free_space"
    r = perform(admin, i, "vmfs_create", disk=lun[1]["id"], name="array-01")
    assert "esxi-demo-2: datastore list updated" in r["output"]
    a, b = [_of(cfg(admin, k)["datastores"], "array-01")["uuid"] for k in (i, j)]
    assert a == b                                                     # the other server of the cluster sees it
    conn = {c["id"]: c for c in admin("connections")}
    assert all("array-01" in [d["name"] for d in conn[k]["inventory"]["datastores"]] for k in (i, j))
    assert "array-01" in no(admin, i, "iscsi_remove", name="10.0.30.10:3260")
    # empty local disk
    local = next(d for d in e["disks"] if d["local"] and d["usage"] == "free_space")
    perform(admin, i, "vmfs_create", disk=local["id"], name="local-02")
    # delete: empty yes, with files no
    os.mkdir(f"{panel.data}/demo/esxi-demo-1/volumes/local-02/vm")
    assert "It is not empty" in no(admin, i, "ds_remove", name="local-02")
    os.rmdir(f"{panel.data}/demo/esxi-demo-1/volumes/local-02/vm")
    assert "demo-erp" in no(admin, i, "ds_remove", name="demo-local")
    perform(admin, i, "ds_remove", name="local-02")
    e = cfg(admin, i)
    assert "local-02" not in [d["name"] for d in e["datastores"]] and next(d for d in e["disks"] if d["id"] == local["id"])["usage"] == "free_space"


def test_nfs(admin, ids):
    i = ids["esxi-demo-1"]
    r = perform(admin, i, "nfs_create", want="failed", name="nas", server_name="10.0.30.99", path="/volumen1/vm")
    assert "Unable to connect" in r["output"]
    perform(admin, i, "nfs_create", name="nas", server_name="10.0.30.20", path="/volumen1/vm", version="4.1")
    d = _of(cfg(admin, i)["datastores"], "nas")
    assert d["remote"] == "10.0.30.20:/volumen1/vm" and d["type"] == "NFS41"
    perform(admin, i, "ds_remove", name="nas")
    assert "nas" not in [x["name"] for x in cfg(admin, i)["datastores"]]


def test_chap_is_not_stored(admin, ids, panel):
    i, s = ids["esxi-demo-3"], "chap-secret-15"
    perform(admin, i, "iscsi_enable")
    assert "12 to 16" in no(admin, i, "iscsi_target", address="10.0.30.11", chap_user="panel", chap_password="short")
    c = admin(f"connections/{i}/changes", dict(op="iscsi_target", data=dict(address="10.0.30.11", chap_user="panel", chap_password=s)))
    assert s not in json.dumps(c)
    admin(f"changes/{c['id']}/apply", {})
    assert wait_for(admin, c["id"])["state"] == "done"
    assert [d["lun"] for d in cfg(admin, i)["disks"] if d["transport"] == "iscsi"] == [1]
    assert not panel.stored(s)
    assert s not in open(panel.data + ".log").read()


def test_who_and_when(panel, admin, ids):
    i = ids["esxi-demo-3"]
    c = admin(f"connections/{i}/changes", dict(op="portgroup_create", data=dict(name="one", switch="vSwitch1", vlan=5)))
    perform(admin, i, "portgroup_create", name="ONE", switch="vSwitch1", vlan=6)
    admin(f"changes/{c['id']}/apply", {}, wait=400)               # the server is no longer the one that was seen
    c = admin(f"connections/{i}/changes", dict(op="rescan_now", data={}))
    admin(f"changes/{c['id']}/apply", {})
    admin(f"changes/{c['id']}/apply", {}, wait=409)               # only once
    wait_for(admin, c["id"])


# ---------- Proxmox ----------
def test_proxmox_permissions(admin, ids):
    i = ids["pve-demo"]
    e = cfg(admin, i)
    assert e["permissions"] == dict(network=False, storage_name=False, disks=False, vm=False, iso=False)
    assert "can only read" in no(admin, i, "network_create", node="pve-demo", kind="bridge", name="vmbr1")
    p = admin(f"connections/{i}/permissions")
    assert "Sys.Modify" in p["order"] and "Administrator" not in p["order"] and p["ready"]
    assert all(admin(f"connections/{i}/permissions", dict(root_password="x"))["has"].values())


def test_proxmox_networks(admin, ids, panel):
    i = ids["pve-demo"]
    N = dict(node="pve-demo")
    network = lambda: {r["name"]: r for r in cfg(admin, i)["nodes"][0]["networks"]}
    perform(admin, i, "network_create", kind="bond", name="bond0", ports=["enp2s0", "enp3s0"], mode="802.3ad", teaming="layer3+4", **N)
    perform(admin, i, "network_create", kind="bridge", name="vmbr1", ports=["bond0"], vlan_aware=True, mtu=9000, **N)
    perform(admin, i, "network_create", kind="vlan", over="vmbr1", vlan=30, cidr="10.0.30.21/24", **N)
    r = network()
    assert r["vmbr1"]["ports"] == ["bond0"] and r["bond0"]["inside"] == "vmbr1" and r["vmbr1.30"]["cidr"] == "10.0.30.21/24"
    assert r["vmbr0"]["management"] and r["enp1s0"]["management"] and not r["vmbr1"]["management"]
    perform(admin, i, "network_edit", name="vmbr1", ports=["bond0"], vlan_aware=False, remark="VMS", **N)
    assert not network()["vmbr1"]["bridge_vlan_aware"] and network()["vmbr1"]["mtu"] is None
    perform(admin, i, "network_edit", name="enp4s0", mtu=9000, **N)
    assert network()["enp4s0"]["mtu"] == 9000
    assert "the IP used to get into" in no(admin, i, "network_edit", name="vmbr0", ports=["enp4s0"], **N)
    assert "the IP used to get into" in no(admin, i, "network_edit", name="enp1s0", mtu=9000, **N)
    assert "is already in vmbr0" in no(admin, i, "network_create", kind="bridge", name="vmbr2", ports=["enp1s0"], **N)
    assert "on the same network" in no(admin, i, "network_create", kind="bridge", name="vmbr2", cidr="10.0.10.50/24", **N)
    assert "used by vmbr1.30" in no(admin, i, "network_delete", name="vmbr1", **N)
    assert "used by vmbr1" in no(admin, i, "network_delete", name="bond0", **N)
    # if Proxmox fails when applying, the previous configuration is restored
    open(f"{panel.data}/demo/pve-breakdown", "w").write("command 'ifreload -a' failed: exit code 1")
    r = perform(admin, i, "network_edit", want="failed", name="vmbr1", ports=["enp4s0"], **N)
    assert "ifreload" in r["output"] and network()["vmbr1"]["ports"] == ["bond0"]
    perform(admin, i, "network_delete", name="vmbr1.30", **N)
    perform(admin, i, "network_delete", name="vmbr1", **N)
    inv = next(c for c in admin("connections") if c["id"] == i)["inventory"]
    assert [r["name"] for r in inv["networks"]] == ["vmbr0"]


def test_proxmox_storage(admin, ids):
    i = ids["pve-demo"]
    ex = lambda **d: admin(f"connections/{i}/browse", dict(node="pve-demo", **d))
    ds = lambda: [a["name"] for a in cfg(admin, i)["storages"]]
    assert "/volumen1/vm" in [x["path"] for x in ex(what="nfs", server_name="10.0.30.20")]
    perform(admin, i, "nfs_create", name="nas", server_name="10.0.30.20", path="/volumen1/vm", content=["images", "iso"])
    t = ex(what="iscsi", address="10.0.30.10")[0]
    perform(admin, i, "iscsi_create", name="array", address="10.0.30.10", target=t["target"])
    l = {x["lun"]: x for x in ex(what="lun", storage_name="array")}
    r = perform(admin, i, "lvm_create", want="failed", node="pve-demo", name="lun2", lun=l[2]["id"], content=["images"])
    assert "contains data" in r["output"]
    perform(admin, i, "lvm_create", node="pve-demo", name="lun1", lun=l[1]["id"], content=["images", "rootdir"])
    assert "used by lun1" in no(admin, i, "storage_remove", name="array")
    assert "is already used" in no(admin, i, "lvm_create", node="pve-demo", name="other", lun=l[1]["id"], content=["images"])
    d = {x["path"]: x for x in cfg(admin, i)["nodes"][0]["disks"]}
    assert "already in use" in no(admin, i, "disk_create", node="pve-demo", name="ssd", disk=d["/dev/sdb"]["id"], mode="lvmthin")
    perform(admin, i, "disk_create", node="pve-demo", name="ssd", disk=d["/dev/sda"]["id"], mode="lvmthin")
    assert {"nas", "array", "lun1", "ssd"} <= set(ds())
    assert "demo-monitor" in no(admin, i, "storage_remove", name="demo-nfs")
    for n in ("lun1", "array", "nas"):
        perform(admin, i, "storage_remove", name=n)
    assert not {"nas", "array", "lun1"} & set(ds())
    assert not any(admin(f"connections/{i}/permissions", dict(remove=True))["has"].values())
