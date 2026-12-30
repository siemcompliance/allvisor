"""Virtual machines: power, snapshots, create, change and delete, against the simulated servers."""
import json

from test_config import active, cfg, wait_for, perform, ids, no  # noqa: F401

VOL = "/vmfs/volumes"


def view(admin, i, path):
    from urllib.parse import quote
    return admin(f"connections/{i}/vm?path={quote(path)}")


def inv(admin, i, name):
    return next((v for v in next(c for c in admin("connections") if c["id"] == i)["inventory"]["vms"] if v["name"] == name), None)


def test_power_on(admin, ids):     # noqa: F811
    i, r = ids["esxi-demo-1"], f"{VOL}/demo-shared/demo-web-01/vm.vmx"
    e = view(admin, i, r)
    assert (e["name"], e["state"], e["cpus"], e["ram_mb"], e["tools"]) == ("demo-web-01", "powered_on", 2, 4096, True) and e["ip"] and e["disks"][0]["bytes"] == 40 * 2**30
    assert not [k for k in e if k.startswith("_")]
    assert "already powered on" in no(admin, i, "vm_power_on", path=r)
    for op, cur in (("vm_suspend", "suspended"), ("vm_power_on", "powered_on"), ("vm_reboot", "powered_on"), ("vm_reset", "powered_on"), ("vm_shutdown", "powered_off"), ("vm_power_on", "powered_on"), ("vm_power_off", "powered_off")):
        x = perform(admin, i, op, path=r)
        assert view(admin, i, r)["state"] == cur == inv(admin, i, "demo-web-01")["state"], (op, x)
    assert "Shut down" not in no(admin, i, "vm_shutdown", path=r)
    assert "is no longer" in no(admin, i, "vm_power_on", path=r + "x")


def test_power_on_fails(panel, admin, ids):    # noqa: F811
    """The same VM powered on at another server: ESXi does not let it power on and the reason is told."""
    i = ids["esxi-demo-3"]
    r = f"{VOL}/demo-shared/demo-mail/vm.vmx"
    import subprocess
    subprocess.run([f"{panel.data}/demo/bin/ssh", "esxi-demo-3", f"vim-cmd solo/registervm {r}"], check=True)
    x = perform(admin, i, "vm_power_on", want="failed", path=r)
    assert "Failed to lock" in x["output"] and x["no_undo"]


def test_snapshots(admin, ids):     # noqa: F811
    i, r = ids["esxi-demo-1"], f"{VOL}/demo-local/demo-erp/vm.vmx"
    odd = "before 'nothing' $(id) ñ"
    perform(admin, i, "snap_create", path=r, name=odd, description="one")
    perform(admin, i, "snap_create", path=r, name="two", memory=True)
    s = view(admin, i, r)["snapshots"]
    assert [(x["name"], x["level"], x["memory"], x["current"]) for x in s] == [(odd, 0, False, False), ("two", 1, True, True)] and s[1]["parent"] == s[0]["id"]
    # with snapshots the disk is not touched
    perform(admin, i, "vm_power_off", path=r)
    d = view(admin, i, r)["disks"][0]["key"]
    assert "snapshots" in no(admin, i, "disk_expand", path=r, key=d, disk_gb=80)
    assert "snapshots" in no(admin, i, "disk_remove", path=r, key=d)
    c = admin(f"connections/{i}/changes", dict(op="snap_revert", data=dict(path=r, snapshot=s[1]["id"])))
    assert "does not match" in admin(f"changes/{c['id']}/apply", dict(confirmation="other_one"), wait=400)["error"]
    perform(admin, i, "snap_revert", path=r, snapshot=s[1]["id"])
    assert view(admin, i, r)["state"] == "powered_on"
    for x in (s[0], s[1]):
        perform(admin, i, "snap_delete", path=r, snapshot=x["id"])
    e = view(admin, i, r)
    assert not e["snapshots"] and e["disks"][0]["file"] == "disk.vmdk"
    assert "no longer exists" in no(admin, i, "snap_delete", path=r, snapshot=s[0]["id"])


def test_create_change_and_delete(admin, ids):    # noqa: F811
    i = ids["esxi-demo-2"]
    o = admin(f"connections/{i}/vm-options")
    iso = next(x["id"] for x in o["isos"] if "linux" in x["id"])
    base = dict(name="Accounting (ñ) 1", so="ubuntu-64", cpus=2, cores_per_socket=1, ram_mb=2048, disk_gb=20, storage_name="demo-shared", network="Production", iso=iso)
    for bad, says in ((dict(name="../x"), "name"), (dict(name='a"b'), "name"), (dict(cpus=99), "threads"), (dict(ram_mb=2047), "multiple"), (dict(so="x"), "system"), (dict(network="No"), "network"), (dict(storage_name="../"), "datastore"),
                      (dict(iso="/vmfs/volumes/demo-shared/../x.iso"), "ISO"), (dict(iso="/etc/passwd"), "ISO"), (dict(disk_gb=0), "disk"), (dict(name="demo-mail"), "There is already")):
        assert says in no(admin, i, "vm_create", **{**base, **bad}), bad
    perform(admin, i, "vm_create", **base)
    v = inv(admin, i, base["name"])
    r = v["path"]
    e = view(admin, i, r)
    assert (v["state"], e["cpus"], e["ram_mb"], e["firmware"], e["cd"]["iso"]) == ("powered_off", 2, 2048, "efi", iso)
    assert e["disks"][0]["bytes"] == 20 * 2**30 and e["nics"][0]["network"] == "Production" and e["nics"][0]["model"] == "vmxnet3"
    assert "There is already" in no(admin, i, "vm_create", **base)
    # changes
    perform(admin, i, "vm_edit", path=r, name="Accounts 2", cpus=4, cores_per_socket=2, ram_mb=4096)
    perform(admin, i, "disk_add", path=r, disk_gb=50)
    perform(admin, i, "disk_expand", path=r, key=e["disks"][0]["key"], disk_gb=30)
    perform(admin, i, "nic_add", path=r, network="VM Network")
    perform(admin, i, "nic_network", path=r, key="ethernet0", network="VM Network")
    perform(admin, i, "cd_set", path=r, iso="")
    e = view(admin, i, r)
    assert (e["name"], e["cpus"], e["cores_per_socket"], e["ram_mb"], e["cd"]["iso"]) == ("Accounts 2", 4, 2, 4096, "")
    assert [d["bytes"] // 2**30 for d in e["disks"]] == [30, 50] and [n["network"] for n in e["nics"]] == ["VM Network"] * 2
    assert "It can only grow" in no(admin, i, "disk_expand", path=r, key=e["disks"][0]["key"], disk_gb=30)
    perform(admin, i, "disk_remove", path=r, key=e["disks"][1]["key"])
    perform(admin, i, "nic_remove", path=r, key="ethernet1")
    perform(admin, i, "cd_set", path=r, iso=iso)
    e = view(admin, i, r)
    assert len(e["disks"]) == len(e["nics"]) == 1 and e["cd"]["iso"] == iso
    # powered on it is neither changed nor deleted; without Tools it cannot be shut down in an orderly way
    perform(admin, i, "vm_power_on", path=r)
    for op in ("vm_edit", "vm_delete", "vm_unregister", "disk_add"):
        assert "Shut down the VM" in no(admin, i, op, path=r, cpus=1, ram_mb=1024)
    assert "Tools" in no(admin, i, "vm_shutdown", path=r)
    # two changes prepared on the same thing: the second one is no longer valid
    perform(admin, i, "vm_power_off", path=r)
    a, b = (admin(f"connections/{i}/changes", dict(op="vm_edit", data=dict(path=r, name="Accounts 2", cpus=n, cores_per_socket=1, ram_mb=4096))) for n in (1, 2))
    admin(f"changes/{a['id']}/apply", {})
    wait_for(admin, a["id"])
    assert "changed" in admin(f"changes/{b['id']}/apply", {}, wait=409)["error"]
    # removing from the inventory keeps the files; deleting does not
    perform(admin, i, "vm_delete", path=r)
    assert not inv(admin, i, "Accounts 2")
    perform(admin, i, "vm_create", **{**base, "name": "other_one", "iso": ""})
    r = inv(admin, i, "other_one")["path"]
    perform(admin, i, "vm_unregister", path=r)
    assert not inv(admin, i, "other_one") and "There is already a folder" in no(admin, i, "vm_create", **{**base, "name": "other_one"})


def test_failed_create_leaves_nothing(panel, admin, ids):   # noqa: F811
    i, d = ids["esxi-demo-2"], f"{panel.data}/demo/ds/uuid-common"
    import os
    base = dict(name="failed", so="other-64", cpus=1, cores_per_socket=1, ram_mb=512, disk_gb=1, storage_name="demo-shared")
    c = admin(f"connections/{i}/changes", dict(op="vm_create", data=base))
    f = f"{panel.data}/demo/bin/vmkfstools"
    t = open(f).read()
    open(f, "w").write("#!/bin/sh\necho 'No space left on device' >&2; exit 1\n")
    try:
        admin(f"changes/{c['id']}/apply", {})
        r = wait_for(admin, c["id"])
    finally:
        open(f, "w").write(t)
    assert r["state"] == "failed" and "No space left" in r["output"] and not os.path.exists(d + "/failed")


def test_who_can(panel, admin, ids):    # noqa: F811
    i, r = ids["esxi-demo-3"], f"{VOL}/demo-shared/demo-files/vm.vmx"
    for role, good in (("viewer", ()), ("operator", ("snap_create", "vm_power_off"))):
        admin("users", dict(name=role + "1", password="other_one-good_one-password-7", role=role))
        u = panel.client()
        u("enter", dict(name=role + "1", password="other_one-good_one-password-7"))
        u.enroll_totp()
        assert view(u, i, r)["name"] == "demo-files"
        for op in ("snap_create", "vm_power_off", "vm_edit", "vm_delete"):
            u(f"connections/{i}/changes", dict(op=op, data=dict(path=r, name="x1", cpus=1, ram_mb=1024)), wait=200 if op in good else 403)


def test_proxmox(admin, ids):   # noqa: F811
    i = ids["pve-demo"]
    assert "Permissions" in no(admin, i, "vm_power_on", path="qemu/100")
    admin(f"connections/{i}/permissions", dict(root_password="x"))
    proxmox_life(admin, i)


def proxmox_life(admin, i):
    e = view(admin, i, "qemu/100")
    assert (e["name"], e["state"], e["cpus"], e["ram_mb"], e["disks"][0]["bytes"], e["nics"][0]["network"]) == ("demo-monitor", "powered_on", 2, 4096, 32 * 2**30, "vmbr0")
    for op, cur in (("vm_suspend", "suspended"), ("vm_power_on", "powered_on"), ("vm_shutdown", "powered_off"), ("vm_power_on", "powered_on")):
        perform(admin, i, op, path="qemu/100")
        assert view(admin, i, "qemu/100")["state"] == cur
    perform(admin, i, "snap_create", path="qemu/100", name="one")
    perform(admin, i, "snap_create", path="qemu/100", name="two", memory=True)
    s = view(admin, i, "qemu/100")["snapshots"]
    assert [(x["name"], x["level"], x["memory"], x["current"]) for x in s] == [("one", 0, False, False), ("two", 1, True, True)]
    assert "letter" in no(admin, i, "snap_create", path="qemu/100", name="with spaces")
    perform(admin, i, "snap_revert", path="qemu/100", snapshot="one")
    assert view(admin, i, "qemu/100")["state"] == "powered_off"
    for n in ("one", "two"):
        perform(admin, i, "snap_delete", path="qemu/100", snapshot=n)
    # create, change and delete
    o = admin(f"connections/{i}/vm-options")
    base = dict(node="pve-demo", name="new-one", so="l26", cpus=2, ram_mb=2048, disk_gb=20, storage_name="demo-nfs", network="vmbr0", vlan=20, iso=o["isos"][0]["id"])
    assert "accents" in no(admin, i, "vm_create", **{**base, "name": "with ñ"})
    perform(admin, i, "vm_create", **base)
    r = inv(admin, i, "new-one")["path"]
    e = view(admin, i, r)
    assert [d["bytes"] // 2**30 for d in e["disks"] if d["key"] == "scsi0"] == [20] and e["nics"][0]["vlan"] == 20 and e["cd"]["iso"] == base["iso"] and e["firmware"] == "efi"
    perform(admin, i, "vm_edit", path=r, name="new-two", cpus=4, ram_mb=4096)
    perform(admin, i, "disk_add", path=r, disk_gb=10, storage_name="demo-nfs")
    perform(admin, i, "disk_expand", path=r, key="scsi0", disk_gb=25)
    perform(admin, i, "nic_network", path=r, key="net0", network="vmbr0", vlan=0)
    perform(admin, i, "nic_add", path=r, network="vmbr0", vlan=30)
    perform(admin, i, "cd_set", path=r, iso="")
    e = view(admin, i, r)
    assert (e["name"], e["cpus"], e["ram_mb"], e["cd"]["iso"], [n["vlan"] for n in e["nics"]]) == ("new-two", 4, 4096, "", [0, 30]) and e["nics"][0]["mac"]
    assert {d["key"]: d["bytes"] // 2**30 for d in e["disks"]}["scsi0"] == 25
    perform(admin, i, "disk_remove", path=r, key="scsi1")
    perform(admin, i, "nic_remove", path=r, key="net1")
    perform(admin, i, "vm_delete", path=r)
    assert not inv(admin, i, "new-two")
    # container: what can and cannot be done
    e = view(admin, i, "lxc/101")
    assert e["kind"] == "lxc" and e["nics"][0]["network"] == "vmbr0" and e["disks"][0]["key"] == "rootfs"
    assert "container" in no(admin, i, "disk_add", path="lxc/101", disk_gb=5)
    perform(admin, i, "vm_edit", path="lxc/101", name="demo-dns", cpus=2, ram_mb=1024)
    assert json.dumps(view(admin, i, "lxc/101"))
