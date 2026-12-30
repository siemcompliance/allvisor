"""S3 gateways from the panel, against simulated ESXi and Proxmox: create, correct a key, hosts, alerts, protections and remove."""
import json
import time

from test_config import active, perform, ids, no  # noqa: F401
from test_vm import inv

PASSWORD = "password-secret-XyZ-987"
B = dict(provider="Other", address="http://10.0.5.5:9000", bucket="backups", prefix="room-1", key_id="AKIADEMO", password=PASSWORD)


def base(cid, where, **k):
    return {**B, **dict(connection=cid, name="s3-backups", storage_name="demo-local", network="VM Network", ip="10.0.10.60/24", gateway_ip="10.0.10.1", dns="10.0.10.1", disk_gb=50, hosts=where), **k}


def finish(admin, i, want="ready", t=60):
    while (p := admin(f"gateways/{i}"))["state"] == "working":
        t -= .3
        assert t > 0, p
        time.sleep(.3)
    assert p["state"] == want, (p["state"], p.get("output"), p)
    return p


def until(f, t=20):
    while not (r := f()):
        t -= .3
        assert t > 0
        time.sleep(.3)
    return r


def which(admin, path, d, says, wait=400):
    e = admin(path, d, wait=wait)["error"]
    assert says in e, e


def storage_name(admin, i, n="s3-backups"):
    return next((d for d in admin(f"connections/{i}/config")["datastores"] if d["name"] == n), None)


def demo_state(panel, **k):
    f = panel.data + "/demo/gateways.json"
    e = json.load(open(f))
    next(iter(e.values())).update(k)
    json.dump(e, open(f, "w"))


def test_validation(admin, ids):     # noqa: F811
    a, b = ids["esxi-demo-1"], ids["esxi-demo-2"]
    for bad, says in ((dict(name="s3 copies"), "name"), (dict(name="demo-web-01"), "There is already"), (dict(name="demo-local"), "There is already"), (dict(ip="10.0.10.60"), "prefix"), (dict(ip="10.0.10.255/24"), "broadcast"), (dict(gateway_ip="10.0.11.1"), "on the same network"),
                      (dict(ip="10.0.10.11/24"), "There is already a machine"), (dict(dns="x"), "IP"), (dict(storage_name="nothing"), "datastore"), (dict(network="nothing"), "network"), (dict(hosts=[]), "Choose at least"), (dict(disk_gb=2), "disk"),
                      (dict(bucket="s3://backups"), "bucket"), (dict(prefix="../x"), "folder"), (dict(address="http://u:p@x/y"), "address"), (dict(provider="AWS", region=""), "region"), (dict(password=""), "secret"), (dict(key_id="a b"), "access key"),
                      (dict(address="https://s3.demo", dns=""), "DNS"), (dict(ca_pem="hello"), "PEM")):
        which(admin, "gateways/prepare", base(a, [a, b], **bad), says)
    p = admin("gateways/prepare", base(a, [a, b]))
    assert len(p["steps"]) == 9 and "10.0.10.12" in p["steps"][6]["text"] and PASSWORD not in json.dumps(p) and any("Not for the disks of running VMs" in x for x in p["warnings"])
    assert not admin("gateways")


def test_life_on_esxi(panel, admin, ids):     # noqa: F811
    a, b, c = (ids[f"esxi-demo-{n}"] for n in (1, 2, 3))
    o = admin(f"gateways/options?connection={a}")
    assert o["network"] == "10.0.10.0/24" and "demo-local" in [x["name"] for x in o["storages"]]
    # with the key mistyped the VM stays, and correcting it is enough
    i = admin("gateways", base(a, [a, b], password="bad_one-password"))["id"]
    p = finish(admin, i, "incomplete")
    assert "secret key" in p["output"] and inv(admin, a, "s3-backups")["state"] == "powered_on" and not storage_name(admin, a)
    assert "has to be configured" in p["warnings"][0]["text"]
    which(admin, f"gateways/{i}/bucket", dict(B, password=""), "secret")
    admin(f"gateways/{i}/bucket", B)
    p = finish(admin, i)
    assert [h["ok"] for h in p["hosts"]] == [True, True] and "unencrypted" in p["output"]
    assert storage_name(admin, a)["remote"] == "10.0.10.60:/bucket" == storage_name(admin, b)["remote"]
    au = json.load(open(panel.data + "/demo/esxi-demo-1/inventory.json"))["auto"]
    assert au["yes"] and len(au["ready"]) == 1
    until(lambda: admin(f"gateways/{i}")["last"])
    # the CD carries its configuration, and neither it nor the panel stores the S3 key
    cd = open(panel.data + "/demo/ds/uuid-esxi-demo-1/s3-backups/s3-backups.iso", "rb").read()
    assert b'"ip": "10.0.10.60/24"' in cd and PASSWORD.encode() not in cd
    import pathlib
    for f in [*pathlib.Path(panel.data).rglob("*"), pathlib.Path(panel.data + ".log")]:
        assert not f.is_file() or f.stat().st_size > 10**8 or PASSWORD.encode() not in f.read_bytes(), f
    assert "password" not in p["bucket"] and "s3-backups, on esxi-demo-1" in json.dumps(admin("audit_log"), ensure_ascii=False)
    # no good for VMs
    until(lambda: any(d.get("s3") for x in admin("connections") if x["id"] == a for d in x["inventory"]["datastores"]))
    vm = dict(name="x1", so="ubuntu-64", cpus=1, ram_mb=1024, disk_gb=5, storage_name="s3-backups", network="VM Network")
    assert "S3 bucket" in no(admin, a, "vm_create", **vm)
    assert "s3-backups" not in [x["name"] for x in admin(f"connections/{a}/vm-options")["storages"]]
    assert "S3 bucket" in admin("prechecks", dict(vm="demo-web-01", source=a, target=b, target_datastore="s3-backups"), wait=400)["error"]
    r = p["path"]
    assert "S3 buckets" in no(admin, a, "ds_remove", name="s3-backups") and "gateway" in no(admin, a, "vm_delete", path=r)
    # change only the folder: the VM already has the key
    admin(f"gateways/{i}/bucket", dict(B, password="", prefix="room-2"))
    assert finish(admin, i)["bucket"]["prefix"] == "room-2"
    # hosts
    admin(f"gateways/{i}/hosts", dict(hosts=[b, c]))
    p = finish(admin, i)
    assert sorted(h["name"] for h in p["hosts"]) == ["esxi-demo-2", "esxi-demo-3"] and not storage_name(admin, a) and storage_name(admin, c)
    # alerts
    demo_state(panel, breakdown="The gateway cannot reach the S3.", pending=3 * 10**9)
    t = until(lambda: admin("gateways/alerts"))[0]["text"]
    assert "cannot reach" in t and "1 file waiting to upload (3 GB)" in t
    which(admin, f"gateways/{i}/remove", dict(confirmation="no"), "name")
    which(admin, f"gateways/{i}/remove", dict(confirmation="s3-backups"), "files to upload", 409)
    demo_state(panel, breakdown="", pending=0)
    until(lambda: not admin("gateways/alerts"))
    x = perform(admin, a, "vm_shutdown", path=r) if inv(admin, a, "s3-backups")["state"] != "powered_on" else perform(admin, a, "vm_power_off", path=r)
    assert any("hosts cannot see" in y for y in x["warnings"])
    assert "does not answer" in until(lambda: admin("gateways/alerts"), 30)[0]["text"]
    which(admin, f"gateways/{i}/remove", dict(confirmation="s3-backups"), "does not answer", 409)
    perform(admin, a, "vm_power_on", path=r)
    until(lambda: not admin("gateways/alerts"))
    admin(f"gateways/{i}/image", {})
    assert finish(admin, i)["version"]
    # remove: hosts, VM, image and secret
    admin(f"gateways/{i}/remove", dict(confirmation="s3-backups"))
    until(lambda: not admin("gateways"), 60)
    assert not storage_name(admin, b) and not inv(admin, a, "s3-backups")
    import os
    assert not os.path.exists(panel.data + "/demo/ds/uuid-esxi-demo-1/s3-backups")
    assert inv(admin, a, "demo-web-01")


def test_undo(panel, admin, ids):     # noqa: F811
    """If the VM does not power on, nothing is left halfway."""
    import os
    a, vim = ids["esxi-demo-1"], panel.data + "/demo/bin/vim-cmd"
    good = open(vim).read()
    open(vim, "w").write(good.replace("#!/bin/sh\n", "#!/bin/sh\n[ \"$1\" = vmsvc/power.on ] && { echo 'Not enough memory'; exit 1; }\n"))
    try:
        i = admin("gateways", base(a, [a]))["id"]
        p = finish(admin, i, "failed")
    finally:
        open(vim, "w").write(good)
    assert "Not enough memory" in p["output"] and "has been deleted" in p["output"]
    assert not inv(admin, a, "s3-backups") and not os.path.exists(panel.data + "/demo/ds/uuid-esxi-demo-1/s3-backups")
    admin(f"gateways/{i}/remove", dict(confirmation="s3-backups"))
    assert not admin("gateways")


def test_on_proxmox(admin, ids):     # noqa: F811
    x, e = ids["pve-demo"], ids["esxi-demo-2"]
    d = base(x, [x, e], node="pve-demo", storage_name="demo-nfs", network="vmbr0")
    admin(f"connections/{x}/permissions", dict(remove=True))
    which(admin, "gateways/prepare", d, "permissions")
    admin(f"connections/{x}/permissions", {})
    i = admin("gateways", d)["id"]
    p = finish(admin, i)
    a = next(y for y in admin(f"connections/{x}/config")["storages"] if y["name"] == "s3-backups")
    assert a["where"] == "10.0.10.60:/bucket" and a["content"] == "iso,vztmpl,backup" and storage_name(admin, e)
    assert "s3-backups" not in [y["name"] for y in admin(f"connections/{x}/vm-options?node=pve-demo")["storages"]]
    assert "S3 buckets" in no(admin, x, "storage_remove", name="s3-backups") and "gateway" in no(admin, x, "vm_delete", path=p["path"])
    admin(f"gateways/{i}/remove", dict(confirmation="s3-backups"))
    until(lambda: not admin("gateways"), 60)
    assert not inv(admin, x, "s3-backups") and "local:iso/s3-backups.iso" not in [y["id"] for y in admin(f"connections/{x}/vm-options?node=pve-demo")["isos"]]


def test_role_permissions(panel, admin, ids):     # noqa: F811
    c = panel.client()
    assert c.c.get("gateways").status_code == 401
