"""Datacenters, clusters and new inventory data, with the demonstration."""
import os
import sqlite3
import subprocess
import sys

import conftest


def test_datacenters_and_clusters(panel, admin):
    admin("demo", dict(active=True))
    conn = {c["name"]: c for c in admin("connections")}
    x = admin("datacenters")
    demo, clu = x["datacenters"][0], x["clusters"][0]
    assert demo["demo"] and conn["esxi-demo-1"]["cluster_id"] == clu["id"] and not conn["pve-demo"]["cluster_id"]
    inv = conn["esxi-demo-1"]["inventory"]
    e = inv["machines"][0]
    assert e["ram_mb"] == 32768 and e["serial"] == "DEMO-1" and e["model"], e
    assert [r["name"] for r in inv["networks"]] == ["Management Network", "VM Network", "Production"] and inv["networks"][2]["vlan"] == 20
    assert inv["vms"][0]["networks"] == ["VM Network"] and inv["vms"][0]["path"].endswith(".vmx") and inv["vms"][0]["disks"] == 1
    # create, repeat and rename
    m = admin("datacenters", dict(name="Main site"))["id"]
    admin("datacenters", dict(name="main site"), wait=409)
    admin("datacenters", dict(name=""), wait=400)
    k = admin("clusters", dict(name="Production", datacenter_id=m))["id"]
    admin("clusters", dict(name="Production", datacenter_id=m), wait=409)
    admin("clusters", dict(name="Z", datacenter_id=999), wait=404)
    admin(f"clusters/{k}/name", dict(name="Prod"))
    admin(f"users/{k}/name", dict(name="x"), wait=404)
    # move: mix neither platforms nor simulated with real
    p, h = conn["pve-demo"]["id"], conn["esxi-demo-3"]["id"]
    assert "cannot mix platforms" in admin(f"connections/{p}/locate", dict(cluster_id=clu["id"]), wait=409)["error"]
    admin(f"connections/{h}/locate", dict(cluster_id=k), wait=409)
    k2 = admin("clusters", dict(name="Another", datacenter_id=demo["id"]))["id"]
    admin(f"connections/{h}/locate", dict(cluster_id=k2))
    assert {c["id"]: c for c in admin("connections")}[h]["cluster_id"] == k2
    # deleting a cluster leaves the server in its datacenter; deleting the datacenter, ungrouped
    admin(f"clusters/{k2}/erase", {})
    c = {c["id"]: c for c in admin("connections")}[h]
    assert c["cluster_id"] is None and c["datacenter_id"] == demo["id"]
    admin(f"datacenters/{demo['id']}/erase", {})
    assert len(admin("connections")) == 4 and all(c["datacenter_id"] is None for c in admin("connections"))
    admin(f"datacenters/{m}/erase", {})
    assert admin("datacenters") == dict(datacenters=[], clusters=[])
    admin("demo", dict(active=False))
    # a read-only user organizes nothing
    panel.client()("datacenters", dict(name="x"), wait=401)


def test_database_from_an_older_version(tmp_path):
    """A database without the new columns is extended without losing what it had."""
    d = tmp_path / "data"
    env = {**os.environ, "ALLVISOR_DATA": str(d)}
    run_now = lambda t: subprocess.run([sys.executable, "-B", "-c", t], cwd=conftest.ROOT_DIR, env=env, check=True, capture_output=True)
    run_now("from app import config, db; config.prepare(); db.init()")
    c = sqlite3.connect(d / "panel.db")
    c.executescript("DROP TABLE connections; DROP TABLE datacenters; DROP TABLE clusters;"
                    "CREATE TABLE connections(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE, type TEXT NOT NULL,"
                    "address TEXT NOT NULL, port INTEGER NOT NULL, user TEXT NOT NULL, fingerprint TEXT NOT NULL, host_key TEXT,"
                    "demo INTEGER NOT NULL DEFAULT 0, inventory TEXT, updated REAL, error TEXT, UNIQUE(address, port));"
                    "INSERT INTO connections(name,type,address,port,user,fingerprint) VALUES('one','esxi','h',22,'root','x');")
    c.close()
    for _ in "ab":
        run_now("from app import config, db; config.prepare(); db.init()")
    c = sqlite3.connect(d / "panel.db")
    assert c.execute("SELECT name,datacenter_id,cluster_id,maintenance FROM connections").fetchall() == [("one", None, None, 0)]
