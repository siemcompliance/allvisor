"""Datacenters and clusters: how servers are organized in the panel. Nothing changes on the servers."""

import json

from fastapi import APIRouter, Body, Depends, Request

from .auth import error, ip, role, text
from .db import audit, database

router = APIRouter(prefix="/api")
TABLE = {"datacenters": "datacenters", "clusters": "clusters"}


def _row(c, table, i):
    r = c.execute(f"SELECT * FROM {table} WHERE id=?", (i,)).fetchone()
    if not r:
        raise error(404, "That datacenter or cluster no longer exists.")
    return r


def ha_is_off(c, *clusters):
    """Cluster changes are made with its HA off, so that HA never acts on a half-updated map."""
    for k in filter(None, clusters):
        r = c.execute("SELECT ha FROM clusters WHERE id=?", (k,)).fetchone()
        if r and r["ha"] and json.loads(r["ha"]).get("mode", "off") != "off":
            raise error(409, "This cluster has high availability enabled. Disable it before changing its servers.")


def _free(c, table, name, i=0, datacenter=None):
    if table == "datacenters":
        x = c.execute("SELECT 1 FROM datacenters WHERE lower(name)=lower(?) AND id<>?", (name, i)).fetchone()
    else:
        x = c.execute("SELECT 1 FROM clusters WHERE lower(name)=lower(?) AND id<>? AND datacenter_id=?", (name, i, datacenter)).fetchone()
    if x:
        raise error(409, "There is already another one with that name.")


@router.get("/datacenters")
def view(s=Depends(role("viewer"))):
    with database() as c:
        return dict(datacenters=[dict(x) for x in c.execute("SELECT * FROM datacenters ORDER BY demo, lower(name)")],
                    clusters=[dict(id=x["id"], name=x["name"], datacenter_id=x["datacenter_id"], ha=json.loads(x["ha"] or "{}").get("mode", "off"))
                               for x in c.execute("SELECT * FROM clusters ORDER BY lower(name)")])


@router.post("/datacenters")
def new_datacenter(req: Request, d: dict = Body(), s=Depends(role("admin"))):
    n = text(d, "name", 60)
    with database(write=True) as c:
        _free(c, "datacenters", n)
        i = c.execute("INSERT INTO datacenters(name) VALUES(?)", (n,)).lastrowid
        audit(c, s["name"], ip(req), "Datacenter created", n)
    return dict(id=i)


@router.post("/clusters")
def new_cluster(req: Request, d: dict = Body(), s=Depends(role("admin"))):
    n = text(d, "name", 60)
    with database(write=True) as c:
        cen = _row(c, "datacenters", d.get("datacenter_id"))
        _free(c, "clusters", n, datacenter=cen["id"])
        i = c.execute("INSERT INTO clusters(name,datacenter_id) VALUES(?,?)", (n, cen["id"])).lastrowid
        audit(c, s["name"], ip(req), "Cluster created", f"{n}, in {cen['name']}")
    return dict(id=i)


@router.post("/{type}/{i}/name")
def rename(type: str, i: int, req: Request, d: dict = Body(), s=Depends(role("admin"))):
    if type not in TABLE:
        raise error(404, "Does not exist.")
    n = text(d, "name", 60)
    with database(write=True) as c:
        x = dict(_row(c, TABLE[type], i))
        _free(c, TABLE[type], n, i, x.get("datacenter_id"))
        c.execute(f"UPDATE {TABLE[type]} SET name=? WHERE id=?", (n, i))
        audit(c, s["name"], ip(req), "Name changed", f"{x['name']} is now called {n}")
    return {}


@router.post("/{type}/{i}/erase")
def erase(type: str, i: int, req: Request, s=Depends(role("admin", True))):
    """Servers are not removed from the panel: those of a cluster move to its datacenter, and those of a datacenter become ungrouped."""
    if type not in TABLE:
        raise error(404, "Does not exist.")
    with database(write=True) as c:
        x = _row(c, TABLE[type], i)
        ha_is_off(c, *([r["id"] for r in c.execute("SELECT id FROM clusters WHERE datacenter_id=?", (i,))] if type == "datacenters" else [i]))
        if type == "datacenters":
            c.execute("UPDATE connections SET datacenter_id=NULL, cluster_id=NULL WHERE datacenter_id=?", (i,))
            c.execute("DELETE FROM clusters WHERE datacenter_id=?", (i,))
        else:
            c.execute("UPDATE connections SET cluster_id=NULL WHERE cluster_id=?", (i,))
        c.execute(f"DELETE FROM {TABLE[type]} WHERE id=?", (i,))
        audit(c, s["name"], ip(req), "Datacenter deleted" if type == "datacenters" else "Cluster deleted", x["name"])
    return {}


@router.post("/connections/{cid}/locate")
def locate(cid: int, req: Request, d: dict = Body(), s=Depends(role("admin"))):
    with database(write=True) as c:
        x = c.execute("SELECT * FROM connections WHERE id=?", (cid,)).fetchone()
        if not x:
            raise error(404, "That connection no longer exists.")
        cen = clu = None
        if d.get("cluster_id"):
            clu = _row(c, "clusters", d["cluster_id"])
            cen = _row(c, "datacenters", clu["datacenter_id"])
            o = c.execute("SELECT * FROM connections WHERE cluster_id=? AND id<>? LIMIT 1", (clu["id"], cid)).fetchone()
            if o and o["type"] != x["type"]:
                raise error(409, "A cluster cannot mix ESXi and Proxmox: a VM does not boot as is on the other one. "
                                 "Put them in different clusters of the same datacenter.")
            if o and o["demo"] != x["demo"]:
                raise error(409, "A cluster cannot mix real and simulated servers.")
        elif d.get("datacenter_id"):
            cen = _row(c, "datacenters", d["datacenter_id"])
        if cen and cen["demo"] != x["demo"]:
            raise error(409, "The demo datacenter is only for simulated servers, and real datacenters do not accept them.")
        if x["cluster_id"] != (clu and clu["id"]):
            ha_is_off(c, x["cluster_id"], clu and clu["id"])
        c.execute("UPDATE connections SET datacenter_id=?, cluster_id=? WHERE id=?",
                  (cen and cen["id"], clu and clu["id"], cid))
        audit(c, s["name"], ip(req), "Server moved",
               f"{x['name']}: " + (" > ".join(z["name"] for z in (cen, clu) if z) or "ungrouped"))
    return {}
