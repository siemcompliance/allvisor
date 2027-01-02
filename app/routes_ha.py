"""High availability API."""
import json
import re
import threading
import time

from fastapi import APIRouter, Body, Depends, Request

from . import copies, demo, ha, redfish, ssh, jobs
from .auth import error, ip, role, text
from .datacenters import _row
from .db import audit, database, save_secret, shared

router = APIRouter(prefix="/api")
_acting = threading.Lock()


def _requirements(hosts, dss, prio):
    """-> list of {ok, auto, text}. auto: only needed for automatic mode."""
    r = []
    put = lambda ok, t, auto=False: r.append(dict(ok=bool(ok), auto=auto, text=t))
    esx = [x for x in hosts if x["type"] == "esxi"]
    put(len(esx) > 1, "At least two ESXi hosts in the cluster." if len(esx) < 2 else f"{len(esx)} ESXi hosts in the cluster.")
    bad = [x["name"] for x in hosts if x["error"]]
    put(not bad, f"With an error: {', '.join(bad)}." if bad else "All the servers respond.")
    put(dss, f"Storage seen by all of them: {', '.join(hosts[0]['ds'][u] for u in dss)}." if dss else "There is no storage that all the servers see.")
    missing = lambda k: [x["name"] for x in hosts if not x["ha"].get(k)]
    m = missing("sees_network")
    put(not m, "The servers see each other over the network." if not m else f"Not verified that the others see {', '.join(m)} over the network.", True)
    m = missing("sees_heartbeat")
    put(not m, "The heartbeat on the shared storage advances." if not m else f"Heartbeat not verified for {', '.join(m)}.", True)
    m = [f"{x['name']}: {x['ha'].get('bmc_state') or ('not checked yet' if x['demo'] or x['ha'].get('bmc_address') else 'not configured')}"
         for x in hosts if x["ha"].get("bmc_state") != "ok"]
    put(not m, "Every server can be powered off through its controller." if not m else "Management controller (iDRAC, iLO…). " + "; ".join(m) + ".", True)
    return r


def _cluster(c, i):
    f = _row(c, "clusters", i)
    return f, ha.config_of(f), ha.load(c, i)


def _incident(r):
    y = dict(r)
    y["plan"], y["evidence"] = json.loads(r["plan"] or "[]"), json.loads(r["evidence"] or "[]")
    return y


@router.get("/ha/alerts")
def alerts(s=Depends(role("viewer"))):
    with database() as c:
        return [_incident(r) for r in c.execute(f"SELECT * FROM incidents WHERE state IN {ha.OPEN_ONES} ORDER BY created")]


@router.get("/ha/{i}")
def view(i: int, s=Depends(role("viewer"))):
    with database() as c:
        _, cfg, hosts = _cluster(c, i)
        prio = ha.priorities(c, i)
        inc = [_incident(r) for r in c.execute("SELECT * FROM incidents WHERE cluster_id=? ORDER BY id DESC LIMIT 20", (i,))]
    dss = ha.commons(hosts)
    vms = []
    for x in hosts:
        on = set(ha.all_on(x))
        see = {u for y in hosts if y["id"] != x["id"] for u in y["ds"]}
        for k, v in ha.vms_of(x).items():
            vms.append(dict(vm=k, name=v["name"], server_name=x["name"], powered_on=k in on, priority=prio.get(k, "medium"),
                            protected=k.split("/", 1)[0] in see))
    return dict(**{k: cfg[k] for k in ("mode", "wait")}, on_postgresql=shared(), several=bool(copies.me.others), requirements=_requirements(hosts, dss, prio) if hosts else [], incidents=inc,
                vms=sorted(vms, key=lambda v: v["name"].lower()),
                hosts=[dict(id=x["id"], name=x["name"], demo=x["demo"], maintenance=x["maintenance"],
                            state=x["ha"].get("state") if cfg["mode"] != "off" else None, detail=x["ha"].get("detail"), seen=x["ha"].get("seen"),
                            bmc=dict(address=x["ha"]["bmc_address"], user=x["ha"]["bmc_user"]) if x["ha"].get("bmc_address") else None,
                            bmc_state=x["ha"].get("bmc_state"), failure=demo.failure(x["address"]) if x["demo"] else None,
                            if_down=ha.plan_op(x, hosts, prio)) for x in hosts])


@router.post("/ha/{i}")
def configure(i: int, req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    mode, wait = d.get("mode"), d.get("wait", 60)
    if mode not in ha.MODES or not isinstance(wait, int) or not 30 <= wait <= 900:
        raise error(400, "Check the mode and the wait (between 30 and 900 seconds).")
    if mode != "off" and not d.get("accept_database"):
        with database() as c:
            hosts = _cluster(c, i)[2]
        vm = ha.database_inside(hosts)
        if vm:
            raise error(409, f"The panel's own database runs on the VM \"{vm}\" of this cluster. If the server that carries it fails, the panel stops with it and starts nothing, not even that VM.", "database")
    with database(write=True) as c:
        f, cfg, hosts = _cluster(c, i)
        if mode != "off":
            missing = [r["text"] for r in _requirements(hosts, ha.commons(hosts), {}) if not r["ok"] and (mode == "auto" or not r["auto"])] \
                if hosts else ["The cluster is empty."]
            if any(x["type"] != "esxi" for x in hosts):
                missing = ["Proxmox clusters have their own high availability: enable it in Proxmox." if any(x["type"] == "proxmox" for x in hosts) else "The panel only offers high availability between ESXi hosts for now."]
            if missing:
                raise error(409, ("Missing for automatic mode: " if mode == "auto" else "It cannot be enabled yet. ") + " ".join(missing))
        elif c.execute("SELECT 1 FROM incidents WHERE cluster_id=? AND state IN ('isolating','starting')", (i,)).fetchone():
            raise error(409, "The panel is starting VMs right now. Wait for it to finish.")
        c.execute("UPDATE clusters SET ha=? WHERE id=?", (json.dumps(dict(mode=mode, wait=wait, **(dict(to_clean=True) if mode == "off" and cfg["mode"] != "off" else {}))), i))
        if mode == "off":
            c.execute("UPDATE incidents SET state='closed', finish=?, reason='HA turned off.' WHERE cluster_id=? AND state='waiting'", (time.time(), i))
        audit(c, s["name"], ip(req), "HA configured", f"{f['name']}: {mode}, {wait} s")
    if mode == "off" and cfg["mode"] != "off" and copies.leads() and not copies.me.others:      # with several, the one that watches does it, and the balancer does not wait
        ha.stop(i, hosts)
    return {}


@router.post("/ha/{i}/priority")
def priority(i: int, req: Request, d: dict = Body(), s=Depends(role("admin"))):
    vm, p = text(d, "vm", 600), d.get("priority")
    if p not in ha.PRIORITY:
        raise error(400, "That priority does not exist.")
    with database(write=True) as c:
        _row(c, "clusters", i)
        c.execute("INSERT INTO ha_vms(cluster_id,vm,priority) VALUES(?,?,?) ON CONFLICT(cluster_id,vm) DO UPDATE SET priority=excluded.priority", (i, vm, p))
        audit(c, s["name"], ip(req), "HA: priority", f"{vm.rsplit('/', 1)[-1]}: {p}")
    return {}


@router.post("/connections/{cid}/maintenance")
def maintenance(cid: int, req: Request, d: dict = Body(), s=Depends(role("admin"))):
    with database(write=True) as c:
        x = c.execute("SELECT * FROM connections WHERE id=?", (cid,)).fetchone()
        if not x:
            raise error(404, "That connection no longer exists.")
        c.execute("UPDATE connections SET maintenance=? WHERE id=?", (int(bool(d.get("yes"))), cid))
        audit(c, s["name"], ip(req), "Maintenance " + ("enabled" if d.get("yes") else "finished"), x["name"])
    return {}


# ---------- management controller ----------
def _bmc(d):
    addr = text(d, "address", 253).lower()
    if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", addr):
        raise error(400, "The address must be a name or an IP, without https:// or slashes.")
    p = d.get("port", 443)
    if not str(p).isdigit() or not 0 < int(p) < 65536:
        raise error(400, "Check the port.")
    return addr, int(p)


@router.post("/bmc/identity")
def bmc_identity(d: dict = Body(), s=Depends(role("admin"))):
    try:
        return dict(fingerprint=ha.redfish._open(*_bmc(d))[1])
    except ssh.ConnectionFailure as e:
        raise error(502, str(e))


@router.post("/connections/{cid}/bmc")
def bmc_save(cid: int, req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    addr, p = _bmc(d)
    b = dict(address=addr, port=p, user=text(d, "user", 100), password=text(d, "password", 256), fingerprint=text(d, "fingerprint", 100))
    with database() as c:
        x = c.execute("SELECT * FROM connections WHERE id=? AND type='esxi' AND demo=0", (cid,)).fetchone()
    if not x:
        raise error(404, "That ESXi host no longer exists.")
    x = dict(x, inv=json.loads(x["inventory"] or "{}"))
    try:
        m = redfish.system(b)
    except ssh.ConnectionFailure as e:
        raise error(502, str(e))
    if not ha.same_machine(m["series"], x):
        mine = ((x["inv"].get("machines") or [{}])[0].get("serial")) or "not read: press Refresh on the server"
        raise error(409, f"This controller belongs to another machine. Its serial number is {' or '.join(m['series']) or 'unknown'} and the one of {x['name']} is {mine}. "
                         "It has not been saved, because the panel could power off the wrong server.")
    if not m["target"]:
        raise error(409, "This controller does not allow the server to be powered off through Redfish.")
    with database(write=True) as c:
        ha._host(c, cid, bmc_address=addr, bmc_port=p, bmc_user=b["user"], bmc_fingerprint=b["fingerprint"], bmc_system=m["system"], bmc_state="ok")
        save_secret(c, f"bmc:{cid}", b["password"])
        audit(c, s["name"], ip(req), "Controller configured", f"{x['name']}: {addr}")
    return dict(model=m["model"], state=m["state"])


@router.post("/connections/{cid}/bmc/remove")
def bmc_remove(cid: int, req: Request, s=Depends(role("admin", True))):
    with database(write=True) as c:
        ha._host(c, cid, bmc_address=None, bmc_user=None, bmc_fingerprint=None, bmc_system=None, bmc_state=None)
        c.execute("DELETE FROM secrets WHERE key=?", (f"bmc:{cid}",))
        audit(c, s["name"], ip(req), "Controller removed", str(cid))
    return {}


# ---------- deciding on an incident ----------
@router.post("/incidents/{iid}/bring_up")
def bring_up(iid: int, req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    """A person decides. If there is a controller, it has the last word; if not, their declaration counts, unless something contradicts it."""
    with _acting:
        with database() as c:
            i = c.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone()
            if not i or i["state"] not in ("waiting", "partial"):
                raise error(409, "This alert no longer accepts that action.")
            f, cfg, hosts = _cluster(c, i["cluster_id"])
            x = next((h for h in hosts if h["id"] == i["connection_id"]), None)
            b = x and ha.bmc(c, x)
        if not x or d.get("name") != i["server_name"]:
            raise error(400, "Type the server's name exactly.")
        via_bmc = bool(b) and not d.get("declared_off")
        if not via_bmc:
            if d.get("declared_off") is not True:
                raise error(400, "First you have to check that the server is off.")
            if ha.probe_all(x)[0] != "silent":
                raise error(409, f"{x['name']} responds: it is on. Nothing is started.")
            alive_ones = {h["id"] for h in hosts if h["id"] != x["id"] and ha.probe_all(h)[0] == "alive"}
            view, pr = ha.evaluate(x, hosts, alive_ones, ha.commons(hosts)[:2])
            if view in ("panel", "isolated"):
                raise error(409, " ".join(pr) + " Nothing is started: the VM would end up running in two places.")
        mark = ha.claim(iid, ("waiting", "partial"))
        if not mark:
            raise error(409, "The panel is already acting on this alert.")
        with database(write=True) as c:
            if not via_bmc:
                c.execute("UPDATE incidents SET off_state=? WHERE id=?", (f"declared by {s['name']}", iid))
            audit(c, s["name"], ip(req), "HA: start on other servers", x["name"]
                   + (": with power-off by the controller" if via_bmc else ": declares having checked that it is off"))

    threading.Thread(target=ha.act_now, args=(iid, x, s["name"], mark, not via_bmc), daemon=True).start()
    return {}


@router.post("/incidents/{iid}/close")
def close(iid: int, req: Request, s=Depends(role("admin", True))):
    with database(write=True) as c:
        i = c.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone()
        if not i or i["state"] not in ("partial", "duplicated"):
            raise error(409, "This alert closes by itself when the server comes back.")
        if i["state"] == "partial":
            c.execute("UPDATE incidents SET state='done' WHERE id=?", (iid,))
        else:
            c.execute("UPDATE incidents SET state='done', reason='' WHERE id=?", (iid,))   # it is checked again in the next cycle
        audit(c, s["name"], ip(req), "HA: alert reviewed", i["server_name"])
    return {}


@router.post("/demo/failure")
def demo_failure(req: Request, d: dict = Body(), s=Depends(role("admin"))):
    with database(write=True) as c:
        x = c.execute("SELECT * FROM connections WHERE id=? AND demo=1 AND type='esxi'", (d.get("connection"),)).fetchone()
        if not x or d.get("failure") not in demo.FAILURES:
            raise error(400, "Failures are only simulated on the demonstration servers.")
        demo.set_failure(x["address"], d["failure"], bool(d.get("no_bmc")))
        audit(c, s["name"], ip(req), "Simulated failure", f"{x['name']}: {demo.FAILURES[d['failure']] or 'recovered'}")
    jobs.refresh(x["id"])
    return {}
