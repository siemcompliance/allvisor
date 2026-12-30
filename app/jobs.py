"""Checks, measurements and migrations: launch, follow and close."""
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid

from . import config, copies, demo, esxi, gateway, platforms, proxmox, ssh, system
from .db import audit, database, secret_value, shared

MIGRATOR = config.ROOT_DIR / "app" / "migrator.py"
CRITICAL = ("pause", "withdraw_source", "boot_order", "undetermined")
REVIEW_AFTER = 15 * 60      # a lost migration may go on by itself for a while: until then nobody can call it reviewed
TEXT = {"check": "Check", "measure": "Speed measurement", "migrate": "Migration"}


def folder(tid):
    return config.DATA_DIR / "jobs" / tid


def _journal_dir(is_demo):
    return config.DATA_DIR / ("journal-demo" if is_demo else "journal")


def journal_file(vm, is_demo):
    return _journal_dir(is_demo) / (re.sub(r"[^\w.-]", "_", vm) + ".jsonl")


def launch(tid, type, a, b, vm, op):
    base = [sys.executable, str(MIGRATOR)]
    if type == "measure":
        order = base + ["measure", f"--host={ssh.target(a)}", f"--datastore={op['datastore']}",
                        f"--ram-gb={op['ram_gb']}"]
    else:
        order = base + ["migrate", f"--source={ssh.target(a)}", f"--target={ssh.target(b)}", f"--vm={vm}",
                        f"--journal={_journal_dir(a['demo'])}"]
        if op.get("target_datastore"):
            order.append(f"--target-datastore={op['target_datastore']}")
        if type == "migrate":
            order.append("--execute")
            if shared():      # it does not begin the pause without this copy being in contact with the others
                order += [f"--permit={folder(tid) / 'permit'}", f"--permit-seconds={copies.ALONE:g}"]
    if not a["demo"]:
        ssh.write_known_hosts()      # another copy may have added the server
    d = folder(tid)
    d.mkdir(mode=0o700)
    (d / "permit").touch()
    (d / "spec.json").write_text(json.dumps(dict(order=order, demo=bool(a["demo"]), bin=str(demo.BIN))))
    p = subprocess.Popen([sys.executable, "-m", "app.runner", str(d)], stdin=subprocess.PIPE,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=config.ROOT_DIR,
                         text=True, **system.DETACHED)
    p.stdin.write("" if a["demo"] else ssh.private_key())
    p.stdin.close()
    threading.Thread(target=p.wait, daemon=True).start()


def create(c, type, a, b, vm, op, user):
    tid = uuid.uuid4().hex
    c.execute("INSERT INTO jobs(id,type,source_id,target_id,source,target,vm,options,demo,home,state,\"user\",created)"
              " VALUES(?,?,?,?,?,?,?,?,?,?,'running',?,?)",
              (tid, type, a["id"], b["id"] if b else None, a["name"], b["name"] if b else None, vm,
               json.dumps(op), a["demo"], copies.me.home, user, time.time()))
    return tid


def mine(t):
    """Is it running on this computer? Its files are here; those of the others are read from the database."""
    return not t["home"] or t["home"] == copies.me.home


def _from_other(t, k):
    with database() as c:
        r = c.execute("SELECT * FROM job_files WHERE job_id=?", (t["id"],)).fetchone()
    return (r and r[k]) or ""


def _journal(t):
    if not mine(t):
        return _from_other(t, "journal")
    f = journal_file(t["vm"], t["demo"])
    return f.read_text() if f.exists() else ""


def steps(t):
    """Steps the migrator recorded in its journal during this job."""
    if t["type"] != "migrate":
        return []
    r = []
    for l in _journal(t).splitlines():
        try:
            x = json.loads(l)
        except ValueError:
            continue
        if x["at"] >= t["created"] and x["at"] <= (t["finish"] or 9e12) + 5:
            r.append(x)
    return r


def output(t):
    if not mine(t):
        return _from_other(t, "output")
    f = folder(t["id"]) / "output.log"
    return f.read_text(errors="replace") if f.exists() else ""


def _result(t, text):
    r = {}
    if t["type"] == "check":
        m = re.search(r"([\d.]+) GB of RAM, (shared datastore|local disks)", text)
        if m:
            r = dict(ram_gb=float(m[1]), shared=m[2] == "shared datastore")
    elif t["type"] == "measure":
        m = re.search(r": ([\d.]+) GB/s\.", text)
        if m:
            r = dict(gbs=float(m[1]))
    else:
        for p in steps(t):
            if p["step"] == "completed":
                r = dict(pause=p["pause"], stages=p["stages"])
        r["rollback_plan"] = "keeps running" in text
    r["problems"] = re.findall(r"^  - (.+)$", text, re.M)
    return r


def foresee(ram_gb, shared, gbs, is_demo, separate_memory=False):
    """Expected downtime in seconds (minimum, maximum). It is a calculation, not a measurement.

    Saving the RAM to the datastore + about 2 s of ESXi commands; with local
    disks, also sending the memory and the last changes over the network.
    """
    if separate_memory:
        gbs = None
    slow, fast = (gbs * 0.8, gbs * 1.15) if gbs else (0.11, 2.8)
    mn, mx = ram_gb / fast + 1, ram_gb / slow + 3
    if not shared:
        slow_network, fast_network = (0.8, 1.15) if is_demo else (0.08, 1.1)
        mn += (ram_gb + 0.06) / fast_network
        mx += (ram_gb + 0.06) / slow_network + 3
    return dict(min=round(mn), max=round(mx), measured=bool(gbs), shared=shared)


def refresh(cid):
    with database() as c:
        conn = c.execute("SELECT * FROM connections WHERE id=?", (cid,)).fetchone()
        token = secret_value(c, f"connection:{cid}") if conn and conn["type"] != "esxi" else None
    if not conn:
        return
    inv = err = None
    try:
        inv = (esxi.inventory(conn) if conn["type"] == "esxi"
               else proxmox.inventory(conn, token) if conn["type"] == "proxmox" else platforms.of(conn["type"]).inventory(conn, token))
    except ssh.ConnectionFailure as e:
        err = str(e)
    except Exception as e:
        err = f"Unexpected reply from the server: {type(e).__name__}: {e}"
    with database(write=True) as c:
        if inv:
            s3 = gateway.on_host(c, cid)
            for d in inv.get("datastores", []):
                if (d.get("common") or d["name"]) in s3:
                    d["s3"] = True
            c.execute("UPDATE connections SET inventory=?, updated=?, error=NULL WHERE id=?",
                      (json.dumps(inv), time.time(), cid))
        else:
            c.execute("UPDATE connections SET error=? WHERE id=?", (err, cid))


def _dead(tid):
    """The runner holds a lock while it lives; if it is free, it no longer exists."""
    f = folder(tid) / "latch"
    if not f.exists():
        return True
    with open(f) as h:
        return system.lock(h)


_sent = {}      # job -> size of what the other copies already have of it


def _share(t):
    """If this computer goes down, the others need to know how far it got."""
    f = folder(t["id"]) / "output.log"
    size = (f.stat().st_size if f.exists() else 0, len(steps(t)))
    if _sent.get(t["id"]) == size:
        return
    lines = "".join(json.dumps(x) + "\n" for x in steps(t))
    with database(write=True) as c:
        c.execute("INSERT INTO job_files(job_id,output,journal) VALUES(?,?,?) ON CONFLICT(job_id) DO UPDATE SET output=excluded.output, journal=excluded.journal", (t["id"], output(t), lines))
    _sent[t["id"]] = size


@copies.on_orphans
def _lost(c, live, homes):
    """Jobs of a computer that no longer signs in. They are not repeated: its migrator may even be still running."""
    if not shared():
        return
    for t in c.execute("SELECT j.*, f.journal FROM jobs j LEFT JOIN job_files f ON f.job_id=j.id WHERE j.state='running'").fetchall():
        if not t["home"] or t["home"] in homes:
            continue
        last = [json.loads(l) for l in (t["journal"] or "").splitlines()][-1:]
        step = last[0]["step"] if last else ""
        if t["type"] != "migrate":
            state = "interrupted"
        elif step == "completed":
            state = "correct"
        elif step in ("cancelled_before_pause", "rollback_plan"):
            state = "failed"
        else:
            state = "halted"
        c.execute("UPDATE jobs SET state=?, lost=?, finish=?, result=? WHERE id=?",
                  (state, step or "nothing", time.time(), json.dumps(dict(problems=[], **({k: last[0][k] for k in ("pause", "stages")} if state == "correct" else {}))), t["id"]))
        audit(c, t["user"], None, f"{TEXT[t['type']]} without news", f"{t['vm'] or json.loads(t['options']).get('datastore')}: {t['source']}" + (f" → {t['target']}" if t["target"] else "")
              + f". The copy of the panel that was doing it has stopped responding. Last known step: {step or 'none'}.", False)


def close_finished():
    with database() as c:
        alive_ones = [t for t in c.execute("SELECT * FROM jobs WHERE state='running' OR (lost IS NOT NULL AND reviewed IS NULL) OR to_archive=1").fetchall() if mine(t)]
    for t in alive_ones:
        if t["to_archive"]:      # reviewed from another copy; the journal is here
            if (folder(t["id"]) / "finish").exists() or _dead(t["id"]):
                archive_journal(t["vm"], t["demo"])
                with database(write=True) as c:
                    c.execute("UPDATE jobs SET to_archive=0 WHERE id=?", (t["id"],))
            continue
        if not folder(t["id"]).exists():
            continue
        if t["lost"] and not (folder(t["id"]) / "finish").exists() and not _dead(t["id"]):      # it was going on without the others knowing
            with database(write=True) as c:
                c.execute("UPDATE jobs SET state='running', lost=NULL, finish=NULL, result=NULL WHERE id=?", (t["id"],))
        if shared():
            if copies.healthy():
                (folder(t["id"]) / "permit").exists() and os.utime(folder(t["id"]) / "permit")
            _share(t)
        f = folder(t["id"]) / "finish"
        if not f.exists():
            if time.time() - t["created"] < 15 or not _dead(t["id"]) or f.exists():
                continue
            p = steps(t)
            state = "halted" if p and p[-1]["step"] in CRITICAL else "interrupted"
        else:
            state = {"0": "correct", "2": "halted"}.get(f.read_text().strip(), "failed")
            p = steps(t)
            if state == "failed" and p and p[-1]["step"] in CRITICAL:
                state = "halted"
        r = _result(t, output(t))
        with database(write=True) as c:
            c.execute("UPDATE jobs SET state=?, lost=NULL, finish=?, result=? WHERE id=?",
                      (state, time.time(), json.dumps(r), t["id"]))
            if t["type"] == "measure" and r.get("gbs"):
                c.execute("INSERT INTO speeds(connection_id,datastore,gbs,measured) SELECT id,?,?,? FROM connections WHERE id=?"
                          " ON CONFLICT(connection_id,datastore) DO UPDATE SET gbs=excluded.gbs, measured=excluded.measured",
                          (json.loads(t["options"])["datastore"], r["gbs"], time.time(), t["source_id"]))
            audit(c, t["user"], None, f"{TEXT[t['type']]} finished",
                   f"{t['vm'] or json.loads(t['options']).get('datastore')}: {t['source']}"
                   + (f" → {t['target']}" if t["target"] else "") + f". Result: {state}", state == "correct")
        if t["type"] == "migrate":
            for i in (t["source_id"], t["target_id"]):
                threading.Thread(target=refresh, args=(i,), daemon=True).start()


def watch():
    while True:
        try:
            close_finished()
        except Exception as e:
            print("Job watcher:", repr(e), file=sys.stderr, flush=True)
        time.sleep(1)


def archive_journal(vm, is_demo):
    f = journal_file(vm, is_demo)
    if f.exists():
        os.replace(f, f.with_suffix(f".reviewed-{int(time.time())}"))
