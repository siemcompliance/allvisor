"""Changes on servers: they are shown, confirmed, applied and logged.

Preparing changes nothing. Applying reads the server again and requires the plan to still be the one that was shown.
"""
import json
import secrets
import threading
import time
from contextlib import contextmanager

from fastapi import APIRouter, Body, Depends, Request

from . import console, copies, db, esxi_config, esxi_vm, gateway, install, platforms, prepare, pve_config, pve_vm, ssh, jobs
from .auth import LEVEL, error, ip, role
from .datacenters import ha_is_off
from .db import audit, database, leave, pick_up, secret_value

router = APIRouter(prefix="/api")
VALIDITY = 600
SECRETS = ("chap_password", "guest_password")
_running = set()      # the ones this copy is applying
CUTTING = {"vmk_edit", "vmk_delete", "portgroup_edit", "ds_remove", "iscsi_remove", "nic_edit", "switch_edit"}
DAILY = {"vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "snap_create"}     # done by an operator, without repeating the second factor
OPERATOR = DAILY | {"vm_power_off", "vm_reset", "vm_migrate"}
REREAD = {"switch_delete", "portgroup_delete", "ds_remove", "vm_create", "vm_install", "vm_delete", "net_delete"}     # these depend on which VMs exist, powered off ones included

FROM_GATEWAY = {"vm_delete", "vm_unregister", "vm_edit", "disk_remove", "disk_add", "cd_set", "nic_remove", "nic_add", "nic_network", "snap_revert"}


@copies.on_orphans
def _halfway(c, live, homes):
    """Changes whose copy is gone. The ones on an ESXi host go on by themselves there, so they are followed to the end; the others are not repeated."""
    c.execute("DELETE FROM changes WHERE state='prepared' AND created<?", (time.time() - VALIDITY,))
    for r in c.execute("SELECT * FROM changes WHERE state='applying'").fetchall():
        if r["node"] in live and (r["node"] != copies.me.id or r["id"] in _running):
            continue
        x = c.execute("SELECT * FROM connections WHERE id=?", (r["connection_id"],)).fetchone()
        p = json.loads(r["plan"])
        who = f"The copy {copies.name_of(r['node'])} stopped during the change." if db.shared() else "The panel was closed during the change."
        if x and r["first_start"]:       # the VM is starting for the first time: whoever is left waits for it and removes its CD
            c.execute("UPDATE changes SET node=? WHERE id=?", (copies.me.id, r["id"]))
            _running.add(r["id"])
            t = secret_value(c, f"connection:{x['id']}") if x["type"] != "esxi" else None
            threading.Thread(target=_execute, args=(r["id"], dict(x, inv=json.loads(x["inventory"] or "{}")), t, p, {}, r["user"], who), daemon=True).start()
            continue
        if db.shared() and x and x["type"] == "esxi" and not x["demo"] and not p.get("install"):
            c.execute("UPDATE changes SET node=? WHERE id=?", (copies.me.id, r["id"]))
            _running.add(r["id"])
            threading.Thread(target=_execute, args=(r["id"], dict(x, inv=json.loads(x["inventory"] or "{}")), None, p, {}, r["user"], who), daemon=True).start()
            continue
        n, k = len(p["steps"]), r["step"] or 0
        far = f" It had finished {k} of {n} steps; it is not known whether the next one was done." if n > 1 and k < n else ""
        c.execute("UPDATE changes SET state='uncertain', finish=?, output=? WHERE id=?", (time.time(), f"{who}{far} Check the server.", r["id"]))
        if db.shared():
            audit(c, r["user"], None, "Result of a change", f"{r['server_name']}. {p['title']}: unconfirmed. {who}{far}", False)
            if x:
                threading.Thread(target=jobs.refresh, args=(x["id"],), daemon=True).start()


def _connection(cid):
    with database() as c:
        x = c.execute("SELECT * FROM connections WHERE id=?", (cid,)).fetchone()
        if not x:
            raise error(404, "That connection no longer exists.")
        t = secret_value(c, f"connection:{cid}") if x["type"] != "esxi" else None
        s3 = gateway.on_host(c, cid)
    return dict(x, inv=json.loads(x["inventory"] or "{}"), s3=set(s3)), t


def _attempt(f):
    try:
        return f()
    except esxi_config.NotPossible as e:
        raise error(400, str(e))
    except ssh.ConnectionFailure as e:
        raise error(502, str(e))


def _plan_op(x, token, op, d):
    esxi, other = x["type"] == "esxi", platforms.of(x["type"])
    if other:
        if op not in other.OPS:
            raise error(400, f"That operation is not available on {other.NAME} yet.")
        plan = lambda: platforms.plan_op(x, token, op, d)
    elif op in install.OPS:
        plan = lambda: install.plan_op(x, token, d)
    elif op in (esxi_vm if esxi else pve_vm).OPS:
        plan = (lambda: esxi_vm.plan_op(x, op, d)) if esxi else (lambda: pve_vm.plan_op(x, token, op, d))
    elif op in (esxi_config if esxi else pve_config).OPS:
        plan = (lambda: esxi_config.plan_op(x, op, d)) if esxi else (lambda: pve_config.plan_op(x, token, op, d))
    else:
        raise error(400, "That operation does not exist for this server.")
    if op in REREAD:
        jobs.refresh(x["id"])
        x, token = _connection(x["id"])
        if x["error"]:
            raise error(502, x["error"])
    with database() as c:
        s3, its_own = gateway.on_host(c, x["id"]), gateway.protected(c, x["id"], str(d.get("path")))
    if op in ("ds_remove", "storage_remove") and d.get("name") in s3:
        raise error(400, "It is published by an S3 gateway. Remove it from \"S3 buckets\", with its \"Hosts\" button.")
    if its_own and op in FROM_GATEWAY:
        raise error(400, f"This VM is the gateway of the bucket {its_own['bucket']['bucket']} and may have files waiting to upload. Manage it from \"S3 buckets\".")
    p = _attempt(plan)
    if its_own and op in ("vm_shutdown", "vm_power_off", "vm_suspend", "vm_reboot", "vm_reset"):
        p["warnings"].append(f"It is the gateway of the bucket {its_own['bucket']['bucket']}: while it is stopped, the hosts cannot see {its_own['name']}. Files not uploaded yet stay on its disk and continue when it is powered on.")
    if op == "vm_delete" and esxi:
        _on_other(x, str(d.get("path")))
    if p["risk"] or op in CUTTING:
        with database() as c:
            ha_is_off(c, x["cluster_id"])
    return x, token, p


def _on_other(x, path):
    """The same folder, on a shared datastore, may be in use from another server."""
    def _place(i, r):
        v = next((v for v in i.get("vms", []) if v["path"] == r), None)
        return v and (next((d["uuid"] for d in i.get("datastores", []) if d["name"] == v["ds"]), None), v["path"].split("/")[4:-1])
    mine = _place(x["inv"], path)
    with database() as c:
        others = [(r["name"], json.loads(r["inventory"] or "{}")) for r in c.execute("SELECT name,inventory FROM connections WHERE id<>? AND type='esxi' AND demo=?", (x["id"], x["demo"]))]
    for n, i in others:
        if mine and mine[0] and any(_place(i, v["path"]) == mine for v in i.get("vms", [])):
            raise error(400, f"That VM is also registered on {n}, with the same files. Use \"Remove from inventory\" on the server where it is not needed.")


def _sign(p):
    return json.dumps([p["title"], [q["perform"] for q in p["steps"]], p["warnings"], p["confirm"]], ensure_ascii=False, sort_keys=True)


def _view(r, password=False):
    p = json.loads(r["plan"])
    return dict(id=r["id"], connection_id=r["connection_id"], server_name=r["server_name"], type=r["type"], title=p["title"], steps=[dict(text=x["text"], order=x["show"]) for x in p["steps"]], warnings=p["warnings"], risk=p["risk"],
                erases=p["erases"], confirm=p["confirm"], state=r["state"], step=r["step"], user=r["user"], created=r["created"], finish=r["finish"], output=r["output"], demo=r["demo"], no_undo=p.get("no_undo", False), doing=r["doing"] or "", password=bool(password))


@router.get("/connections/{cid}/networks")
def networks(cid: int, s=Depends(role("viewer"))):
    x, t = _connection(cid)
    return _attempt(lambda: platforms.networks(x, t))


@router.get("/connections/{cid}/vm-places")
def vm_places(cid: int, path: str, s=Depends(role("operator"))):
    x, t = _connection(cid)
    return _attempt(lambda: platforms.where(x, t, path))


@router.get("/connections/{cid}/config")
def config(cid: int, s=Depends(role("viewer"))):
    x, t = _connection(cid)
    _attempt(lambda: platforms.not_yet(x, "Managing networks and storage"))
    return _attempt(lambda: esxi_config.read(x) if x["type"] == "esxi" else pve_config.read(x, t))


@router.post("/connections/{cid}/browse")
def browse(cid: int, d: dict = Body(), s=Depends(role("admin"))):
    x, t = _connection(cid)
    if x["type"] != "proxmox":
        raise error(400, "Only needed on Proxmox.")
    return _attempt(lambda: pve_config.browse(x, t, d))


def _can(s, op):
    if op not in OPERATOR and LEVEL[s["role"]] < LEVEL["admin"]:
        raise error(403, "Your role does not allow this action.")


@router.get("/connections/{cid}/vm")
def view_vm(cid: int, path: str, s=Depends(role("viewer"))):
    x, t = _connection(cid)
    return _attempt(lambda: esxi_vm.view(x, path) if x["type"] == "esxi" else pve_vm.view(x, t, path) if x["type"] == "proxmox" else platforms.view(x, t, path))


@router.get("/connections/{cid}/vm-options")
def vm_options(cid: int, node: str = "", s=Depends(role("admin"))):
    x, t = _connection(cid)
    if not x["inv"]:
        raise error(400, "This server has not been read yet. Press \"Refresh\".")
    if platforms.of(x["type"]):
        return dict(_attempt(lambda: platforms.options(x, t, node)), ready=[])
    return dict(_attempt(lambda: esxi_vm.options(x) if x["type"] == "esxi" else pve_vm.options(x, t, node)), ready=install.options())


@router.post("/connections/{cid}/console")
def open_console(cid: int, req: Request, d: dict = Body(), s=Depends(role("operator"))):
    x, t = _connection(cid)
    path = str(d.get("path"))
    v = next((v for v in x["inv"].get("vms", []) if v["path"] == path), None)
    if not v:
        raise error(404, "That VM is no longer on this server.")
    r = _attempt(lambda: console.prepare(x, t, path, s))
    with database(write=True) as c:
        audit(c, s["name"], ip(req), "VM screen opened", f"{x['name']}. {v['name']}")
    return r


@router.post("/connections/{cid}/changes")
def new(cid: int, d: dict = Body(), s=Depends(role("operator"))):
    op, data = str(d.get("op")), {k: v for k, v in dict(d.get("data") or {}).items() if not k.startswith("_")}
    _can(s, op)
    x, t = _connection(cid)
    x, t, p = _plan_op(x, t, op, data)
    password = {k: str(data.pop(k)) for k in SECRETS if data.get(k)}
    data.update(p.get("keep", {}))
    i = secrets.token_hex(8)
    with database(write=True) as c:
        c.execute("DELETE FROM changes WHERE state='prepared' AND created<?", (time.time() - VALIDITY,))
        c.execute("INSERT INTO changes(id,connection_id,server_name,type,data,plan,state,\"user\",created,demo) VALUES(?,?,?,?,?,?,'prepared',?,?,?)",
                  (i, cid, x["name"], op, json.dumps(data), json.dumps(p), s["name"], time.time(), x["demo"]))
        r = c.execute("SELECT * FROM changes WHERE id=?", (i,)).fetchone()
        if password:      # the CHAP secret, until it is applied
            leave(c, f"change:{i}", json.dumps(password), VALIDITY)
    return _view(r)


def _change(c, i):
    r = c.execute("SELECT * FROM changes WHERE id=?", (i,)).fetchone()
    if not r:
        raise error(404, "That change no longer exists. Prepare it again.")
    return r


def _owns(c, r, s):
    """Whoever applied it, or the person whose AI assistant did. Never the assistant."""
    return "ai" not in s and (r["user"] == s["name"] or bool(c.execute('SELECT 1 FROM ai_requests WHERE change_id=? AND "user"=?', (r["id"], s["name"])).fetchone()))


@router.get("/changes/{i}")
def view(i: str, s=Depends(role("viewer"))):
    with database() as c:
        r = _change(c, i)
        mine = _owns(c, r, s) and c.execute("SELECT 1 FROM vault WHERE key=? AND until>?", (f"guest:{i}", time.time())).fetchone()
        return _view(r, mine)


@router.post("/changes/{i}/password")
def guest_password(i: str, req: Request, s=Depends(role("operator", True))):
    """The password the panel made up for a new VM. Only for whoever confirmed the change, and only once."""
    with database(write=True) as c:
        r = _change(c, i)
        p = pick_up(c, f"guest:{i}") if _owns(c, r, s) else None
        if not p:
            raise error(404, "That password is no longer here: it is shown only once, to whoever created the VM, and kept for a week.")
        audit(c, s["name"], ip(req), "Password of a new VM seen", f"{r['server_name']}. {json.loads(r['plan'])['install']['name']}")
    return dict(username=json.loads(r["data"]).get("username"), password=p)


@router.post("/changes/{i}/apply")
def apply(i: str, req: Request, d: dict = Body(), s=Depends(role("operator"))):
    with database() as c:
        r = _change(c, i)
    _can(s, r["type"])
    if r["type"] not in DAILY:
        role("operator", True)(req)
    old = json.loads(r["plan"])
    if r["state"] != "prepared" or r["user"] != s["name"]:
        raise error(409, "That change can no longer be applied. Prepare it again.")
    if time.time() - r["created"] > VALIDITY:
        raise error(409, "More than 10 minutes have passed. Prepare the change again.")
    if old["confirm"] and str(d.get("confirmation", "")).strip() != old["confirm"]["text"]:
        raise error(400, "What you typed does not match. " + old["confirm"]["asks"])
    x, t = _connection(r["connection_id"])
    with database(write=True) as c:
        kept = pick_up(c, f"change:{i}")
        if kept:
            leave(c, f"change:{i}", kept, VALIDITY)
    password = json.loads(kept or "{}")
    x, t, p = _plan_op(x, t, r["type"], {**json.loads(r["data"]), **password})
    if _sign(p) != _sign(old):
        raise error(409, "The server has changed since you prepared this. Review it again before applying.")
    with _attending(i), copies.note() as c:
        vm = json.loads(r["data"]).get("path")       # two different VMs can change at once; server settings, one at a time
        for y in c.execute("SELECT data FROM changes WHERE connection_id=? AND state='applying'", (x["id"],)):
            other_one = json.loads(y["data"]).get("path")
            if not vm or not other_one or vm == other_one:
                raise error(409, "Another change is already being applied to " + ("this VM." if vm and vm == other_one else "this server."))
        name = next((v["name"] for v in x["inv"].get("vms", []) if v["path"] == vm), None)
        if any(not vm or y["vm"] == name for y in c.execute("SELECT vm FROM jobs WHERE (state='running' OR (lost IS NOT NULL AND reviewed IS NULL)) AND (source_id=? OR target_id=?)", (x["id"], x["id"]))):
            raise error(409, "A migration or a measurement is running on this server, or stopped without anyone having reviewed it.")
        if p["risk"] or r["type"] in CUTTING:
            ha_is_off(c, x["cluster_id"])
        if not c.execute("UPDATE changes SET state='applying', node=? WHERE id=? AND state='prepared'", (copies.me.id, i)).rowcount:
            raise error(409, "That change is already being applied.")
        mark = copies.me.id
        c.execute("DELETE FROM vault WHERE key=?", (f"change:{i}",))
        audit(c, s["name"], ip(req), "Change on a server", f"{x['name']}. {p['title']}: " + " | ".join(q["show"] for q in p["steps"]))
    threading.Thread(target=_execute, args=(i, x, t, p, password, s["name"], None, mark, json.loads(r["data"])), daemon=True).start()
    return {}


@contextmanager
def _attending(i):
    """From before it is noted down, so that nobody takes it for abandoned."""
    _running.add(i)
    try:
        yield
    except BaseException:
        _running.discard(i)
        raise


FINAL = {"done": "applied", "failed": "failed and was undone", "undone": "contact was lost and it was undone", "uncertain": "unconfirmed"}


def _execute(i, x, token, p, password, user, follow=None, mark=None, data=None):
    """follow: another copy started it and is gone; only how it ends is looked at."""
    mark = mark or copies.me.id

    def progress(n, text=""):
        try:
            with database(write=True) as c:
                c.execute("UPDATE changes SET step=? WHERE id=?", (n, i))
        except db.Unavailable:      # what is already under way on the server goes on
            pass
        if text:
            notes.append(text)
    last = [0, ""]

    def say(t):
        """What it is doing inside a long step. At most, every two seconds."""
        if t == last[1] or t and time.time() - last[0] < 2:
            return
        last[:] = time.time(), t
        try:
            with database(write=True) as c:
                c.execute("UPDATE changes SET doing=? WHERE id=?", (t, i))
        except db.Unavailable:
            pass
    notes = [follow] if follow else []
    try:
        with copies.working(mark):
            if p.get("install"):
                state, text = install.run(i, x, token, p, data, password.get("guest_password", ""), progress, say, bool(follow))
            elif platforms.of(x["type"]):
                state, text = platforms.execute(x, token, p["steps"], progress, p.get("limit", 900))
            elif x["type"] != "esxi":
                state, text = pve_config.execute(x, token, p["steps"], progress, p.get("limit", 900))
            else:
                state, text = _esxi(i, x, p, password.get("chap_password", ""), progress, bool(follow))
        if state == "done" and "rescan_now" in p["then"]:
            notes += _the_others(x)
    except copies.NotSigned as e:
        state, text = "uncertain", f"{e} Check the server."
    except Exception as e:
        state, text = "uncertain", f"The change could not be followed to the end: {e if isinstance(e, ssh.ConnectionFailure) else type(e).__name__}"
    text = "\n".join(filter(None, [text, *notes]))
    for v in password.values():
        text = text.replace(v, "••••")
    try:
        for k in {x["id"], *(q["perform"]["server"] for q in p["steps"] if isinstance(q["perform"], dict) and "place" in q["perform"] and q["perform"].get("server"))}:       # and the one where a VM has gone
            jobs.refresh(k)
    finally:
        def put(c):
            if not c.execute("UPDATE changes SET state=?, finish=?, output=?, doing='' WHERE id=? AND node=? AND state IN ('applying','uncertain')", (state, time.time(), text[-4000:], i, mark)).rowcount:
                return      # another copy took charge of it
            audit(c, user, None, "Result of a change", f"{x['name']}. {p['title']}: {'failed' if p.get('no_undo') and state == 'failed' else FINAL[state]}." + (f" {text[:300]}" if text else ""), state == "done")
        db.persist(put)
        _running.discard(i)


def _the_others(x):
    """The other servers in the cluster only see a new shared LUN after they rescan."""
    if not x["cluster_id"]:
        return []
    with database() as c:
        others = [dict(y) for y in c.execute("SELECT * FROM connections WHERE cluster_id=? AND id<>? AND type='esxi'", (x["cluster_id"], x["id"]))]
    r = []
    for y in others:
        try:
            with esxi_config.session(y) as s:
                rc, _ = s.sh(esxi_config.RESCAN, 180)
            r.append(f"{y['name']}: " + ("datastore list updated." if not rc else "could not rescan its datastores."))
        except ssh.ConnectionFailure as e:
            r.append(f"{y['name']}: could not be told ({e})")
        jobs.refresh(y["id"])
    return r


def _esxi(i, x, p, password, progress, follow=False):
    D = f"/tmp/.panel-change-{i}"
    read = f"cat {D}/state 2>/dev/null; echo @@; cat {D}/step 2>/dev/null; echo @@; tail -c 1500 {D}/out 2>/dev/null; echo @@; tail -c 800 {D}/undo 2>/dev/null"
    script = (f"SECRET={esxi_config.q(password)}\n" if password else "") + esxi_config.script(i, p["steps"], p["risk"])
    try:
        if follow:
            raise ssh.ConnectionFailure("already started")
        with esxi_config.session(x) as s:
            if db.shared() and not x["demo"]:      # an order that arrives late, because this copy froze, is discarded there
                now = s.sh("date +%s")[1].split()
                if now and now[-1].isdigit():
                    script = f"[ $(date +%s) -le {int(now[-1]) + max(1, int(copies.START))} ] || exit 0\n" + script
            copies.start()
            out_path = s.sh(script)[1]
        if "BEGINS" not in out_path:
            return "failed", "The server did not let the change start. Nothing was done."
    except ssh.ConnectionFailure:
        pass        # it may have started: the state will tell
    t0, seen, cur, since = time.time(), None, "", None
    limit = esxi_config.WAIT + 120 if p["risk"] else p.get("limit", 1200)
    while time.time() - t0 < limit:
        try:
            with esxi_config.session(x) as s:    # always over a new connection
                while time.time() - t0 < limit:
                    cur, step, out_path, des = [b.strip() for b in (s.sh(read, 20)[1].split("@@") + [""] * 4)[:4]]
                    seen = time.time()
                    if step.isdigit():
                        progress(int(step))
                    if cur == "DONE" and since is None:
                        since = seen           # this connection may come from before the change, or the cut may take a moment to be felt
                        break
                    if cur == "DONE":          # signed in again a while after the change: the network still works
                        s.sh(f"touch {D}/ok", 20)
                    elif cur:
                        s.sh(f"sleep 1; rm -rf {D}", 20)
                        if cur == "CONFIRMED":
                            return "done", ""
                        if cur == "UNDONE":
                            return "undone", "The panel could not get back into the server after the change, and the server undid it on its own." + (f"\n{des or out_path}" if des or out_path else "")
                        return "failed", (out_path or "The server gave no reason.") + (f"\nWhile undoing: {des}" if des else "")
                    elif not step and seen - t0 > 30 and "NO" in s.sh(f"[ -d {D} ] || echo NO", 20)[1]:
                        return ("uncertain", "The server no longer keeps any trace of it: it had either finished or not started.") if follow else ("failed", "The change never started.")
                    time.sleep(1)
            if cur == "DONE":
                time.sleep(esxi_config.SETTLE)
        except ssh.ConnectionFailure:
            time.sleep(2)
    return "uncertain", "The server has not responded again. Check it from its console." if p["risk"] else "The change did not finish in time. Check it on the server."


# ---------- Proxmox permissions ----------
@router.get("/connections/{cid}/permissions")
def view_permissions(cid: int, s=Depends(role("admin"))):
    x, t = _connection(cid)
    if x["type"] != "proxmox":
        raise error(400, "Only needed on Proxmox.")
    return dict(user=x["user"], has=_attempt(lambda: pve_config.permissions(x, t)), ready=pve_config.PERMISSIONS,
                order=pve_config.permissions_command(x["user"]), remove=pve_config.permissions_command(x["user"], True))


@router.post("/connections/{cid}/permissions")
def set_permissions(cid: int, req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    from .main import _server_password, _with_password
    x, t = _connection(cid)
    if x["type"] != "proxmox":
        raise error(400, "Only needed on Proxmox.")
    remove = bool(d.get("remove"))
    if x["demo"]:
        from .demo import pve
        pve.permissions(not remove)
        done = ["Permissions changed on the simulated Proxmox."]
    else:
        password, u = _server_password(d), str(d.get("root_user") or "root@pam")[:100]
        done = _with_password(req, x["address"], lambda: pve_config.expand(prepare._PVE(x, u, password, str(d.get("otp") or "")[:60]), x["user"], remove))
    has = _attempt(lambda: pve_config.permissions(x, t))
    with database(write=True) as c:
        audit(c, s["name"], ip(req), "Proxmox permissions " + ("withdrawn_all" if remove else "granted"), f"{x['name']}. " + " ".join(done))
    return dict(has=has, done=done)
