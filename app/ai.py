"""AI assistants: their accesses, what they may do without asking, and the requests a person approves.

An assistant never gets more than its user: it goes through the same API, with the same checks, under a name of its own.
What it asks for is prepared and shown to a person, who sees the exact plan and applies it with their own session and second factor.
Nothing here trusts what the assistant says, because what it reads (names, notes, messages of the servers) may carry orders from others.
"""
import hashlib
import json
import re
import secrets
import time
from urllib.parse import quote, unquote

import anyio
from anyio.from_thread import run as from_thread
from fastapi import APIRouter, Body, Depends, Request, Response

from . import closing, config, copies, db, directory, gateway
from .auth import LEVEL, error, ip, role, text
from .db import audit, database, save_setting, secret_value, setting

router = APIRouter(prefix="/api/ai")
# What an administrator may let the assistants do without asking. Whatever is not here always waits for a person.
ALLOWABLE = {
    "power_on": ("Power on VMs and take snapshots", {"vm_power_on", "snap_create"}),
    "power_off": ("Shut down, restart and suspend VMs, in an orderly way", {"vm_shutdown", "vm_reboot", "vm_suspend"}),
    "create": ("Create VMs, and add or expand disks and network adapters", {"vm_create", "vm_install", "disk_add", "disk_expand", "nic_add"}),
    "edit": ("Change the CPU, memory, name, network and CD of a VM", {"vm_edit", "nic_network", "cd_set"}),
    "organize": ("Create and rename datacenters and clusters, and place servers in them", {"organize"}),
}
DAYS, MAX_DAYS = 30, 365
WAITS = 86400               # what a request waits for a person
REPEATED = 600              # the same request twice in this time is taken for a retry
MANY = 20                   # requests of one access waiting at once
RECHECK = 900               # how often it is asked to the directory whether the person still has access
KEEP = 90 * 86400
OPEN = ("preparing", "waiting", "running")
SECRET_FIELDS = {"guest_password": "Password of the user inside the VM", "chap_password": "CHAP secret of the storage array", "password": "Secret key of the S3 bucket"}


class Refused(Exception):
    """What was asked cannot be done; the text says why."""


# ---------- who it is ----------
def policy(c):
    p = setting(c, "ai", {}) or {}
    return dict(enabled=bool(p.get("enabled")), allow=[k for k in p.get("allow", []) if k in ALLOWABLE])


def _h(t):
    return hashlib.sha256(t.encode()).hexdigest()


def identify(req):
    """-> the identity behind the access token, or an error. It is checked on every call, so revoking takes effect at once."""
    kind, _, t = req.headers.get("authorization", "").partition(" ")
    t = t.strip()
    if kind.lower() != "bearer" or not re.fullmatch(r"avm_[\w-]{43}", t):
        raise error(401, "An access token is needed. It is created in the panel, in \"AI assistants\".")
    a = time.time()
    with database() as c:
        r = c.execute('SELECT a.*, u.name AS owner, u.role AS has, u.source, u.is_active FROM ai_access a JOIN users u ON u.id=a.user_id WHERE a.hash=?', (_h(t),)).fetchone()
        on = policy(c)["enabled"]
        cfg, bind = {**directory.DEFAULTS, **setting(c, "ldap", {})}, secret_value(c, "ldap")
    if not r or r["expires"] < a or not r["is_active"]:
        raise error(401, "This access has been revoked or has expired. Create another one in the panel.")
    if not on:
        raise error(403, "The administrator has not turned on the access of AI assistants.")
    has, checked = r["has"], r["checked"] or 0
    if r["source"] == "ldap" and a - checked > RECHECK:
        try:
            u = directory.find(cfg, bind, r["owner"]) if cfg["is_active"] else None
        except directory.LDAPFailure:
            raise error(503, "The directory does not respond, so it cannot be checked that this user still has access.")
        if not u or not u["role"] or u["closed"]:
            raise error(403, "The user of this access no longer has access to the panel: their account is disabled in the directory, or in none of its groups.")
        has, checked = u["role"], a
    if a - (r["seen"] or 0) > 60 or checked != (r["checked"] or 0) or r["ip"] != ip(req):
        with database(write=True) as c:
            c.execute("UPDATE ai_access SET seen=?, ip=?, client=?, checked=? WHERE id=?", (a, ip(req), req.headers.get("user-agent", "")[:120], checked, r["id"]))
            if has != r["has"]:
                c.execute("UPDATE users SET role=? WHERE id=?", (has, r["user_id"]))
    low = min(has, r["role"], key=LEVEL.get)
    return dict(ai=r["id"], access=r["name"], owner=r["owner"], user_id=r["user_id"], name=f"{r['owner']} (AI: {r['name']})", role=low, source=r["source"], stage="complete", stepped_up=0, hash="", totp=None, totp_last=0)


# ---------- the panel's own API, from inside ----------
def call(req, method, path, body=None, who=None, recent=False):
    """-> (status, reply). With who, as that assistant; without it, as the person of this same request, with their cookie.

    recent: the administrator allows this action to the assistants, so it does not wait for the second factor."""
    from .main import app
    p, _, q = path.partition("?")
    keep = (b"host", b"x-forwarded-for") if who else (b"host", b"x-forwarded-for", b"cookie", b"user-agent")
    raw = b"" if body is None else json.dumps(body).encode()
    scope = {k: req.scope[k] for k in ("type", "asgi", "http_version", "scheme", "client", "server") if k in req.scope}
    scope.update(method=method, path="/api/" + unquote(p), raw_path=("/api/" + p).encode(), root_path="", query_string=q.encode(), state={},
                 headers=[(k, v) for k, v in req.scope["headers"] if k in keep] + [(b"x-panel", b"1"), (b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode())])
    if who:
        scope["allvisor.ai"] = dict(who, stepped_up=time.time() if recent else 0)
    got = dict(status=500, body=b"")

    async def go():
        sent = False

        async def receive():
            nonlocal sent
            if sent:
                await anyio.sleep_forever()
            sent = True
            return dict(type="http.request", body=raw, more_body=False)

        async def send(m):
            if m["type"] == "http.response.start":
                got["status"] = m["status"]
            elif m["type"] == "http.response.body":
                got["body"] += m.get("body", b"")
        await app(scope, receive, send)
    try:
        from_thread(go)
    except Exception:       # the answer with the error has already been given
        got["status"] = 500
    try:
        return got["status"], json.loads(got["body"] or b"{}")
    except ValueError:
        return 500, dict(error="Internal panel failure.")


def _ok(answer):
    status, r = answer
    if status >= 400:
        raise Refused(r.get("error") or "The panel did not accept it.")
    return r


# ---------- requests ----------
def link(i):
    return f"{config.origin()}/#/ai?r={i}"


def _prepare(req, act, given, who=None):
    """What would be done, step by step, worked out now. -> plan"""
    if act["kind"] == "change":
        r = _ok(call(req, "POST", f"connections/{act['cid']}/changes", dict(op=act["op"], data={**act["data"], **given}), who))
        return dict({k: r[k] for k in ("title", "warnings", "risk", "erases", "confirm", "steps", "server_name")}, demo=r["demo"], change_id=r["id"])
    if act["kind"] == "migrate":
        p = dict(title=act["title"], steps=[dict(text=t, order="") for t in act["steps"]], warnings=act["warnings"], risk=True, erases=False, confirm=dict(text=act["body"]["vm"], asks=f"To confirm, type the name of the VM: {act['body']['vm']}"), server_name=act["server"], demo=act["demo"])
        return p if who else dict(p, job_id=_ok(call(req, "POST", "prechecks", act["body"]))["id"])
    p = dict(title=act["title"], steps=[dict(text=t, order="") for t in act.get("steps", [])], warnings=act.get("warnings", []), risk=bool(act.get("risk")), erases=bool(act.get("erases")), confirm=act.get("confirm"), server_name=act.get("server", ""), demo=act.get("demo", 0))
    if act.get("prepare"):
        r = _ok(call(req, "POST", act["prepare"], {**act["body"], **given}, who))
        p.update(title=r["title"], steps=r["steps"], warnings=r["warnings"])
    return p


def _made_up(act):
    """So that the plan can be worked out before the person types the secret. It is never applied."""
    return {k: secrets.token_hex(7) for k in act.get("needs", []) if k != "guest_password"}


def _alone(c, act, plan, allowed):
    """Can it be done without a person? Never what deletes, what can cut something off or what asks for a confirmation."""
    if act.get("needs") or act["kind"] == "migrate" or plan["risk"] or plan["erases"] or plan["confirm"]:
        return False
    op = act.get("op") or act.get("category")
    if act["kind"] == "change" and gateway.protected(c, act["cid"], str(act["data"].get("path"))):
        return False
    return any(op in ALLOWABLE[k][1] for k in allowed)


def propose(req, who, tool, args, work_out, key="", purpose=""):
    """work_out() gives the act; only if it is not a repetition, because by then what it needs may no longer be there. Notes down the request, or finds the one it repeats. -> (row, repeated)"""
    a, same = time.time(), _h(json.dumps([tool, args], sort_keys=True))
    k = "key:" + key if key else "same:" + same
    i = secrets.token_hex(8)
    with database(write=True) as c:
        c.execute("DELETE FROM ai_requests WHERE created<? OR (state='preparing' AND created<?)", (a - KEEP, a - 300))
        if key:
            r = c.execute("SELECT * FROM ai_requests WHERE access_id=? AND key=? ORDER BY created DESC LIMIT 1", (who["ai"], k)).fetchone()
            if r and (r["tool"] != tool or json.loads(r["args"]) != args):
                raise Refused("That idempotency_key was already used for a different request. Use a new one.")
        else:
            r = c.execute("SELECT * FROM ai_requests WHERE access_id=? AND key=? AND created>? ORDER BY created DESC LIMIT 1", (who["ai"], k, a - REPEATED)).fetchone()
            if r and _settle(c, r)["state"] in ("failed", "expired"):
                r = None
        if r:
            return _settle(c, r), True
        if c.execute("SELECT count(*) FROM ai_requests WHERE access_id=? AND state IN ('preparing','waiting') AND created>?", (who["ai"], a - WAITS)).fetchone()[0] >= MANY:
            raise Refused(f"There are already {MANY} requests waiting for a person. Wait until they are decided.")
        c.execute('INSERT INTO ai_requests(id,access_id,"user",key,tool,args,view,state,created,node) VALUES(?,?,?,?,?,?,?,?,?,?)',
                  (i, who["ai"], who["owner"], k, tool, json.dumps(args), "{}", "preparing", a, copies.me.id))
    try:
        act = work_out()
        plan = _prepare(req, act, _made_up(act), who)
        change = plan.pop("change_id", None)
        with database(write=True) as c:
            alone = _alone(c, act, plan, policy(c)["allow"])
            view = dict(act=act, plan=plan, purpose=purpose, access=who["access"], alone=alone)
            if change and not alone:       # the person's review makes a new one, in their name
                c.execute("DELETE FROM changes WHERE id=? AND state='prepared'", (change,))
                c.execute("DELETE FROM vault WHERE key=?", (f"change:{change}",))
                change = None
            c.execute("UPDATE ai_requests SET view=?, state=?, change_id=?, demo=?, decided=? WHERE id=?", (json.dumps(view), "running" if alone else "waiting", change, int(plan["demo"] or 0), "the administrator's rules" if alone else None, i))
            audit(c, who["name"], ip(req), "AI: request" + (" allowed by the rules" if alone else " waiting for a person"), f"{plan['server_name']}. {plan['title']}"[:500])
    except BaseException:
        db.persist(lambda c: c.execute("DELETE FROM ai_requests WHERE id=? AND state='preparing'", (i,)))
        raise
    if alone:
        try:
            _perform(req, i, act, change, None, {}, None, who)
        except Refused as e:
            _end(i, "failed", str(e))
    return one(i), False


def _perform(req, i, act, change, job, given, confirmation, who=None):
    """The request is already noted down as running, so nobody else will do it."""
    if act["kind"] == "change":
        _ok(call(req, "POST", f"changes/{change}/apply", dict(confirmation=confirmation), who, True))
    elif act["kind"] == "migrate":
        r = _ok(call(req, "POST", "migrations", dict(check_result=job, confirmation=confirmation), who, True))
        db.persist(lambda c: c.execute("UPDATE ai_requests SET job_id=? WHERE id=?", (r["id"], i)))
    else:
        status, r = call(req, "POST", act["path"], {**act["body"], **given, **({"confirmation": confirmation} if act.get("confirm") else {})}, who, True)
        if status == 500:
            return _end(i, "uncertain", "The panel failed halfway. Check how it was left.")
        _ok((status, r))
        if act.get("gives") == "job":
            db.persist(lambda c: c.execute("UPDATE ai_requests SET job_id=? WHERE id=?", (r["id"], i)))
        else:
            _end(i, "done", act.get("then", ""), r)


def _end(i, state, reason="", result=None):
    def put(c):
        r = c.execute("SELECT view FROM ai_requests WHERE id=?", (i,)).fetchone()
        v = dict(json.loads(r["view"]), result=result)
        c.execute("UPDATE ai_requests SET state=?, finish=?, reason=?, view=? WHERE id=? AND state='running'", (state, time.time(), reason[:2000], json.dumps(v), i))
    db.persist(put)


STATES = dict(done="done", failed="failed", undone="failed", uncertain="uncertain", correct="done", halted="uncertain", cancelled="failed")


def _settle(c, r):
    """The request as it is now: what it started may have finished since."""
    r, a = dict(r), time.time()
    if r["state"] == "waiting" and a - r["created"] > WAITS:
        r.update(state="expired", finish=r["created"] + WAITS)
    if r["state"] != "running":
        return r
    if r["change_id"]:
        x = c.execute("SELECT * FROM changes WHERE id=?", (r["change_id"],)).fetchone()
        if x and x["state"] in STATES:
            r.update(state=STATES[x["state"]], finish=x["finish"], reason=x["output"] or "")
        elif x and x["state"] == "applying":
            r.update(step=x["step"], doing=x["doing"] or "")
        elif a - r["created"] > 120 and (not x or x["state"] == "prepared"):
            r.update(state="uncertain" if not x else "failed", reason="It is not known how it ended. Check the server." if not x else "The panel was closed before starting it. Nothing was done.")
    elif r["job_id"]:
        x = c.execute("SELECT * FROM jobs WHERE id=?", (r["job_id"],)).fetchone()
        if x and x["state"] in STATES:
            r.update(state=STATES[x["state"]], finish=x["finish"], reason="")
    elif a - r["created"] > WAITS + 600:
        r.update(state="uncertain", reason="It is not known how it ended. Check it in the panel.")
    return r


def one(i, who=None):
    with database() as c:
        r = c.execute("SELECT * FROM ai_requests WHERE id=?", (str(i),)).fetchone()
        if not r or who and r["access_id"] != who["ai"]:
            raise Refused("That request does not exist.")
        return _settle(c, r)


def of_access(who, n=50):
    with database() as c:
        return [_settle(c, r) for r in c.execute("SELECT * FROM ai_requests WHERE access_id=? AND state<>'preparing' ORDER BY created DESC LIMIT ?", (who["ai"], n)).fetchall()]


def view(r, detail=False):
    v = json.loads(r["view"])
    p = v.get("plan") or {}
    x = dict(id=r["id"], state=r["state"], title=p.get("title", r["tool"]), server=p.get("server_name", ""), user=r["user"], access=v.get("access", ""), created=r["created"], finish=r["finish"], decided=r["decided"], reason=r["reason"] or "", demo=r["demo"], alone=bool(v.get("alone")),
             steps=len(p.get("steps", [])), step=r.get("step"), doing=r.get("doing") or "")
    if detail:
        act = v.get("act") or {}
        x.update(plan={k: p.get(k) for k in ("title", "steps", "warnings", "risk", "erases", "confirm")}, purpose=v.get("purpose", ""), tool=r["tool"], needs=[dict(name=k, label=SECRET_FIELDS[k]) for k in act.get("needs", [])],
                 migrates=act.get("kind") == "migrate", change_id=r["change_id"] if r["state"] not in ("waiting", "expired", "rejected") else None, job_id=r["job_id"] if r["state"] not in ("waiting", "expired", "rejected") else None, result=v.get("result"))
    return x


# ---------- for people ----------
def _mine(c, i, s):
    r = c.execute("SELECT * FROM ai_requests WHERE id=? AND state<>'preparing'", (i,)).fetchone()
    if not r or r["user"] != s["name"] and s["role"] != "admin":
        raise error(404, "That request no longer exists.")
    return _settle(c, r)


def person(minimum, recent=False):
    """An assistant can never reach these: neither approve its own requests nor give itself accesses."""
    dep = role(minimum, recent)

    def only(req: Request):
        if "allvisor.ai" in req.scope:
            raise error(403, "Only a person can do this, in the panel.")
        return dep(req)
    return only


@router.get("")
def everything(s=Depends(person("viewer"))):
    with database() as c:
        p = policy(c)
        l = c.execute('SELECT a.*, u.name AS owner, u.role AS has FROM ai_access a JOIN users u ON u.id=a.user_id ORDER BY a.created DESC').fetchall()
        return dict(p, url=config.origin() + "/mcp", days=DAYS, max_days=MAX_DAYS, categories=[[k, v[0]] for k, v in ALLOWABLE.items()], local=config.local(), own_ca=bool(_authority()),
                    accesses=[dict({k: a[k] for k in ("id", "name", "owner", "created", "expires", "seen", "ip", "client")}, role=min(a["has"], a["role"], key=LEVEL.get), mine=a["user_id"] == s["user_id"], expired=a["expires"] < time.time()) for a in l if a["user_id"] == s["user_id"] or s["role"] == "admin"],
                    requests=[view(_settle(c, r)) for r in c.execute("SELECT * FROM ai_requests WHERE state<>'preparing' ORDER BY created DESC LIMIT 200").fetchall() if r["user"] == s["name"] or s["role"] == "admin"][:100])


def _authority():
    """The certificate of the panel's own authority, if it is the one that signs what the assistant will see."""
    from . import tls
    return tls.CA if not config.CERT and not config.PROXIES and tls.CA.exists() else None


@router.get("/authority.pem")
def authority(s=Depends(person("viewer"))):
    f = _authority()
    if not f:
        raise error(404, "This panel does not use an authority of its own.")
    return Response(f.read_bytes(), media_type="application/x-pem-file")


@router.get("/alerts")
def alerts(s=Depends(person("viewer"))):
    with database() as c:
        return dict(closing=closing.asked(), waiting=sum(1 for r in c.execute("SELECT \"user\" FROM ai_requests WHERE state='waiting' AND created>?", (time.time() - WAITS,)) if r["user"] == s["name"] or s["role"] == "admin"))


@router.post("/policy")
def set_policy(req: Request, d: dict = Body(), s=Depends(person("admin", True))):
    p = dict(enabled=bool(d.get("enabled")), allow=[k for k in ALLOWABLE if k in (d.get("allow") or [])])
    with database(write=True) as c:
        save_setting(c, "ai", p)
        audit(c, s["name"], ip(req), "AI assistants: rules changed", ("on" if p["enabled"] else "off") + ". Without asking: " + (", ".join(ALLOWABLE[k][0].lower() for k in p["allow"]) or "nothing"))
    return {}


@router.post("/access")
def new_access(req: Request, d: dict = Body(), s=Depends(person("viewer", True))):
    n, r, days = text(d, "name", 40), d.get("role"), d.get("days", DAYS)
    if not re.fullmatch(r"[\w .-]+", n):
        raise error(400, "The name accepts letters, numbers, spaces, dots and hyphens.")
    if r not in LEVEL or LEVEL[r] > LEVEL[s["role"]]:
        raise error(400, "An access cannot be allowed more than you are.")
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= MAX_DAYS:
        raise error(400, f"It lasts between 1 and {MAX_DAYS} days.")
    t, a = "avm_" + secrets.token_urlsafe(32), time.time()
    with database(write=True) as c:
        if c.execute("SELECT 1 FROM ai_access WHERE user_id=? AND lower(name)=lower(?)", (s["user_id"], n)).fetchone():
            raise error(409, "You already have an access with that name.")
        c.execute("INSERT INTO ai_access(user_id,name,hash,role,created,expires,checked) VALUES(?,?,?,?,?,?,?)", (s["user_id"], n, _h(t), r, a, a + days * 86400, a))
        audit(c, s["name"], ip(req), "AI access created", f"{n} ({'read-only' if r == 'viewer' else r}), for {days} days")
    return dict(token=t)


@router.post("/access/{i}/revoke")
def revoke(i: int, req: Request, s=Depends(person("viewer"))):
    with database(write=True) as c:
        r = c.execute("SELECT a.*, u.name AS owner FROM ai_access a JOIN users u ON u.id=a.user_id WHERE a.id=?", (i,)).fetchone()
        if not r or r["user_id"] != s["user_id"] and s["role"] != "admin":
            raise error(404, "That access no longer exists.")
        c.execute("DELETE FROM ai_access WHERE id=?", (i,))
        c.execute("UPDATE ai_requests SET state='rejected', finish=?, decided=?, reason='Its access was revoked.' WHERE access_id=? AND state='waiting'", (time.time(), s["name"], i))
        audit(c, s["name"], ip(req), "AI access revoked", f"{r['name']}, of {r['owner']}")
    return {}


@router.get("/requests/{i}")
def see(i: str, s=Depends(person("viewer"))):
    with database() as c:
        return view(_mine(c, i, s), True)


def _waiting(i, s):
    with database() as c:
        r = _mine(c, i, s)
    if r["state"] != "waiting":
        raise error(409, "This request is no longer waiting: " + {"running": "it is already being done", "expired": "it was left unanswered for a day", "rejected": "it was rejected"}.get(r["state"], "it has already been done") + ".")
    return r, json.loads(r["view"])["act"]


def _given(act, d):
    g = {}
    for k in act.get("needs", []):
        g[k] = d.get(k)
        if not isinstance(g[k], str) or not g[k] or len(g[k]) > 300:
            raise error(400, f"Type it here: {SECRET_FIELDS[k][0].lower() + SECRET_FIELDS[k][1:]}.")
    return g


@router.post("/requests/{i}/review")
def review(i: str, req: Request, d: dict = Body(), s=Depends(person("operator"))):
    """The plan again, worked out now and in the name of who is going to approve it. What is approved is this one."""
    r, act = _waiting(i, s)
    status_plan = _forward(lambda: _prepare(req, act, _given(act, d)))
    with database(write=True) as c:
        if not c.execute("UPDATE ai_requests SET change_id=?, job_id=? WHERE id=? AND state='waiting'", (status_plan.get("change_id"), status_plan.get("job_id"), i)).rowcount:
            raise error(409, "Someone has just decided on this request.")
    return status_plan


def _forward(f):
    try:
        return f()
    except Refused as e:
        raise error(409, str(e))


@router.post("/requests/{i}/approve")
def approve(i: str, req: Request, d: dict = Body(), s=Depends(person("operator", True))):
    r, act = _waiting(i, s)
    given = _given(act, d) if act["kind"] == "call" else {}
    if act["kind"] != "call" and (not (r["change_id"] or r["job_id"]) or d.get("reviewed") != (r["change_id"] or r["job_id"])):
        raise error(409, "Someone has reviewed this request again. Look at the plan once more before approving it.")
    if act["kind"] == "call" and act.get("confirm") and str(d.get("confirmation") or "").strip() != act["confirm"]["text"]:
        raise error(400, "What you typed does not match. " + act["confirm"]["asks"])
    with copies.note() as c:
        if not c.execute("UPDATE ai_requests SET state='running', decided=?, node=? WHERE id=? AND state='waiting'", (s["name"], copies.me.id, i)).rowcount:
            raise error(409, "Someone has just decided on this request.")
    try:
        _perform(req, i, act, r["change_id"], r["job_id"], given, d.get("confirmation"))
    except Refused as e:
        db.persist(lambda c: c.execute("UPDATE ai_requests SET state='waiting', decided=NULL WHERE id=? AND state='running'", (i,)))
        raise error(409, str(e))
    v = json.loads(r["view"])
    db.persist(lambda c: audit(c, s["name"], ip(req), "AI: request approved", f"{v['plan']['server_name']}. {v['plan']['title']}. Asked by {r['user']} (AI: {v['access']})"[:500]))
    return {}


@router.post("/requests/{i}/reject")
def reject(i: str, req: Request, d: dict = Body(), s=Depends(person("viewer"))):
    r, _ = _waiting(i, s)
    why = text(d, "reason", 300, False)
    v = json.loads(r["view"])
    with database(write=True) as c:
        if not c.execute("UPDATE ai_requests SET state='rejected', finish=?, decided=?, reason=? WHERE id=? AND state='waiting'", (time.time(), s["name"], why, i)).rowcount:
            raise error(409, "Someone has just decided on this request.")
        audit(c, s["name"], ip(req), "AI: request rejected", f"{v['plan']['server_name']}. {v['plan']['title']}." + (f" {why}" if why else ""))
    return {}


def seg(v):
    return quote(str(v), safe="")
