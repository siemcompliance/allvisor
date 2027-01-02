"""API and pages of the panel."""
import csv
import io
import json
import re
import secrets
import sys
import threading
import time
from contextlib import asynccontextmanager
from urllib.parse import urlparse

import segno
from fastapi import Body, Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as HTTPError

from . import ai, auth, changes, closing, db, dbfile, copies, datacenters, config, console, demo, directory, ha, gateway, mcp, platforms, prepare, routes_database, routes_ha, ssh, jobs, system
from .auth import error, ip, role, session, text
from .db import setting, audit, database, save_setting, save_secret, secret_value

INITIAL_CODE = config.DATA_DIR / "initial-code"


def configured():
    with database() as c:
        return bool(c.execute("SELECT 1 FROM users LIMIT 1").fetchone())


@asynccontextmanager
async def life(app):
    ssh.write_known_hosts()
    demo.catch_up()
    copies.beat()      # it also closes what was left halfway, and decides which copy watches
    for f in (copies.watch, jobs.watch, ha.watch, gateway.watch):
        threading.Thread(target=f, daemon=True).start()
    yield
    copies.leave()


@copies.on_lead
def _inventory():
    """When the panel opens, or this copy starts watching, the inventory is brought up to date."""
    with database() as c:
        ids = [x[0] for x in c.execute("SELECT id FROM connections")]
    for i in ids:
        threading.Thread(target=jobs.refresh, args=(i,), daemon=True).start()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=life)
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


app.include_router(datacenters.router)
app.include_router(routes_ha.router)
app.include_router(changes.router)
app.include_router(gateway.router)
app.include_router(console.router)
app.include_router(routes_database.router)
app.include_router(ai.router)
app.include_router(mcp.router)


_ready = False


def _first():
    """Is there still nobody? Once there is, it is not asked again."""
    global _ready
    _ready = _ready or configured()
    return not _ready


@app.middleware("http")
async def protect(req: Request, follow):
    if req.url.path == "/api/health":      # the balancer asks by the address of each copy
        return await follow(req)
    host = req.headers.get("host", "")
    here = config.answers(host, _first)
    if not here:
        if req.method == "GET" and host.split(":")[0] == "127.0.0.1" and config.DOMAIN == "localhost":
            return Response(status_code=307, headers={"Location": config.ORIGIN + "/"})  # passkeys require "localhost"
        return JSONResponse({"error": f"{config.APP_NAME} does not answer at this address." + (" Use the IP address of the server, or say this one in ALLVISOR_ORIGIN." if config.ANY else f" Use {config.ORIGIN}, or change ALLVISOR_ORIGIN.")}, 421)
    config.at(here)
    if req.method not in ("GET", "HEAD"):
        o = req.headers.get("origin")
        # An AI assistant brings a token of its own, which a browser never sends by itself
        if (req.headers.get("x-panel") != "1" and req.url.path != "/mcp") or (o and o != here):
            return JSONResponse({"error": "Request rejected."}, 403)
        if closing.asked() and not req.url.path.startswith(closing.SIGN_IN):
            return JSONResponse({"error": "This copy of the panel is about to close: it is only waiting for what is under way. Nothing new has been started. Try again when it is open."}, 503)
    r = await follow(req)
    r.headers.update({"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff",
                      "Referrer-Policy": "no-referrer",
                      "Cache-Control": "no-store" if req.url.path.startswith(("/api", "/mcp")) else "no-cache"})
    if not config.LOCAL and (config.CERT or config.PROXIES):   # on localhost it would affect every port and break other programs; with a certificate of its own, nobody could accept it
        r.headers["Strict-Transport-Security"] = "max-age=31536000"
    return r


@app.exception_handler(HTTPError)
async def _err(req, e):
    d = e.detail if isinstance(e.detail, dict) else {"error": str(e.detail)}
    return JSONResponse(d, e.status_code)


async def _err_db(req, e):
    print("Database error:", repr(e), file=sys.stderr, flush=True)
    if db.shared():
        return JSONResponse({"error": f"The panel cannot use its database. {e} Nothing is acted on until it answers again; the VMs keep running."}, 503 if isinstance(e, db.Unavailable) else 500)
    return JSONResponse({"error": f"The panel cannot use its database at {config.DATA_DIR} ({e}). "
                                  "Close the panel and open it again; if it stays the same, check that the folder exists."}, 500)


for _e in db.ERRORS:
    app.add_exception_handler(_e, _err_db)


@app.exception_handler(copies.NotSigned)
async def _err_out(req, e):
    return JSONResponse({"error": "This copy of the panel has just lost contact with the others and is joining again. Nothing has been started. Try again in a few seconds."}, 503)


@app.exception_handler(Exception)
async def _err_other(req, e):
    # The full detail is printed in the window where the panel was started
    return JSONResponse({"error": f"Internal panel failure ({type(e).__name__}). "
                                  "The detail is in the window where you started it."}, 500)


@app.exception_handler(RequestValidationError)
async def _err_val(req, e):
    return JSONResponse({"error": "Some data is missing or not in the expected format."}, 400)


@app.get("/api/health")
def health():
    """For the balancer: 200 if this copy can serve people."""
    try:
        with database() as c:
            c.execute("SELECT 1").fetchone()
        ok = copies.healthy() and not closing.asked()
    except db.ERRORS:
        ok = False
    return JSONResponse({"ok": ok}, 200 if ok else 503, headers={"Cache-Control": "no-store"})


# ==================== sign-in ====================
def initial_code():
    """The same one for all the copies: behind a balancer it is not known which one the person will reach."""
    with database(write=True) as c:
        code = secret_value(c, "initial-code")
        if not code:
            abc = "abcdefghjkmnpqrstuvwxyz23456789"      # it may have to be typed from the screen of a server
            code = INITIAL_CODE.read_text().strip() if INITIAL_CODE.exists() else "-".join("".join(secrets.choice(abc) for _ in range(5)) for _ in range(4))
            save_secret(c, "initial-code", code)
    INITIAL_CODE.unlink(missing_ok=True)
    system.private_file(INITIAL_CODE, code.encode())
    return code


@app.get("/api/state")
def state(req: Request):
    s = auth.read(req)
    r = dict(app=config.APP_NAME, version=config.VERSION, configured=configured(), stage=None, container=config.CONTAINER)
    if s:
        with database() as c:
            r.update(stage=s["stage"], user=s["name"], role=s["role"], source=s["source"],
                     factors=auth.factors(c, s["user_id"]))
            if s["stage"] == "complete":
                r["demo"] = bool(c.execute("SELECT 1 FROM connections WHERE demo=1").fetchone())
    return r


@app.post("/api/initial")
def initial(req: Request, resp: Response, d: dict = Body()):
    auth.spend_attempt(ip(req), "initial")
    with database() as c:
        good = secret_value(c, "initial-code") or ""
    if not good or not secrets.compare_digest(good.encode(), str(d.get("initial", "")).strip().encode()):
        raise error(403, "That is not the setup code. Use the one shown when the panel starts.")
    name = text(d, "name", 60)
    hash_ = auth.validate_password(str(d.get("password", "")), name)
    with database(write=True) as c:
        if c.execute("SELECT 1 FROM users").fetchone():
            raise error(409, "The panel is already set up.")
        uid = c.execute("INSERT INTO users(name,source,role,hash,created) VALUES(?,'local','admin',?,?)",
                        (name, hash_, time.time())).lastrowid
        auth.open_session(c, resp, uid, "enroll", ip(req), req.headers.get("user-agent"))
        c.execute("DELETE FROM secrets WHERE key='initial-code'")
        audit(c, name, ip(req), "Initial setup", "First administrator created")
    INITIAL_CODE.unlink(missing_ok=True)
    config.keep_name()
    dbfile.remember(db.engine())
    return dict(stage="enroll")


@app.post("/api/enter")
def enter(req: Request, resp: Response, d: dict = Body()):
    uid = auth.first_factor(str(d.get("name", "")), str(d.get("password", "")), ip(req))
    with database(write=True) as c:
        f = auth.factors(c, uid)
        stage = "second_factor" if f["totp"] or f["passkeys"] else "enroll"
        auth.open_session(c, resp, uid, stage, ip(req), req.headers.get("user-agent"))
    return dict(stage=stage, factors=f)


@app.post("/api/second_factor/options")
def second_factor_options(s=Depends(session("second_factor", "complete"))):
    return Response(auth.usage_options(s), media_type="application/json")


@app.post("/api/second_factor")
def second_factor(req: Request, resp: Response, d: dict = Body(), s=Depends(session("second_factor"))):
    via = auth.second_factor(s, d, ip(req))
    with database(write=True) as c:
        c.execute("DELETE FROM sessions WHERE hash=?", (s["hash"],))
        auth.open_session(c, resp, s["user_id"], "complete", ip(req), req.headers.get("user-agent"), time.time())
        audit(c, s["name"], ip(req), "Sign-in", f"Second factor: {via}")
    return dict(stage="complete")


@app.post("/api/step_up")
def step_up(req: Request, d: dict = Body(), s=Depends(session("complete"))):
    auth.second_factor(s, d, ip(req), codes=False)
    with database(write=True) as c:
        c.execute("UPDATE sessions SET stepped_up=? WHERE hash=?", (time.time(), s["hash"]))
    return {}


@app.post("/api/sign_out")
def sign_out(req: Request, resp: Response):
    s = auth.read(req)
    if s:
        with database(write=True) as c:
            c.execute("DELETE FROM sessions WHERE hash=?", (s["hash"],))
            audit(c, s["name"], ip(req), "Sign-out")
    resp.delete_cookie(auth.COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return {}


# ==================== my security ====================
def enroll_or_recent(req: Request):
    s = session("enroll", "complete")(req)
    return s if s["stage"] == "enroll" else role("viewer", True)(req)


def _after_enroll(req, resp, s, what):
    """With the first factor registered, the session becomes complete and the codes are given."""
    with database(write=True) as c:
        audit(c, s["name"], ip(req), "Factor added", what)
        if s["stage"] != "enroll":
            return dict(codes=None)
        code_list = auth.new_codes(c, s["user_id"])
        c.execute("DELETE FROM sessions WHERE hash=?", (s["hash"],))
        auth.open_session(c, resp, s["user_id"], "complete", ip(req), req.headers.get("user-agent"), time.time())
        return dict(codes=code_list)


@app.get("/api/security")
def security(s=Depends(session("complete"))):
    with database() as c:
        return dict(totp=bool(s["totp"]), source=s["source"],
                    codes=c.execute("SELECT count(*) FROM codes WHERE user_id=?", (s["user_id"],)).fetchone()[0],
                    passkeys=[dict(r) for r in c.execute(
                        "SELECT id,name,created,used_at FROM passkeys WHERE user_id=?", (s["user_id"],))],
                    sessions=[dict(ip=r["ip"], agent=r["agent"], seen=r["seen"], current=r["hash"] == s["hash"])
                              for r in c.execute("SELECT * FROM sessions WHERE user_id=? AND stage='complete' AND seen>?"
                                                 " ORDER BY seen DESC",
                                                 (s["user_id"], time.time() - config.SESSION_IDLE))])


@app.post("/api/security/totp")
def totp_new(s=Depends(enroll_or_recent)):
    x, uri = auth.new_seed(s)
    return dict(key=" ".join(x[i:i + 4] for i in range(0, len(x), 4)),
                qr=segno.make(uri, error="m").svg_data_uri(scale=5, border=2, dark="#13242b", light="#ffffff"))


@app.post("/api/security/totp/activate")
def totp_activate(req: Request, resp: Response, d: dict = Body(), s=Depends(enroll_or_recent)):
    auth.spend_attempt(ip(req), f"enroll:{s['user_id']}")
    auth.activate_totp(s, str(d.get("code", "")))
    with database(write=True) as c:
        auth.forgive_attempts(c, f"enroll:{s['user_id']}", ip(req))
    return _after_enroll(req, resp, s, "Code app (TOTP)")


@app.post("/api/security/passkey/options")
def passkey_options(s=Depends(enroll_or_recent)):
    return Response(auth.enroll_options(s), media_type="application/json")


@app.post("/api/security/passkey")
def passkey_enroll(req: Request, resp: Response, d: dict = Body(), s=Depends(enroll_or_recent)):
    auth.finish_enroll(s, d.get("cred") or {}, str(d.get("name", "")))
    return _after_enroll(req, resp, s, "Fingerprint or passkey")


@app.post("/api/security/remove")
def remove_factor(req: Request, d: dict = Body(), s=Depends(role("viewer", True))):
    with database(write=True) as c:
        if d.get("passkey"):
            c.execute("DELETE FROM passkeys WHERE id=? AND user_id=?", (int(d["passkey"]), s["user_id"]))
        else:
            c.execute("UPDATE users SET totp=NULL WHERE id=?", (s["user_id"],))
        f = auth.factors(c, s["user_id"])
        if not f["totp"] and not f["passkeys"]:
            raise error(400, "It is your only second factor. Add another one before removing it.")
        audit(c, s["name"], ip(req), "Factor removed", "Fingerprint or passkey" if d.get("passkey") else "TOTP")
    return {}


@app.post("/api/security/codes")
def codes(req: Request, s=Depends(role("viewer", True))):
    with database(write=True) as c:
        audit(c, s["name"], ip(req), "Recovery codes renewed")
        return dict(codes=auth.new_codes(c, s["user_id"]))


@app.post("/api/security/password")
def change_password(req: Request, d: dict = Body(), s=Depends(role("viewer", True))):
    if s["source"] != "local":
        raise error(400, "Your password is changed in the directory.")
    hash_ = auth.validate_password(str(d.get("password", "")), s["name"])
    with database(write=True) as c:
        c.execute("UPDATE users SET hash=? WHERE id=?", (hash_, s["user_id"]))
        c.execute("DELETE FROM sessions WHERE user_id=? AND hash<>?", (s["user_id"], s["hash"]))
        audit(c, s["name"], ip(req), "Password changed")
    return {}


@app.post("/api/security/close-others")
def close_others(s=Depends(session("complete"))):
    with database(write=True) as c:
        c.execute("DELETE FROM sessions WHERE user_id=? AND hash<>?", (s["user_id"], s["hash"]))
    return {}


# ==================== connections ====================
def _conn(c, cid):
    r = c.execute("SELECT * FROM connections WHERE id=?", (cid,)).fetchone()
    if not r:
        raise error(404, "That connection no longer exists.")
    return r


@app.get("/api/connections")
def connections(s=Depends(role("viewer"))):
    with database() as c:
        r = []
        for x in c.execute("SELECT * FROM connections ORDER BY demo, type, lower(name)"):
            y = {k: x[k] for k in ("id", "name", "type", "address", "port", "user", "fingerprint", "demo",
                                   "updated", "error", "datacenter_id", "cluster_id",
                                   "maintenance")}
            y |= platforms.about(x["type"])
            y["inventory"] = json.loads(x["inventory"]) if x["inventory"] else None
            y["speeds"] = {v["datastore"]: v["gbs"] for v in
                                c.execute("SELECT * FROM speeds WHERE connection_id=?", (x["id"],))}
            r.append(y)
    return r


@app.get("/api/ssh-key")
def ssh_key(s=Depends(role("admin"))):
    k = ssh.public_key()
    # Since ESXi 8.0 U2 keys go through esxcli; on earlier versions that command fails and the file is used
    return dict(key=k, order=f"esxcli system ssh key add -u root -k '{k}' 2>/dev/null || "
                               f"echo '{k}' >> /etc/ssh/keys-root/authorized_keys")


@app.get("/api/platforms")
def platform_guides(s=Depends(role("admin"))):
    """What has to be done on a server of each kind before adding it."""
    return platforms.guides()


def _credentials(req, type, conn, d):
    """Those of a platform with its own module, tried before they are kept. -> (user, password or None)"""
    try:
        user, secret = platforms.credentials(type, d)
        _with_password(req, conn["address"], lambda: platforms.check({**conn, "user": user}, secret))
    except platforms.NotPossible as e:
        raise error(400, str(e))
    return user, secret


def _address(d):
    addr = text(d, "address", 253)
    if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?", addr):
        raise error(400, "The address must be a name or an IP, without https:// or slashes.")
    try:
        p = int(d.get("port"))
    except (TypeError, ValueError):
        p = 0
    if d.get("type") not in platforms.TYPES or not 0 < p < 65536:
        raise error(400, "Check the type and the port.")
    return addr.lower(), p


def _identity(type, addr, p):
    try:
        return platforms.identity(type, addr, p)
    except ssh.ConnectionFailure as e:
        raise error(502, str(e))


@app.post("/api/connections/identity")
def identity(d: dict = Body(), s=Depends(role("admin"))):
    addr, p = _address(d)
    try:
        return dict(fingerprint=_identity(d["type"], addr, p)[0])
    except HTTPError:
        if d["type"] != "esxi":
            raise
        try:   # is it on, but with SSH disabled?
            return dict(ssh_off=True, web_fingerprint=prepare.read_web_fingerprint(addr), step=prepare.SSH_STEP)
        except ssh.ConnectionFailure:
            pass
        raise


def _server_password(d, mandatory=True):
    c = d.get("root_password")
    if not isinstance(c, str) or len(c) > 256 or any(ord(x) < 32 for x in c) or (mandatory and not c):
        raise error(400, "Enter the server's root password.")
    return c


def _with_password(req, addr, f):
    """Runs a step that uses the root password, throttled so as not to lock the account."""
    k = f"root:{addr}"
    auth.spend_attempt(ip(req), k)
    try:
        r = f()
    except prepare.SecondFactorRequired:
        with database(write=True) as c:
            auth.forgive_attempts(c, k, ip(req))
        raise error(400, "That Proxmox account has a second factor. Enter its 6-digit code, or a recovery one.", "tfa")
    except ssh.ConnectionFailure as e:
        raise error(502, str(e))
    with database(write=True) as c:
        auth.forgive_attempts(c, k, ip(req))
    return r


@app.post("/api/connections/enable-ssh")
def enable_ssh(req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    addr, p = _address(d)
    password = _server_password(d)
    _with_password(req, addr, lambda: prepare.enable_ssh(addr, str(d.get("web_fingerprint")), password))
    with database(write=True) as c:
        audit(c, s["name"], ip(req), "SSH enabled on an ESXi host", addr)
    for _ in range(10):   # the service takes a moment to listen
        try:
            ssh.read_host_key(addr, p)
            break
        except ssh.ConnectionFailure:
            time.sleep(1)
    return {}


@app.post("/api/connections")
def new_connection(req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    addr, p = _address(d)
    type, name, auto = d["type"], text(d, "name", 60), d.get("mode") == "auto"
    token, done = None, []
    other = platforms.of(type)
    if other:
        user = auto = None       # checked further down, once the server is known to be the one that was confirmed
    elif type == "esxi":
        user = "root"
    elif not auto:
        user, token = text(d, "user", 200), text(d, "secret_value", 300)
        if not re.fullmatch(r"[^\s@!=]+@[\w.-]+![\w.-]+", user):
            raise error(400, "The token identifier looks like user@pve!name.")
        if not re.fullmatch(r"[\w-]+", token):
            raise error(400, "The token secret is not in the expected format.")
    root_password = _server_password(d) if auto else None

    def repeated(c):
        if c.execute("SELECT 1 FROM connections WHERE lower(name)=lower(?) OR (address=? AND port=?)", (name, addr, p)).fetchone():
            raise error(409, "There is already a connection with that name or that address.")
    with database() as c:
        repeated(c)
    fpr, host_key = _identity(type, addr, p)
    if fpr != d.get("fingerprint"):
        raise error(409, "The server's identity is not the one you confirmed. It has not been saved.")
    if auto:
        conn = dict(address=addr, port=p, user="root", fingerprint=fpr, host_key=host_key)
        if type == "esxi":
            done = _with_password(req, addr, lambda: prepare.esxi(conn, root_password))
        else:
            user, token, done = _with_password(req, addr, lambda: prepare.pve(
                conn, text(d, "root_user", 100), root_password, str(d.get("otp") or "")[:60]))
    if other:
        user, token = _credentials(req, type, dict(type=type, address=addr, port=p, fingerprint=fpr, host_key=host_key, demo=0), d)
    with database(write=True) as c:
        repeated(c)
        cid = c.execute("INSERT INTO connections(name,type,address,port,\"user\",fingerprint,host_key) VALUES(?,?,?,?,?,?,?)",
                        (name, type, addr, p, user, fpr, host_key)).lastrowid
        if token:
            save_secret(c, f"connection:{cid}", token)
        audit(c, s["name"], ip(req), "Connection added", f"{name} ({platforms.name(type) if other else type}, {addr}). " + " ".join(done))
    ssh.write_known_hosts()
    jobs.refresh(cid)
    return dict(id=cid, done=done)


@app.post("/api/connections/{cid}/prepare")
def prepare_connection(cid: int, req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    with database() as c:
        x = dict(_conn(c, cid))
    if x["demo"]:
        raise error(400, "The demonstration needs no preparation.")
    token, other = None, platforms.of(x["type"])
    root_password = None if other else _server_password(d)
    if other:
        user, token = _credentials(req, x["type"], x, d)
        done = [f"The panel now gets in as {user}."]
    elif x["type"] == "esxi":
        done = _with_password(req, x["address"], lambda: prepare.esxi(x, root_password))
    else:
        user, token, done = _with_password(req, x["address"], lambda: prepare.pve(
            x, text(d, "root_user", 100), root_password, str(d.get("otp") or "")[:60], x["user"]))
    with database(write=True) as c:
        _conn(c, cid)
        if token or other:
            c.execute('UPDATE connections SET "user"=? WHERE id=?', (user, cid))
        if token:
            save_secret(c, f"connection:{cid}", token)
        audit(c, s["name"], ip(req), "Server access prepared", f"{x['name']}. " + " ".join(done))
    jobs.refresh(cid)
    return dict(done=done)


@app.post("/api/connections/{cid}/refresh_now")
def refresh_now(cid: int, s=Depends(role("viewer"))):
    with database() as c:
        _conn(c, cid)
    jobs.refresh(cid)
    return {}


def _can_remove(c, cid):
    x = _conn(c, cid)
    if x["demo"]:
        raise error(400, "The demonstration connections are removed all together.")
    if c.execute("SELECT 1 FROM jobs WHERE (state='running' OR (lost IS NOT NULL AND reviewed IS NULL)) AND (source_id=? OR target_id=?)", (cid, cid)).fetchone():
        raise error(409, "There is a job in progress with this connection.")
    if c.execute("SELECT 1 FROM changes WHERE state='applying' AND connection_id=?", (cid,)).fetchone():
        raise error(409, "A change is being applied on this server.")
    datacenters.ha_is_off(c, x["cluster_id"])
    return dict(x)


@app.post("/api/connections/{cid}/remove")
def remove_connection(cid: int, req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    """With "withdraw", it first removes the key or the token from the server; if that fails, the connection is not forgotten."""
    with database() as c:
        x = _can_remove(c, cid)
    done = []
    if d.get("withdraw") and not platforms.of(x["type"]):       # on the others the panel has changed nothing
        if x["type"] == "esxi":
            try:
                done = prepare.withdraw_esxi(x)
            except ssh.ConnectionFailure as e:
                raise error(502, str(e))
        else:
            root_password = _server_password(d)
            done = _with_password(req, x["address"], lambda: prepare.withdraw_pve(
                x, text(d, "root_user", 100), root_password, str(d.get("otp") or "")[:60]))
    with database(write=True) as c:
        _can_remove(c, cid)
        c.execute("DELETE FROM connections WHERE id=?", (cid,))
        c.execute("DELETE FROM secrets WHERE key=?", (f"connection:{cid}",))
        audit(c, s["name"], ip(req), "Connection removed", f"{x['name']}. " + " ".join(done))
    ssh.write_known_hosts()
    return dict(done=done)


@app.post("/api/demo")
def demo_mode(req: Request, d: dict = Body(), s=Depends(role("admin"))):
    if system.WINDOWS and d.get("active"):
        raise error(400, "The demonstration needs Linux or macOS: its simulated servers are shell programs. On Windows it works inside WSL.")
    if d.get("active") and copies.me.others:
        raise error(409, "The demonstration works with a single copy of the panel: its simulated servers live inside it.")
    with database(write=True) as c:
        if c.execute("SELECT 1 FROM jobs WHERE demo=1 AND state='running'").fetchone():
            raise error(409, "Wait for the demonstration job in progress to finish.")
        if c.execute("SELECT 1 FROM changes WHERE demo=1 AND state='applying'").fetchone():
            raise error(409, "Wait for the demonstration change in progress to finish.")
        c.execute("DELETE FROM connections WHERE demo=1")
        c.execute("DELETE FROM datacenters WHERE demo=1")
        demo.erase()
        for f in (config.DATA_DIR / "journal-demo").iterdir():
            f.unlink()
        c.execute("UPDATE jobs SET reviewed='demonstration restarted' WHERE demo=1 AND reviewed IS NULL")
        ids = []
        if d.get("active"):
            demo.create()
            n = "Demonstration datacenter"
            while c.execute("SELECT 1 FROM datacenters WHERE lower(name)=lower(?)", (n,)).fetchone():
                n += " (simulated)"
            cen = c.execute("INSERT INTO datacenters(name,demo) VALUES(?,1)", (n,)).lastrowid
            clu = c.execute("INSERT INTO clusters(name,datacenter_id) VALUES('Simulated cluster',?)", (cen,)).lastrowid
            for n in list(demo.ESXI) + ["pve-demo"]:
                t = "proxmox" if n == "pve-demo" else "esxi"
                ids.append(c.execute("INSERT INTO connections(name,type,address,port,\"user\",fingerprint,demo,datacenter_id,cluster_id)"
                                     " VALUES(?,?,?,?,?,?,1,?,?)",
                                     (n, t, n, 1, "demo", "simulated", cen, clu if t == "esxi" else None)).lastrowid)
        audit(c, s["name"], ip(req), "Demonstration " + ("enabled" if ids else "removed"))
    for i in ids:
        jobs.refresh(i)
    return {}


# ==================== jobs ====================
def _view(t, detail=False):
    r = {k: t[k] for k in ("id", "type", "source", "target", "source_id", "target_id", "vm", "demo", "state",
                           "user", "created", "finish", "reviewed", "used", "lost")}
    r["review_from"] = t["finish"] + jobs.REVIEW_AFTER if t["lost"] and t["finish"] else None
    r["options"] = json.loads(t["options"])
    r["result"] = json.loads(t["result"]) if t["result"] else None
    if detail:
        r["output"] = jobs.output(t)
        r["steps"] = [dict(step=p["step"], at=p["at"]) for p in jobs.steps(t)]
        r["now"] = time.time()
    return r


def _foreseen(c, t):
    r = json.loads(t["result"] or "{}")
    if t["state"] != "correct" or "ram_gb" not in r:
        return None
    x = _conn(c, t["source_id"])
    vm = next((v for v in json.loads(x["inventory"] or "{}").get("vms", []) if v["name"] == t["vm"]), None)
    v = c.execute("SELECT gbs FROM speeds WHERE connection_id=? AND datastore=?",
                  (t["source_id"], vm["ds"] if vm else "")).fetchone()
    p = jobs.foresee(r["ram_gb"], r["shared"], v and v[0], t["demo"], bool(vm and vm["separate_memory"]))
    return dict(p, datastore=vm["ds"] if vm else None, separate_memory=bool(vm and vm["separate_memory"]))


def _no_doubts(c, vm, is_demo):
    # Same rule as the name of the migrator's journal
    f = jobs.journal_file(vm, is_demo).name
    for t in c.execute("SELECT * FROM jobs WHERE demo=? AND (state='running' OR (state='halted' AND reviewed IS NULL))",
                       (int(is_demo),)):
        if t["type"] == "measure" or jobs.journal_file(t["vm"], is_demo).name != f:
            continue
        raise error(409, "There is already a job in progress with this VM." if t["state"] == "running" else
                    "An earlier migration of this VM stopped without knowing where it was left running. Review it first.")


@app.get("/api/jobs")
def all_items(s=Depends(role("viewer"))):
    with database() as c:
        return [_view(t) for t in c.execute("SELECT * FROM jobs ORDER BY created DESC LIMIT 200")]


@app.get("/api/jobs/{tid}")
def one(tid: str, s=Depends(role("viewer"))):
    with database() as c:
        t = c.execute("SELECT * FROM jobs WHERE id=?", (tid,)).fetchone()
        if not t:
            raise error(404, "That job does not exist.")
        r = _view(t, True)
        if t["type"] == "check" and c.execute("SELECT 1 FROM connections WHERE id=?", (t["source_id"],)).fetchone():
            r["foreseen"] = _foreseen(c, t)
    return r


def _launch(tid, type, a, b, vm, op):
    try:
        jobs.launch(tid, type, a, b, vm, op)
    except Exception:
        with database(write=True) as c:
            c.execute("UPDATE jobs SET state='failed', finish=?, result='{}' WHERE id=?", (time.time(), tid))
        raise
    return dict(id=tid)


@app.post("/api/prechecks")
def check(req: Request, d: dict = Body(), s=Depends(role("operator"))):
    vm, dsd = text(d, "vm", 200), text(d, "target_datastore", 200, False)
    with copies.note() as c:
        a, b = _conn(c, d.get("source")), _conn(c, d.get("target"))
        if a["type"] != "esxi" or b["type"] != "esxi":
            raise error(400, "For now the panel only migrates between two ESXi hosts.")
        if a["id"] == b["id"] or a["demo"] != b["demo"]:
            raise error(400, "Choose two different ESXi hosts, both real or both from the demonstration.")
        _no_doubts(c, vm, a["demo"])
        if (dsd or next((v["ds"] for v in json.loads(a["inventory"] or "{}").get("vms", []) if v["name"] == vm), None)) in gateway.on_host(c, b["id"]):
            raise error(400, "That datastore is an S3 bucket: no good for VM disks. Choose another one.")
        op = dict(target_datastore=dsd) if dsd else {}
        tid = jobs.create(c, "check", a, b, vm, op, s["name"])
        audit(c, s["name"], ip(req), "Check requested", f"{vm}: {a['name']} → {b['name']}")
    return _launch(tid, "check", a, b, vm, op)


@app.post("/api/measurements")
def measure(req: Request, d: dict = Body(), s=Depends(role("operator", True))):
    with copies.note() as c:
        a = _conn(c, d.get("connection"))
        ds = text(d, "datastore", 200)
        x = next((x for x in json.loads(a["inventory"] or "{}").get("datastores", []) if x["name"] == ds), None)
        if a["type"] != "esxi" or not x:
            raise error(400, "That datastore is not in the inventory. Refresh it.")
        if ds in gateway.on_host(c, a["id"]):
            raise error(400, "It is an S3 bucket: its speed depends on the internet and it is not used to move VMs.")
        if x["free_space"] < 5 * 2**30:
            raise error(400, "At least 5 GB free on the datastore are needed to measure it.")
        if any(json.loads(t[0]).get("datastore") == ds for t in c.execute(
                "SELECT options FROM jobs WHERE type='measure' AND state='running' AND source_id=?", (a["id"],))):
            raise error(409, "That datastore is already being measured.")
        op = dict(datastore=ds, ram_gb=8)
        tid = jobs.create(c, "measure", a, None, "", op, s["name"])
        audit(c, s["name"], ip(req), "Measurement requested", f"{ds} on {a['name']}")
    return _launch(tid, "measure", a, None, "", op)


@app.post("/api/migrations")
def migrate(req: Request, d: dict = Body(), s=Depends(role("operator", True))):
    with copies.note() as c:
        t = c.execute("SELECT * FROM jobs WHERE id=? AND type='check'", (str(d.get("check_result")),)).fetchone()
        if not t or t["state"] != "correct" or t["used"]:
            raise error(409, "Run a check that passes first.")
        if time.time() - t["finish"] > config.CHECK_VALID_FOR:
            raise error(409, "The check is more than 15 minutes old. Repeat it before migrating.")
        if d.get("confirmation") != t["vm"]:
            raise error(400, "The name you typed does not match the VM's.")
        a, b = _conn(c, t["source_id"]), _conn(c, t["target_id"])
        _no_doubts(c, t["vm"], t["demo"])
        if c.execute("SELECT 1 FROM changes WHERE state='applying' AND connection_id IN (?,?)", (a["id"], b["id"])).fetchone():
            raise error(409, "A change is being applied on one of the two servers. Wait for it to finish.")
        op = dict(json.loads(t["options"]), foreseen=_foreseen(c, t))
        c.execute("UPDATE jobs SET used=1 WHERE id=?", (t["id"],))
        tid = jobs.create(c, "migrate", a, b, t["vm"], op, s["name"])
        audit(c, s["name"], ip(req), "Migration confirmed",
               f"{t['vm']}: {a['name']} → {b['name']}" + (" (demonstration)" if t["demo"] else ""))
    return _launch(tid, "migrate", a, b, t["vm"], op)


@app.post("/api/jobs/{tid}/reviewed")
def reviewed(tid: str, req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    """A person has checked where the VM is."""
    note = text(d, "note", 300)
    with database(write=True) as c:
        t = c.execute("SELECT * FROM jobs WHERE id=? AND state='halted' AND reviewed IS NULL", (tid,)).fetchone()
        if not t:
            raise error(409, "That job is not waiting for review.")
        if t["lost"] and time.time() - t["finish"] < jobs.REVIEW_AFTER:
            raise error(409, f"The copy that was moving it stopped responding a short while ago and may still be finishing on its own. You can review it from {time.strftime('%H:%M', time.localtime(t['finish'] + jobs.REVIEW_AFTER))}.")
        c.execute("UPDATE jobs SET reviewed=? WHERE id=?", (f"{s['name']}: {note}", tid))
        if jobs.mine(t):
            jobs.archive_journal(t["vm"], t["demo"])
        else:      # its journal is on the disk of the copy that did it
            c.execute("UPDATE jobs SET to_archive=1 WHERE id=?", (tid,))
        audit(c, s["name"], ip(req), "Stopped migration reviewed", f"{t['vm']}: {note}")
    return {}


# ==================== administration ====================
@app.get("/api/users")
def users(s=Depends(role("admin"))):
    with database() as c:
        return [dict({k: u[k] for k in ("id", "name", "source", "role", "is_active", "last_access")},
                     factors=auth.factors(c, u["id"]), me=u["id"] == s["user_id"])
                for u in c.execute("SELECT * FROM users ORDER BY lower(name)").fetchall()]


@app.post("/api/users")
def new_user(req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    name = text(d, "name", 60)
    if d.get("role") not in auth.LEVEL:
        raise error(400, "Choose a role.")
    hash_ = auth.validate_password(str(d.get("password", "")), name)
    with database(write=True) as c:
        if c.execute("SELECT 1 FROM users WHERE lower(name)=lower(?)", (name,)).fetchone():
            raise error(409, "There is already a user with that name.")
        c.execute("INSERT INTO users(name,source,role,hash,created) VALUES(?,'local',?,?,?)",
                  (name, d["role"], hash_, time.time()))
        audit(c, s["name"], ip(req), "User created", f"{name} ({d['role']})")
    return {}


@app.post("/api/users/{uid}")
def change_user(uid: int, req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    if uid == s["user_id"]:
        raise error(400, "You cannot change your own account from here.")
    with database(write=True) as c:
        u = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not u:
            raise error(404, "That user does not exist.")
        what = d.get("action")
        if what == "role" and u["source"] == "local" and d.get("role") in auth.LEVEL:
            c.execute("UPDATE users SET role=? WHERE id=?", (d["role"], uid))
        elif what == "is_active":
            c.execute("UPDATE users SET is_active=? WHERE id=?", (int(bool(d.get("is_active"))), uid))
        elif what == "reset":
            c.execute("UPDATE users SET totp=NULL WHERE id=?", (uid,))
            c.execute("DELETE FROM passkeys WHERE user_id=?", (uid,))
            c.execute("DELETE FROM codes WHERE user_id=?", (uid,))
        else:
            raise error(400, "Change not allowed. The role of a directory account depends on its groups.")
        c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        detail = {"role": f"role {d.get('role')}", "is_active": "enabled" if d.get("is_active") else "disabled",
                   "reset": "second factor reset"}[what]
        audit(c, s["name"], ip(req), "User changed", f"{u['name']}: {detail}")
    return {}


def _ldap_cfg(d, c):
    cfg = {k: (d.get(k) if isinstance(d.get(k), type(v)) else v) for k, v in directory.DEFAULTS.items()}
    cfg = {k: v.strip() if isinstance(v, str) else v for k, v in cfg.items()}
    old = {**directory.DEFAULTS, **setting(c, "ldap", {})}
    password = d.get("bind_password") or None
    if not password and secret_value(c, "ldap"):
        if any(cfg[k] != old[k] for k in ("url", "encrypted", "ca", "bind_dn")):
            raise error(400, "You have changed the server or the account: type the query password again.")
        password = secret_value(c, "ldap")
    u = urlparse(cfg["url"])
    if u.scheme not in ("ldap", "ldaps") or not u.hostname:
        raise error(400, "The address must start with ldap:// or ldaps://.")
    if cfg["encrypted"] not in ("ldaps", "starttls", "none") or cfg["type"] not in ("openldap", "ad"):
        raise error(400, "Check the type and the encryption.")
    if (u.scheme == "ldaps") != (cfg["encrypted"] == "ldaps"):
        raise error(400, "ldaps:// goes with LDAPS encryption; ldap:// goes with StartTLS or unencrypted.")
    if "{user}" not in cfg["filter"]:
        raise error(400, "The filter must contain {user}.")
    if not (cfg["base"] and cfg["attribute"]):
        raise error(400, "The search base or the attribute is missing.")
    for k in directory.FIELDS:
        if m := directory.dn_failure(k, cfg[k]):
            e = error(400, m)
            e.detail["field"] = k
            raise e
    return cfg, password


@app.get("/api/ldap")
def view_ldap(s=Depends(role("admin"))):
    with database() as c:
        return dict({**directory.DEFAULTS, **setting(c, "ldap", {})}, has_password=bool(secret_value(c, "ldap")))


@app.post("/api/ldap/test_it")
def test_ldap(d: dict = Body(), s=Depends(role("admin", True))):
    with database() as c:
        cfg, password = _ldap_cfg(d, c)
    try:
        u = directory.find(cfg, password, text(d, "test_user", 150), review=True)
    except directory.LDAPFailure as e:
        raise error(502, str(e))
    except Exception as e:
        raise error(400, f"The configuration is not valid: {e}")
    if u:
        with database() as c:
            u["clashes"] = bool(c.execute("SELECT 1 FROM users WHERE lower(name)=lower(?) AND source='local'", (u["name"],)).fetchone())
    return dict(found=u)


@app.post("/api/ldap")
def save_ldap(req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    with database(write=True) as c:
        cfg, password = _ldap_cfg(d, c)
        if cfg["is_active"] and not (cfg["admin_group"] or cfg["operator_group"] or cfg["viewer_group"]):
            raise error(400, "Enter at least one group with access; otherwise nobody could sign in.")
        save_setting(c, "ldap", cfg)
        if password:
            save_secret(c, "ldap", password)
        c.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE source='ldap')")
        audit(c, s["name"], ip(req), "Directory configured",
               f"{cfg['url']}, {'active' if cfg['is_active'] else 'inactive'}")
    return {}


@app.get("/api/audit_log")
def audit_log(s=Depends(role("admin"))):
    with database() as c:
        return [dict(r) for r in c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 500")]


@app.get("/api/audit_log.csv")
def audit_csv(s=Depends(role("admin"))):
    b = io.StringIO()
    w = csv.writer(b, delimiter=";")
    w.writerow(["when_text", "user", "ip", "action", "detail", "correct"])
    clean = lambda v: "'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" and v else v
    with database() as c:
        for r in c.execute("SELECT * FROM audit_log ORDER BY id"):
            w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["at"])), clean(r["user"]), r["ip"],
                        r["action"], clean(r["detail"]), "yes" if r["ok"] else "no"])
    return Response("\ufeff" + b.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="audit-log.csv"'})


app.mount("/static", StaticFiles(directory=config.WEB), name="static")


@app.get("/{rest:path}")
def page(rest: str):
    if rest.startswith(("api/", ".well-known/")):
        raise error(404, "Does not exist.")
    return HTMLResponse((config.WEB / "index.html").read_text().replace("<title>Hypervisors<", f"<title>{config.APP_NAME}<"))
