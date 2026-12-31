"""Passwords, sessions, second factor (TOTP, passkeys, recovery codes) and attempt limits."""
import hashlib
import hmac
import ipaddress
import secrets
import time

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError
from fastapi import HTTPException, Request
from webauthn import (generate_authentication_options, generate_registration_options,
                      options_to_json, verify_authentication_response, verify_registration_response)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

from . import config, directory
from .db import setting, audit, database, encrypt, decrypt, secret_value

PH = PasswordHasher()
_NOBODY = PH.hash(secrets.token_hex(16))
COOKIE = "__Host-panel"
LEVEL = {"viewer": 1, "operator": 2, "admin": 3}
WINDOW, MAX_PER_USER, MAX_IP = 15 * 60, 5, 30


def error(status, text, code=None):
    return HTTPException(status, dict(error=text, code=code))


def h(t):
    return hashlib.sha256(t.encode()).hexdigest()


# ---------- attempts ----------
def spend_attempt(ip, key):
    """Recorded before checking, so that simultaneous attempts cannot slip through."""
    t = time.time()
    with database(write=True) as c:
        c.execute("DELETE FROM attempts WHERE at<?", (t - WINDOW,))
        n = lambda k: c.execute("SELECT count(*) FROM attempts WHERE key=?", (k,)).fetchone()[0]
        if n(key) >= MAX_PER_USER or n("ip:" + ip) >= MAX_IP:
            locked_out = True
        else:
            locked_out = False
            c.executemany("INSERT INTO attempts VALUES(?,?)", [(key, t), ("ip:" + ip, t)])
    if locked_out:
        raise error(429, "Too many failed attempts. Wait 15 minutes.")


def forgive_attempts(c, key, ip):
    c.execute("DELETE FROM attempts WHERE key=?", (key,))
    c.execute("DELETE FROM attempts WHERE key=? AND at=(SELECT max(at) FROM attempts WHERE key=?)", ("ip:" + ip, "ip:" + ip))


# ---------- sessions ----------
def open_session(c, resp, uid, stage, ip, agent, stepped_up=0):
    t = secrets.token_urlsafe(32)
    a = time.time()
    c.execute("DELETE FROM sessions WHERE created<? OR seen<?", (a - config.SESSION_MAX, a - config.SESSION_IDLE))
    c.execute("INSERT INTO sessions(hash,user_id,stage,created,seen,stepped_up,ip,agent) VALUES(?,?,?,?,?,?,?,?)",
              (h(t), uid, stage, a, a, stepped_up, ip, (agent or "")[:200]))
    if stage == "complete":
        c.execute("UPDATE users SET last_access=? WHERE id=?", (a, uid))
    resp.set_cookie(COOKIE, t, httponly=True, samesite="strict", secure=True, path="/",
                    max_age=config.SESSION_MAX)


def read(req: Request):
    if "allvisor.ai" in getattr(req, "scope", {}):       # an AI assistant: only the panel itself puts this here (ai.call)
        return req.scope["allvisor.ai"]
    t = req.cookies.get(COOKIE)
    if not t:
        return None
    a = time.time()
    with database(write=True) as c:
        s = c.execute("SELECT s.*, u.name, u.role, u.source, u.totp, u.totp_last FROM sessions s "
                      "JOIN users u ON u.id=s.user_id WHERE s.hash=? AND u.is_active=1", (h(t),)).fetchone()
        if not s:
            return None
        deadline = config.SESSION_MAX if s["stage"] == "complete" else 600
        if a - s["created"] > deadline or a - s["seen"] > config.SESSION_IDLE:
            c.execute("DELETE FROM sessions WHERE hash=?", (s["hash"],))
            return None
        # The interface's own polling does not count as activity
        if req.headers.get("x-panel-polling") != "1":
            c.execute("UPDATE sessions SET seen=? WHERE hash=?", (a, s["hash"]))
    return s


def session(*stages):
    def dep(req: Request):
        s = read(req)
        if not s or s["stage"] not in stages:
            raise error(401, "Sign in.", "session")
        return s
    return dep


def role(minimum, recent=False):
    def dep(req: Request):
        s = session("complete")(req)
        if LEVEL[s["role"]] < LEVEL[minimum]:
            raise error(403, "Your role does not allow this action.")
        if recent and time.time() - s["stepped_up"] > config.STEP_UP_TTL:
            raise error(403, "Confirm it is you with your second factor.", "step_up")
        return s
    return dep


# ---------- password ----------
def validate_password(password, name):
    if len(password) < 12:
        raise error(400, "The password needs at least 12 characters.")
    if len(password) > 256 or name.lower() in password.lower() or len(set(password)) < 5:
        raise error(400, "Choose a less predictable password that does not contain your user name.")
    return PH.hash(password)


def _verify(hash_, password):
    try:
        return PH.verify(hash_, password)
    except (Argon2Error, InvalidHashError):
        return False


def first_factor(name, password, ip):
    """-> user id. Local accounts first; if there is none, the directory."""
    name = name.strip()[:150]
    k = "u:" + name.lower()
    spend_attempt(ip, k)
    with database() as c:
        u = c.execute("SELECT * FROM users WHERE lower(name)=lower(?)", (name,)).fetchone()
        cfg = {**directory.DEFAULTS, **setting(c, "ldap", {})}
        bind = secret_value(c, "ldap") if cfg["is_active"] else None
    uid = None
    if u and u["source"] == "local":
        if _verify(u["hash"], password) and u["is_active"]:
            uid = u["id"]
    elif cfg["is_active"]:
        try:
            d = directory.authenticate(cfg, bind, name, password)
        except directory.LDAPFailure as e:
            with database(write=True) as c:
                audit(c, name, ip, "Directory unavailable", str(e), False)
            raise error(503, "The directory does not respond. Try later or sign in with a local account.")
        if d and not d["role"]:
            with database(write=True) as c:
                audit(c, name, ip, "Access denied", "Not in any authorized directory group", False)
            raise error(403, "Your account is correct, but it is not in any group with access to the panel.")
        if d:
            with database(write=True) as c:
                v = c.execute("SELECT * FROM users WHERE lower(name)=lower(?)", (d["name"],)).fetchone()
                if v and v["source"] == "local":
                    pass   # never merged with a local account of the same name
                elif v:
                    if v["is_active"]:
                        c.execute("UPDATE users SET role=?, dn=? WHERE id=?", (d["role"], d["dn"], v["id"]))
                        uid = v["id"]
                else:
                    uid = c.execute("INSERT INTO users(name,source,role,dn,created) VALUES(?,'ldap',?,?,?)",
                                    (d["name"], d["role"], d["dn"], time.time())).lastrowid
    else:
        _verify(_NOBODY, password)
    with database(write=True) as c:
        if uid:
            forgive_attempts(c, k, ip)
        else:
            audit(c, name, ip, "Failed sign-in", "Wrong user name or password", False)
    if not uid:
        raise error(401, "Wrong user name or password.")
    return uid


# ---------- second factor ----------
def factors(c, uid):
    u = c.execute("SELECT totp FROM users WHERE id=?", (uid,)).fetchone()
    return dict(totp=bool(u["totp"]),
                passkeys=c.execute("SELECT count(*) FROM passkeys WHERE user_id=?", (uid,)).fetchone()[0])


def totp_step(seed, code):
    code = code.replace(" ", "")
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    now = int(time.time()) // 30
    return next((n for n in (now, now - 1, now + 1)
                 if hmac.compare_digest(pyotp.HOTP(seed).at(n), code)), None)


def check_totp(s, code):
    if not s["totp"]:
        return False
    n = totp_step(decrypt(s["totp"], f"totp:{s['user_id']}"), code)
    if n is None:
        return False
    with database(write=True) as c:   # each code works only once
        return c.execute("UPDATE users SET totp_last=? WHERE id=? AND totp_last<?",
                         (n, s["user_id"], n)).rowcount == 1


def check_code(s, code):
    t = "".join(x for x in code.lower() if x.isalnum())
    with database(write=True) as c:
        return c.execute("DELETE FROM codes WHERE user_id=? AND hash=?", (s["user_id"], h(t))).rowcount == 1


def new_codes(c, uid):
    abc = "abcdefghjkmnpqrstuvwxyz23456789"
    r = ["".join(secrets.choice(abc) for _ in range(12)) for _ in range(10)]
    c.execute("DELETE FROM codes WHERE user_id=?", (uid,))
    c.executemany("INSERT INTO codes VALUES(?,?)", [(uid, h(x)) for x in r])
    return [f"{x[:4]}-{x[4:8]}-{x[8:]}" for x in r]


def _challenge(s, challenge):
    with database(write=True) as c:
        c.execute("UPDATE sessions SET challenge=? WHERE hash=?", (challenge, s["hash"]))


def _spend_challenge(s):
    with database(write=True) as c:
        r = c.execute("SELECT challenge FROM sessions WHERE hash=?", (s["hash"],)).fetchone()
        c.execute("UPDATE sessions SET challenge=NULL WHERE hash=?", (s["hash"],))
    if not r or not r[0]:
        raise error(400, "The passkey request has expired. Try again.")
    return r[0]


def _descriptors(uid):
    with database() as c:
        return [PublicKeyCredentialDescriptor(id=base64url_to_bytes(r[0]))
                for r in c.execute("SELECT cred_id FROM passkeys WHERE user_id=?", (uid,))]


def enroll_options(s):
    o = generate_registration_options(
        rp_id=config.domain(), rp_name=config.APP_NAME, user_name=s["name"],
        user_id=f"user-{s['user_id']}".encode(), exclude_credentials=_descriptors(s["user_id"]),
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED, user_verification=UserVerificationRequirement.REQUIRED))
    _challenge(s, o.challenge)
    return options_to_json(o)


def finish_enroll(s, cred, name):
    challenge = _spend_challenge(s)
    try:
        v = verify_registration_response(credential=cred, expected_challenge=challenge, expected_rp_id=config.domain(),
                                         expected_origin=config.origin(), require_user_verification=True)
    except Exception as e:
        raise error(400, f"The browser did not complete the passkey registration: {e}")
    with database(write=True) as c:
        c.execute("INSERT INTO passkeys(user_id,cred_id,key,counter,name,created) VALUES(?,?,?,?,?,?)",
                  (s["user_id"], bytes_to_base64url(v.credential_id), v.credential_public_key, v.sign_count,
                   (name.strip() or "My device")[:60], time.time()))


def usage_options(s):
    o = generate_authentication_options(rp_id=config.domain(), allow_credentials=_descriptors(s["user_id"]),
                                        user_verification=UserVerificationRequirement.REQUIRED)
    _challenge(s, o.challenge)
    return options_to_json(o)


def check_passkey(s, cred):
    challenge = _spend_challenge(s)
    with database() as c:
        k = c.execute("SELECT * FROM passkeys WHERE cred_id=? AND user_id=?",
                      (str(cred.get("id", "")), s["user_id"])).fetchone()
    if not k:
        return False
    try:
        v = verify_authentication_response(
            credential=cred, expected_challenge=challenge, expected_rp_id=config.domain(),
            expected_origin=config.origin(), credential_public_key=k["key"],
            credential_current_sign_count=k["counter"], require_user_verification=True)
    except (WebAuthnException, ValueError):
        return False
    with database(write=True) as c:
        c.execute("UPDATE passkeys SET counter=?, used_at=? WHERE id=?", (v.new_sign_count, time.time(), k["id"]))
    return True


def second_factor(s, data, ip, codes=True):
    k = f"2f:{s['user_id']}"
    spend_attempt(ip, k)
    if data.get("cred"):
        ok, via = check_passkey(s, data["cred"]), "passkey"
    elif codes and data.get("recovery"):
        ok, via = check_code(s, str(data["recovery"])), "recovery code"
    else:
        ok, via = check_totp(s, str(data.get("code", ""))), "TOTP code"
    with database(write=True) as c:
        if ok:
            forgive_attempts(c, k, ip)
        else:
            audit(c, s["name"], ip, "Failed second factor", via, False)
    if not ok:
        raise error(400, "Not valid. If it was a code, wait for the next one: each works once.")
    return via


def new_seed(s):
    x = pyotp.random_base32()
    with database(write=True) as c:
        c.execute("UPDATE sessions SET totp_new=? WHERE hash=?", (encrypt(x, "totp-new:" + s["hash"]), s["hash"]))
    return x, pyotp.TOTP(x).provisioning_uri(s["name"], issuer_name=config.APP_NAME)


def activate_totp(s, code):
    if not s["totp_new"]:
        raise error(400, "Generate the QR code again.")
    x = decrypt(s["totp_new"], "totp-new:" + s["hash"])
    n = totp_step(x, code)
    if n is None:
        raise error(400, "The code does not match. Check that your phone sets its time automatically.")
    with database(write=True) as c:
        c.execute("UPDATE users SET totp=?, totp_last=? WHERE id=?",
                  (encrypt(x, f"totp:{s['user_id']}"), n, s["user_id"]))
        c.execute("UPDATE sessions SET totp_new=NULL WHERE hash=?", (s["hash"],))


# ---------- API helpers ----------
def ip(req):
    """Who it is. Only the balancers in ALLVISOR_PROXIES are believed about who is behind them, and only what they added themselves."""
    a = req.client.host if req.client else "?"
    if not config.trusted_proxy(a):
        return a
    for x in reversed([x.strip() for v in req.headers.getlist("x-forwarded-for") for x in v.split(",")]):
        try:
            a = str(ipaddress.ip_address(x))
        except ValueError:
            break
        if not config.trusted_proxy(a):
            break
    return a


def text(d, k, maximum=300, mandatory=True):
    v = d.get(k)
    v = v.strip() if isinstance(v, str) else ""
    if (mandatory and not v) or len(v) > maximum or any(ord(x) < 32 for x in v):
        raise error(400, f"Check the field \"{k.replace('_', ' ')}\".")
    return v
