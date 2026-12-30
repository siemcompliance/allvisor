"""PostgreSQL, for those who want it: the connection, its settings and what differs from SQLite.

The settings are in database.json, in the data folder, with the password encrypted. The connection goes over TLS,
except to this same computer or if a person asked for sslmode=disable, and the server is identified by an authority or by its certificate's fingerprint.
"""
import base64
import hashlib
import json
import os
import re
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from functools import lru_cache

from pg8000.converters import make_params
from pg8000.core import CoreConnection
from pg8000.exceptions import DatabaseError, InterfaceError

from . import config, db
from .db import Failed, Unavailable

FILE = config.DATA_DIR / "database.json"
SPACE = "allvisor"          # the schema of PostgreSQL where the tables go
LOCK = 0x416C6C566973       # the write turn. If a computer freezes while it has it, PostgreSQL takes it away in 6 s, before the others stop waiting (10 s)
IDLE, MOST = 8, 24          # open connections kept, and at most
GONE = {"57P01", "57P02", "57P03", "57P05", "25006", "53300", "55P03", "25P03"}      # closing, starting, read-only, full, or too busy


class Unknown(Exception):
    """The server's certificate is not signed by a known authority. The fingerprint, for a person to decide."""
    def __init__(self, fingerprint):
        super().__init__(f"The server's certificate is not signed by a known authority. Its SHA-256 fingerprint is {fingerprint}.")
        self.fingerprint = fingerprint


def _hash(der):
    return hashlib.sha256(der).hexdigest()


class _Pinned(ssl.SSLContext):
    """Accepts that certificate and no other, before the password is sent."""
    pin = None

    def wrap_socket(self, *a, **k):
        s = super().wrap_socket(*a, **k)
        if _hash(s.getpeercert(True)) != self.pin:
            s.close()
            raise ssl.SSLError("The PostgreSQL server's certificate has changed since you accepted it.")
        return s


def _context(o):
    if o.get("fingerprint"):
        x = _Pinned(ssl.PROTOCOL_TLS_CLIENT)
        x.check_hostname, x.verify_mode, x.pin = False, ssl.CERT_NONE, o["fingerprint"]
        return x
    x = ssl.create_default_context(cadata=o.get("ca") or None)
    if o.get("ca"):      # home-made authorities often lack formalities that Python has started to require
        x.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return x


def _this_computer(host):
    return host in ("localhost", "127.0.0.1", "::1")


def in_the_clear(o):
    """Does what travels to the database go without encryption over a network, because somebody asked for it?"""
    return o.get("sslmode") == "disable" and not all(_this_computer(h) for h, _ in hosts(o))


CLEAR = "The connection to PostgreSQL is NOT encrypted (sslmode=disable). Whoever can see that network can read the data of the panel, and perhaps the password of the database, and could change what travels. Use it only on a closed network."


def hosts(o):
    """"a,b:5433" -> [(a, 5432), (b, 5433)]. With several, the one that accepts writes is used."""
    r = []
    for h in o["host"].split(","):
        m = re.fullmatch(r"\s*(?:\[([^\]]+)\]|([^:\s]+|[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:.]*))(?::(\d+))?\s*", h, re.I)
        if not m:
            raise Failed(f"The address \"{h.strip()}\" is not in the expected format.")
        r.append((m[1] or m[2], int(m[3] or o.get("port") or 5432)))
    return r


def _probe_certificate(host, port):
    """The certificate the server shows, without sending it anything."""
    s = socket.create_connection((host, port), 8)
    try:
        s.sendall(b"\0\0\0\x08\x04\xd2\x16\x2f")
        if s.recv(1) != b"S":
            return None
        x = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        x.check_hostname, x.verify_mode = False, ssl.CERT_NONE
        with x.wrap_socket(s, server_hostname=host) as t:
            return _hash(t.getpeercert(True))
    finally:
        s.close()


def _why(e):
    while e.__cause__ and not isinstance(e, (DatabaseError, ssl.SSLError)):
        e = e.__cause__
    if isinstance(e, DatabaseError) and e.args and isinstance(e.args[0], dict):
        return e.args[0].get("M", "no detail")
    return e.strerror if isinstance(e, OSError) and not isinstance(e, ssl.SSLError) and e.strerror else str(e)


def _open_one(o, host, port):
    options = dict(user=o["user"], host=host, port=port, database=o["database"], password=o["password"], timeout=15,
                   application_name=f"{config.APP_NAME} {socket.gethostname()}"[:63])
    try:
        try:
            c = CoreConnection(**options, ssl_context=False if o.get("sslmode") == "disable" else _context(o))
        except InterfaceError as e:
            if "refuses SSL" not in str(e):
                raise
            if not _this_computer(host):
                raise Failed(f"PostgreSQL at {host} does not accept encrypted connections. Turn on \"ssl\" there: without it, the data would travel in the clear. "
                             "If you accept that, on a closed network, ask for it with sslmode=disable.")
            c = CoreConnection(**options, ssl_context=False)
    except ssl.SSLCertVerificationError as e:
        if e.verify_code in (10,):
            raise Failed(f"The certificate of PostgreSQL at {host} has expired.")
        if e.verify_code == 62 or "ostname mismatch" in str(e) or "IP address mismatch" in str(e):
            if o.get("ca"):
                raise Failed(f"The certificate of PostgreSQL is not for \"{host}\". Use the name it was issued to.")
        if o.get("ca"):
            raise Failed(f"The certificate of PostgreSQL at {host} is not signed by that authority: {e.verify_message}.")
        raise Unknown(_probe_certificate(host, port))
    except DatabaseError as e:
        code = e.args[0].get("C") if e.args and isinstance(e.args[0], dict) else ""
        text = f"PostgreSQL at {host}:{port} says: {_why(e)}"
        raise (Unavailable if code in GONE or code[:2] == "08" else Failed)(text)
    except (InterfaceError, OSError) as e:
        raise Unavailable(f"PostgreSQL does not answer at {host}:{port}: {_why(e)}")
    try:
        c._usock.settimeout(30)
        for k, v in (("TCP_KEEPIDLE", 15), ("TCP_KEEPALIVE", 15), ("TCP_KEEPINTVL", 5), ("TCP_KEEPCNT", 3)):
            if hasattr(socket, k):
                c._usock.setsockopt(socket.IPPROTO_TCP, getattr(socket, k), v)
        c.execute_simple(f"SET search_path TO {SPACE}; SET lock_timeout TO '10s'; SET statement_timeout TO '25s'; SET idle_in_transaction_session_timeout TO '60s'; "
                         "SET client_encoding TO 'UTF8'; SET extra_float_digits TO 1; SET bytea_output TO 'hex'; SET synchronous_commit TO 'on'")
        r = c.execute_simple("SELECT pg_is_in_recovery()::int")
    except (DatabaseError, InterfaceError, OSError) as e:
        _close(c)
        raise Unavailable(f"PostgreSQL at {host}:{port} cut the connection: {_why(e)}")
    if r.rows[0][0]:
        _close(c)
        raise Unavailable(f"PostgreSQL at {host}:{port} is a read-only replica.")
    return c


def _close(c):
    try:
        c.close()
    except Exception:
        pass


def connect(o):
    bad = []
    for h, p in hosts(o):
        try:
            return _open_one(o, h, p)
        except Unavailable as e:
            bad.append(str(e))
    raise Unavailable(" ".join(bad))


# ---------- the same SQL ----------
def _row_class(columns):
    """Rows like the ones of sqlite3: by position and by name."""
    where = {}
    for i, n in enumerate(columns):
        where.setdefault(n, i)

    class R(tuple):
        __slots__ = ()

        def keys(self):
            return list(where)

        def __getitem__(self, k):
            return tuple.__getitem__(self, where[k] if isinstance(k, str) else k)
    return R


@lru_cache(500)
def translate(sql):
    n = 0

    def one(m):
        nonlocal n
        if m[0] != "?":
            return m[0]
        n += 1
        return f"${n}"
    return re.sub(r"'[^']*'|\?", one, sql.replace("lower(?)", 'lower(? COLLATE "C")'))


def _value(v):
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, str) and "\0" in v:      # PostgreSQL cannot keep it in a text
        return v.replace("\0", "\ufffd")
    return v


class Cursor:
    def __init__(self, conn, rows, count):
        self._conn, self._rows, self.rowcount = conn, iter(rows), count

    def fetchone(self):
        return next(self._rows, None)

    def fetchall(self):
        return list(self._rows)

    def __iter__(self):
        return self._rows

    @property
    def lastrowid(self):
        return self._conn.execute("SELECT lastval()").fetchone()[0]


class Connection:
    def __init__(self, core):
        self.core, self.broken = core, False

    def execute(self, sql, values=()):
        try:
            r = self.core.execute_unnamed(translate(sql), make_params(self.core.py_types, [_value(v) for v in values]))
        except DatabaseError as e:
            code = e.args[0].get("C", "") if e.args and isinstance(e.args[0], dict) else ""
            if code in GONE or code[:2] == "08":
                self.broken = True
                raise Unavailable(f"PostgreSQL says: {_why(e)}")
            raise Failed(f"PostgreSQL says: {_why(e)}")
        except (InterfaceError, OSError) as e:
            self.broken = True
            raise Unavailable(f"The connection with PostgreSQL was lost: {_why(e)}")
        R = _row_class([x["name"] for x in r.columns]) if r.columns else tuple
        return Cursor(self, [R(x) for x in r.rows or ()], r.row_count)

    def executemany(self, sql, many):
        for v in many:
            self.execute(sql, v)


# ---------- the tables ----------
def tables():
    """The same tables, with the types of PostgreSQL."""
    s = db.SCHEMA
    s = re.sub(r"\bid INTEGER PRIMARY KEY( AUTOINCREMENT)?", "id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY", s)
    unique = []
    for t in re.finditer(r"EXISTS (\w+)\((.*?)\);", s, re.S):
        if "name TEXT NOT NULL UNIQUE COLLATE NOCASE" in t[2]:
            unique.append(f"CREATE UNIQUE INDEX IF NOT EXISTS u_{t[1]}_name ON {t[1]}(lower(name))")
        elif "COLLATE NOCASE" in t[2]:
            unique.append(f"CREATE UNIQUE INDEX IF NOT EXISTS u_{t[1]}_name ON {t[1]}(datacenter_id, lower(name))")
    s = s.replace(", UNIQUE(datacenter_id, name)", "").replace("UNIQUE COLLATE NOCASE", 'COLLATE "C"').replace("COLLATE NOCASE", 'COLLATE "C"')
    return [_types(x) for x in s.split(";") if x.strip()] + unique


def _types(s):
    return re.sub(r"\bREAL\b", "DOUBLE PRECISION", re.sub(r"\bBLOB\b", "BYTEA", re.sub(r"\bINTEGER\b", "BIGINT", s)))


class Postgres:
    shared = True

    def __init__(self, options):
        self.o, self.idle, self.c, self.turn = options, [], threading.Lock(), threading.BoundedSemaphore(MOST)

    def describe(self):
        return dict(type="postgresql", **{k: self.o[k] for k in ("host", "port", "database", "user")},
                    sslmode=self.o.get("sslmode") or "", clear=in_the_clear(self.o),
                    verified="none" if self.o.get("sslmode") == "disable" else "fingerprint" if self.o.get("fingerprint") else "authority" if self.o.get("ca") else "system")

    def _take(self, begin):
        """A connection with the transaction already open. One kept from before may be dead: nothing has been asked yet, so another is opened."""
        while True:
            with self.c:
                k = self.idle.pop() if self.idle else None
            new = k is None
            k = k or connect(self.o)
            try:
                k.execute_simple(begin)
                return k
            except DatabaseError as e:
                _close(k)
                if new or (e.args[0].get("C") if isinstance(e.args[0], dict) else "") == "55P03":
                    raise Unavailable(f"PostgreSQL says: {_why(e)}")
            except (InterfaceError, OSError) as e:
                _close(k)
                if new:
                    raise Unavailable(f"The connection with PostgreSQL was lost: {_why(e)}")

    @contextmanager
    def transaction(self, write):
        if not self.turn.acquire(timeout=20):
            raise Unavailable("Too many operations are waiting for PostgreSQL.")
        k, back = None, False
        try:
            k = self._take(f"BEGIN; SET LOCAL idle_in_transaction_session_timeout TO '6s'; SELECT pg_advisory_xact_lock({LOCK})" if write else "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            c = Connection(k)
            try:
                yield c
                if c.broken:
                    raise Unavailable("The connection with PostgreSQL was lost.")
                if k._transaction_status == b"E":      # COMMIT would undo everything without saying so
                    raise Failed("The operation was left halfway in the database.")
                c.execute("COMMIT")
                back = True
            except BaseException:
                if not c.broken:
                    try:
                        k.execute_simple("ROLLBACK")
                        back = True
                    except Exception:
                        pass
                raise
        finally:
            with self.c:
                keep = back and len(self.idle) < IDLE
                if keep:
                    self.idle.append(k)
            if k and not keep:
                _close(k)
            self.turn.release()

    def stored_version(self):
        """None: it has no tables of ours yet."""
        with self.transaction(False) as c:
            if not c.execute("SELECT to_regclass(?)", (f"{SPACE}.settings",)).fetchone()[0]:
                return None
            r = c.execute("SELECT value FROM settings WHERE key='schema'").fetchone()
            return int(r[0]) if r else None

    def create(self):
        try:
            with self.transaction(True) as c:
                if not c.execute("SELECT 1 FROM pg_namespace WHERE nspname=?", (SPACE,)).fetchone():
                    c.execute(f"CREATE SCHEMA {SPACE}")
                for s in tables():
                    c.execute(s)
                for table, columns in db.COLUMNS.items():
                    for n, t in columns:
                        c.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {n} {_types(t)}")
        except Failed as e:
            raise Failed(f"{e} The user \"{self.o['user']}\" must be able to create its tables: make it the owner of the database.")

    def empty(self):
        with self.transaction(False) as c:
            if not c.execute("SELECT to_regclass(?)", (f"{SPACE}.users",)).fetchone()[0]:
                return True
            return not any(c.execute(f"SELECT 1 FROM {t} LIMIT 1").fetchone() for t in ("users", "connections", "audit_log", "jobs"))

    def now(self, c):
        return c.execute("SELECT extract(epoch FROM clock_timestamp())::float8").fetchone()[0]

    def server(self):
        with self.transaction(False) as c:
            return c.execute("SHOW server_version").fetchone()[0].split()[0]

    def close(self):
        with self.c:
            for k in self.idle:
                _close(k)
            self.idle = []


# ---------- settings ----------
def check(o):
    """The options as they will be kept, or Failed with what is wrong."""
    g = lambda k, n: str(o.get(k) or "").strip()[:n]
    r = dict(host=g("host", 500), port=o.get("port") or 5432, database=g("database", 63), user=g("user", 63), password=str(o.get("password") or ""),
             ca=g("ca", 200_000), fingerprint=g("fingerprint", 95).replace(":", "").lower(), sslmode=g("sslmode", 20).lower())
    if not r["host"] or not r["database"] or not r["user"]:
        raise Failed("The address, the database or the user is missing.")
    if not str(r["port"]).isdigit() or not 0 < int(r["port"]) < 65536:
        raise Failed("Check the port.")
    r["port"] = int(r["port"])
    hosts(r)
    if r["fingerprint"] and not re.fullmatch("[0-9a-f]{64}", r["fingerprint"]):
        raise Failed("The fingerprint must have 64 hexadecimal digits.")
    if r["sslmode"] in ("require", "verify-ca", "verify-full"):
        r["sslmode"] = ""       # what is done anyway: encrypted, and checking who the server is
    if r["sslmode"] not in ("", "disable"):
        raise Failed("\"sslmode\" can only be disable, which does not encrypt, or verify-full, which is what is done without it.")
    if r["sslmode"] and (r["ca"] or r["fingerprint"]):
        raise Failed("With sslmode=disable there is no certificate to check: remove the authority or the fingerprint, or remove sslmode.")
    if r["ca"]:
        try:
            ssl.create_default_context(cadata=r["ca"])
        except (ssl.SSLError, ValueError):
            raise Failed("The authority is not a certificate in PEM format.")
    return r


def save(o):
    d = {k: v for k, v in o.items() if k != "password"}
    d["password"] = base64.b64encode(db.encrypt(o["password"], "database")).decode()
    t = FILE.with_suffix(".tmp")
    t.unlink(missing_ok=True)
    from . import system
    system.private_file(t, json.dumps(d, indent=1).encode())
    os.replace(t, FILE)


def read():
    d = json.loads(FILE.read_text())
    d["password"] = db.decrypt(base64.b64decode(d["password"]), "database")
    return d


def configured():
    """The engine of database.json, or None. If PostgreSQL is starting at the same time as this computer, it waits."""
    if not FILE.exists():
        return None
    try:
        e = Postgres(read())
    except Exception as x:
        raise SystemExit(f"{FILE} cannot be read with this master-key ({type(x).__name__}).")
    return wait_for(e, FILE)


def wait_for(e, file):
    finish, said = time.time() + float(os.environ.get("ALLVISOR_DATABASE_WAIT") or 60), False
    while True:
        try:
            e.server()
            if in_the_clear(e.o):
                print(f"WARNING. {CLEAR}", flush=True)
            return e
        except Unknown as x:
            more = f"\nIf you recognize that certificate, add this line to {file}:\n  fingerprint: {x.fingerprint}" if file != FILE else ""
            raise SystemExit(f"\n{config.APP_NAME} DID NOT START. {x}{more}")
        except Failed as x:
            raise SystemExit(f"\n{config.APP_NAME} DID NOT START. {x}")
        except Unavailable as x:
            if time.time() > finish:
                raise SystemExit(f"\n{config.APP_NAME} DID NOT START: it cannot reach its database. {x}\nThe settings are in {file}.")
            if not said:
                print(f"Waiting for the database. {x}", flush=True)
                said = True
            time.sleep(2)
