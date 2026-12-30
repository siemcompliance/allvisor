"""Where the data is kept, and encryption of secrets (AES-256-GCM, with the key in a separate file).

SQLite unless told otherwise: a file, nothing to install, a single copy of the program. With PostgreSQL (postgres.py)
several copies can share it. The rest of the program writes one SQL that both understand:
  - "user" always in quotes: without them, PostgreSQL returns its own user;
  - names are compared with lower(name)=lower(?), which in both only touches A-Z;
  - a write transaction is alone in the whole database, whichever copy opens it.
"""
import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config, system

VERSION = 3          # of the tables. It goes up when they change
LIVES_WITH = 3       # the oldest one whose programs can share the database with this one
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, source TEXT NOT NULL,
  role TEXT NOT NULL, hash TEXT, dn TEXT, is_active INTEGER NOT NULL DEFAULT 1,
  totp BLOB, totp_last INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL, last_access REAL);
CREATE TABLE IF NOT EXISTS passkeys(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  cred_id TEXT NOT NULL UNIQUE, key BLOB NOT NULL, counter INTEGER NOT NULL,
  name TEXT NOT NULL, created REAL NOT NULL, used_at REAL);
CREATE TABLE IF NOT EXISTS codes(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  stage TEXT NOT NULL, created REAL NOT NULL, seen REAL NOT NULL, stepped_up REAL NOT NULL DEFAULT 0,
  challenge BLOB, totp_new BLOB, ip TEXT, agent TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS secrets(key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS connections(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE, type TEXT NOT NULL,
  address TEXT NOT NULL, port INTEGER NOT NULL, "user" TEXT NOT NULL, fingerprint TEXT NOT NULL,
  host_key TEXT, demo INTEGER NOT NULL DEFAULT 0, inventory TEXT, updated REAL, error TEXT,
  UNIQUE(address, port));
CREATE TABLE IF NOT EXISTS datacenters(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE, demo INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS clusters(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL COLLATE NOCASE,
  datacenter_id INTEGER NOT NULL REFERENCES datacenters(id) ON DELETE CASCADE, ha TEXT, UNIQUE(datacenter_id, name));
CREATE TABLE IF NOT EXISTS ha_hosts(
  connection_id INTEGER PRIMARY KEY REFERENCES connections(id) ON DELETE CASCADE, state TEXT, detail TEXT, seen REAL,
  vms TEXT, vms_time REAL, sees_network INTEGER, sees_heartbeat INTEGER, bmc_state TEXT, calibrated REAL,
  bmc_address TEXT, bmc_port INTEGER, bmc_user TEXT, bmc_fingerprint TEXT, bmc_system TEXT);
CREATE TABLE IF NOT EXISTS ha_vms(
  cluster_id INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE, vm TEXT NOT NULL, priority TEXT NOT NULL,
  PRIMARY KEY(cluster_id, vm));
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY AUTOINCREMENT, cluster_id INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
  connection_id INTEGER NOT NULL REFERENCES connections(id) ON DELETE CASCADE, server_name TEXT NOT NULL, state TEXT NOT NULL,
  verdict TEXT, created REAL NOT NULL, finish REAL, evidence TEXT, plan TEXT, reason TEXT, off_state TEXT);
CREATE TABLE IF NOT EXISTS speeds(
  connection_id INTEGER NOT NULL REFERENCES connections(id) ON DELETE CASCADE, datastore TEXT NOT NULL,
  gbs REAL NOT NULL, measured REAL NOT NULL, PRIMARY KEY(connection_id, datastore));
CREATE TABLE IF NOT EXISTS jobs(
  id TEXT PRIMARY KEY, type TEXT NOT NULL, source_id INTEGER NOT NULL, target_id INTEGER,
  source TEXT NOT NULL, target TEXT, vm TEXT NOT NULL, options TEXT NOT NULL, demo INTEGER NOT NULL,
  state TEXT NOT NULL, "user" TEXT NOT NULL, created REAL NOT NULL, finish REAL, result TEXT,
  used INTEGER NOT NULL DEFAULT 0, reviewed TEXT);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, "user" TEXT, ip TEXT,
  action TEXT NOT NULL, detail TEXT, ok INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS changes(
  id TEXT PRIMARY KEY, connection_id INTEGER REFERENCES connections(id) ON DELETE CASCADE, server_name TEXT NOT NULL,
  type TEXT NOT NULL, data TEXT NOT NULL, plan TEXT NOT NULL, state TEXT NOT NULL, step INTEGER NOT NULL DEFAULT 0,
  "user" TEXT NOT NULL, created REAL NOT NULL, finish REAL, output TEXT, demo INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS gateways(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  connection_id INTEGER REFERENCES connections(id) ON DELETE SET NULL, demo INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL, data TEXT NOT NULL, last TEXT, seen REAL, created REAL NOT NULL, "user" TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS job_files(job_id TEXT PRIMARY KEY, output TEXT, journal TEXT);
CREATE TABLE IF NOT EXISTS nodes(
  id TEXT PRIMARY KEY, home TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, schema INTEGER NOT NULL, origin TEXT NOT NULL,
  started REAL NOT NULL, beat REAL NOT NULL, skew REAL NOT NULL DEFAULT 0, leaving INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS leases(name TEXT PRIMARY KEY, node TEXT, since REAL);
CREATE TABLE IF NOT EXISTS vault(key TEXT PRIMARY KEY, until REAL NOT NULL, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS ai_access(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE, role TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL, seen REAL, ip TEXT, client TEXT, checked REAL);
CREATE TABLE IF NOT EXISTS ai_requests(
  id TEXT PRIMARY KEY, access_id INTEGER, "user" TEXT NOT NULL, key TEXT NOT NULL, tool TEXT NOT NULL, args TEXT NOT NULL,
  view TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL, finish REAL, change_id TEXT, job_id TEXT, decided TEXT, reason TEXT, demo INTEGER NOT NULL DEFAULT 0, node TEXT);
CREATE INDEX IF NOT EXISTS i_ai_requests ON ai_requests(access_id, key, created);
CREATE TABLE IF NOT EXISTS attempts(key TEXT NOT NULL, at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS i_attempts ON attempts(key, at);
"""
COLUMNS = dict(      # added after the first version: databases created before get them on opening
    connections=[("datacenter_id", "INTEGER REFERENCES datacenters(id) ON DELETE SET NULL"),
                 ("cluster_id", "INTEGER REFERENCES clusters(id) ON DELETE SET NULL"),
                 ("maintenance", "INTEGER NOT NULL DEFAULT 0")],
    jobs=[("home", "TEXT"), ("lost", "TEXT"), ("to_archive", "INTEGER NOT NULL DEFAULT 0")],
    changes=[("node", "TEXT"), ("first_start", "INTEGER NOT NULL DEFAULT 0"), ("doing", "TEXT")],
    gateways=[("node", "TEXT")],
    incidents=[("node", "TEXT"), ("attempts", "INTEGER NOT NULL DEFAULT 0"), ("attempted", "REAL")])
# In the order in which they can be filled
TABLES = ("users", "passkeys", "codes", "sessions", "settings", "secrets", "datacenters", "clusters", "connections", "ha_hosts", "ha_vms",
          "incidents", "speeds", "jobs", "job_files", "audit_log", "changes", "gateways", "ai_access", "ai_requests", "attempts", "vault")
OWN = ("nodes", "leases")      # about the copies that are running: never moved to another database
_key = None
_engine = None


class Unavailable(Exception):
    """The database cannot be reached. Nothing is known to have been saved."""


class Failed(Exception):
    """The database rejected something."""


ERRORS = (sqlite3.Error, Unavailable, Failed)


def sqlite_file():
    return config.DATA_DIR / "panel.db"


class SQLite:
    shared = False

    def __init__(self, path):
        self.path = path

    def describe(self):
        return dict(type="sqlite", file=str(self.path))

    @contextmanager
    def transaction(self, write):
        c = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        try:
            c.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield c
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            c.close()

    def create(self):
        c = sqlite3.connect(self.path)
        c.execute("PRAGMA journal_mode=WAL")
        c.close()
        with self.transaction(True) as c:
            for s in SCHEMA.split(";"):
                c.execute(s)
            for table, columns in COLUMNS.items():
                there_is = {x[1] for x in c.execute(f"PRAGMA table_info({table})")}
                for n, t in columns:
                    if n not in there_is:
                        c.execute(f"ALTER TABLE {table} ADD COLUMN {n} {t}")
        for n in ("", "-wal", "-shm"):
            f = self.path.with_name(self.path.name + n)
            if f.exists():
                os.chmod(f, 0o600)

    def now(self, c):
        return time.time()

    def close(self):
        pass


# ---------- transactions ----------
class _Gate:
    """Lets everyone through except while the data is being moved to another database."""
    def __init__(self):
        self.c, self.inside, self.owner = threading.Condition(), 0, None

    def enter(self):
        with self.c:
            if self.owner == threading.get_ident():
                return
            if not self.c.wait_for(lambda: not self.owner, 300):
                raise Unavailable("The data is being moved to another database.")
            self.inside += 1

    def leave(self):
        with self.c:
            if self.owner != threading.get_ident():
                self.inside -= 1
                self.c.notify_all()

    @contextmanager
    def alone(self):
        with self.c:
            if self.owner:
                raise Unavailable("The data is already being moved.")
            self.owner = threading.get_ident()
            ok = self.c.wait_for(lambda: not self.inside, 60)
            if not ok:
                self.owner = None
                self.c.notify_all()
                raise Unavailable("The panel is too busy. Try again.")
        try:
            yield
        finally:
            with self.c:
                self.owner = None
                self.c.notify_all()


gate = _Gate()


@contextmanager
def database(write=False):
    gate.enter()
    try:
        with _engine.transaction(write) as c:
            yield c
    finally:
        gate.leave()


def persist(f):
    """Saves how something that has already happened ended: if the database is not there, it waits for it. f(c) may run more than once."""
    while True:
        try:
            with database(write=True) as c:
                return f(c)
        except Unavailable:
            time.sleep(3)


def shared():
    return _engine is not None and _engine.shared      # the process of a migration does not open the database


def now(c):
    """The time according to the database, the same for every copy."""
    return _engine.now(c)


def describe():
    return _engine.describe()


def use(engine):
    global _engine
    _engine = engine


def engine():
    return _engine


# ---------- opening ----------
def load_key(create=True, used=False):
    global _key
    f = config.DATA_DIR / "master-key"
    if not f.exists():
        if used:
            raise SystemExit(f"\n{config.APP_NAME} DID NOT START. {f} is missing, and this database already has data encrypted with it. Nothing has been changed, and no other key has been created.\n"
                             "Put there the master-key of the installation that uses this database, from its data folder or its backup. Without it, the saved credentials cannot be recovered.\n"
                             f"If nobody has used that database yet, empty it to begin again: DROP SCHEMA allvisor CASCADE;")
        if not create or sqlite_file().exists() or (config.DATA_DIR / "database.json").exists():
            raise SystemExit(f"{f} is missing. Without that file the saved credentials cannot be read.")
        system.private_file(f, os.urandom(32))
    _key = AESGCM(f.read_bytes())


def init():
    from . import dbfile, postgres
    try:
        d = dbfile.read()
        if d:      # nothing is created until it is known that the database is the right one
            e = dbfile.engine(d)
            e.shared and postgres.wait_for(e, dbfile.PATH)
            dbfile.agree(e)
            load_key(used=e.shared and e.stored_version() is not None)
        else:
            if not postgres.FILE.exists():
                dbfile.agree(SQLite(sqlite_file()))
            load_key()
            e = postgres.configured() or SQLite(sqlite_file())
        use(e)
        prepare_engine(e)
        dbfile.remember(e)
    except Failed as x:
        raise SystemExit(f"\n{config.APP_NAME} DID NOT START. {x}")


def prepare_engine(e):
    """Creates or updates the tables, and checks that this program and this key belong to them."""
    v = e.stored_version() if e.shared else None
    if v and v > VERSION:
        raise SystemExit(f"This database is already used by a newer version of {config.APP_NAME}. Update this copy too.")
    if v is not None and v < VERSION:
        with e.transaction(False) as c:
            t = e.now(c)
            old = [r["name"] for r in c.execute("SELECT * FROM nodes WHERE schema<? AND beat>? AND leaving=0", (LIVES_WITH, t - 60))]
        if old:
            raise SystemExit(f"This version changes the tables and copies with the previous one are still open: {', '.join(old)}. Close them all, and then open this one.")
    if v != VERSION:
        e.create()
    with e.transaction(True) as c:
        r = setting(c, "schema")
        if not e.shared and r and r > VERSION:
            raise SystemExit(f"The data in {config.DATA_DIR} was saved by a newer version of {config.APP_NAME}. Use that one.")
        if r != VERSION:
            save_setting(c, "schema", VERSION)
        check = c.execute("SELECT value FROM secrets WHERE key='key-check'").fetchone()
        if check:
            try:
                decrypt(check[0], "key-check")
            except InvalidTag:
                raise SystemExit("The secrets of this database were encrypted with another key. Put here, in "
                                 f"{config.DATA_DIR / 'master-key'}, the one of the computer where it was created.")
        else:
            save_secret(c, "key-check", "ok")
        if not setting(c, "installation"):
            save_setting(c, "installation", os.urandom(16).hex())


def encrypt(text, purpose):
    n = os.urandom(12)
    return n + _key.encrypt(n, text.encode(), purpose.encode())


def decrypt(datum, purpose):
    return _key.decrypt(datum[:12], datum[12:], purpose.encode()).decode()


def secret_value(c, name):
    r = c.execute("SELECT value FROM secrets WHERE key=?", (name,)).fetchone()
    return decrypt(r[0], name) if r else None


def _put(c, table, name, value):
    c.execute(f"INSERT INTO {table}(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (name, value))


def save_secret(c, name, text):
    _put(c, "secrets", name, encrypt(text, name))


def setting(c, name, default=None):
    r = c.execute("SELECT value FROM settings WHERE key=?", (name,)).fetchone()
    return json.loads(r[0]) if r else default


def save_setting(c, name, value):
    _put(c, "settings", name, json.dumps(value))


# What one request leaves for another, which may reach a different copy
def leave(c, name, text, seconds):
    c.execute("DELETE FROM vault WHERE until<?", (time.time(),))
    c.execute("DELETE FROM vault WHERE key=?", (name,))
    c.execute("INSERT INTO vault(key,until,value) VALUES(?,?,?)", (name, time.time() + seconds, encrypt(text, "vault:" + name)))


def pick_up(c, name):
    """Only once."""
    r = c.execute("SELECT * FROM vault WHERE key=?", (name,)).fetchone()
    if not r:
        return None
    c.execute("DELETE FROM vault WHERE key=?", (name,))
    return decrypt(r["value"], "vault:" + name) if r["until"] >= time.time() else None


def audit(c, user, ip, action, detail="", ok=True):
    c.execute('INSERT INTO audit_log(at,"user",ip,action,detail,ok) VALUES(?,?,?,?,?,?)',
              (time.time(), user, ip, action, detail, int(ok)))
