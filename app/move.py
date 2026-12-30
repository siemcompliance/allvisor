"""Moves all the data between SQLite and PostgreSQL, and adds computers that share it.

The copy is made in a single transaction and read back before accepting it: every row must be equal, one by one.
The database it comes from is only read. If anything fails, nothing has changed and it stays in use.
"""
import base64
import getpass
import hashlib
import json
import math
import os
import re
import secrets
import sys
import time
from urllib.parse import parse_qsl, unquote, urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import config, copies, db, dbfile, postgres, system
from .db import Failed, Unavailable

KIND = {"INTEGER": int, "REAL": float, "TEXT": str, "BLOB": bytes}
JOIN_FOR = 24 * 3600


class CannotMove(Exception):
    pass


def columns(table):
    """[(name, type)] of a table, in the order of its definition."""
    d = re.search(rf"EXISTS {table}\((.*?)\);", db.SCHEMA, re.S)[1]
    flat = re.sub(r"\([^()]*\)", "", d)
    r = [(m[1], KIND[m[2]]) for m in re.finditer(r'(?:^|,)\s*"?(\w+)"?\s+(INTEGER|REAL|TEXT|BLOB)\b', flat)]
    return r + [(n, KIND[t.split()[0]]) for n, t in db.COLUMNS.get(table, [])]


def _exact(v, kind, where):
    """SQLite accepts anything in any column; PostgreSQL does not."""
    if v is None:
        return None
    if kind is str and isinstance(v, bytes):
        v = v.decode("utf-8", "replace")
    if kind is str:
        return str(v).replace("\0", "\ufffd")
    if kind is bytes:
        return v if isinstance(v, bytes) else str(v).encode()
    try:
        r = kind(v)
        if kind is float and not math.isfinite(r) or kind is int and r != v and str(r) != v:
            raise ValueError
        return r
    except (TypeError, ValueError):
        raise CannotMove(f"There is a value in {where} that cannot be moved: {str(v)[:60]!r}.")


def _digest(rows):
    """Does not depend on the order."""
    t = 0
    for r in rows:
        t = (t + int.from_bytes(hashlib.sha256(repr(tuple(r)).encode("utf-8", "surrogatepass")).digest(), "big")) % (1 << 256)
    return t


def _quoted(cols):
    return ",".join(f'"{n}"' for n, _ in cols)


def copy(a, b, say=lambda *x: None):
    """Everything in a goes to b, which must have the tables and be empty. -> {table: rows}"""
    count = {}
    with a.transaction(False) as ca, b.transaction(True) as cb:
        for t in db.TABLES:
            cb.execute(f"DELETE FROM {t}")      # what preparing the tables put there
        for i, t in enumerate(db.TABLES):
            say(i, len(db.TABLES), t)
            cols = columns(t)
            mine = theirs = n = 0
            r = ca.execute(f"SELECT {_quoted(cols)} FROM {t}")
            pack = []

            def put():
                if pack:
                    cb.execute(f"INSERT INTO {t}({_quoted(cols)}) VALUES " + ",".join("(" + ",".join("?" * len(cols)) + ")" for _ in pack), [v for x in pack for v in x])
            for x in r:
                x = tuple(_exact(v, k, f"{t}.{n_}") for v, (n_, k) in zip(tuple(x), cols))
                mine, n = (mine + _digest([x])) % (1 << 256), n + 1
                pack.append(x)
                if len(pack) * len(cols) >= 900:      # SQLite accepts up to 999 values in its oldest versions
                    put()
                    pack = []
            put()
            back = cb.execute(f"SELECT {_quoted(cols)} FROM {t}")
            m = 0
            for x in back:
                theirs, m = (theirs + _digest([tuple(_exact(v, k, t) for v, (_, k) in zip(tuple(x), cols))])) % (1 << 256), m + 1
            if (n, mine) != (m, theirs):
                raise CannotMove(f"The copy of \"{t}\" is not equal to the original ({n} rows here, {m} there). Nothing has been changed.")
            count[t] = n
        _follow_on(ca, a, cb, b)
    return count


def _follow_on(ca, a, cb, b):
    """The numbers of what is created later must not repeat any that was already used, even if it was deleted: the old log talks about them."""
    for t in db.TABLES:
        if not re.search(rf"EXISTS {t}\(\s*id INTEGER PRIMARY KEY", db.SCHEMA):
            continue
        top = ca.execute(f"SELECT max(id) FROM {t}").fetchone()[0] or 0
        if a.shared:
            s = ca.execute("SELECT last_value FROM pg_sequences WHERE schemaname=? AND sequencename=?", (postgres.SPACE, f"{t}_id_seq")).fetchone()
            top = max(top, (s and s[0]) or 0)
        else:
            s = ca.execute("SELECT seq FROM sqlite_sequence WHERE name=?", (t,)).fetchone()
            top = max(top, s[0] if s else 0)
        if not top:
            continue
        if b.shared:
            cb.execute("SELECT setval(?, ?)", (f"{postgres.SPACE}.{t}_id_seq", top))
        elif cb.execute("SELECT 1 FROM sqlite_sequence WHERE name=?", (t,)).fetchone():
            cb.execute("UPDATE sqlite_sequence SET seq=? WHERE name=?", (top, t))
        elif "AUTOINCREMENT" in re.search(rf"EXISTS {t}\((.*?)\);", db.SCHEMA, re.S)[1]:
            cb.execute("INSERT INTO sqlite_sequence(name,seq) VALUES(?,?)", (t, top))


def _idle(c):
    """Nothing may be halfway: whoever is doing it would write its end in the other database."""
    for q, t in (("SELECT 1 FROM jobs WHERE state='running'", "A migration or a check is running."),
                 ("SELECT 1 FROM changes WHERE state='applying'", "A change is being applied on a server."),
                 ("SELECT 1 FROM gateways WHERE state='working'", "A gateway is being changed."),
                 ("SELECT 1 FROM incidents WHERE state IN ('isolating','starting')", "The high availability is starting VMs.")):
        if c.execute(q).fetchone():
            raise CannotMove(t + " Wait for it to finish.")


def _alone(c):
    t = db.now(c)
    for n in c.execute("SELECT * FROM nodes WHERE leaving=0 AND beat>?", (t - copies.GONE,)).fetchall():
        if n["id"] != copies.me.id:
            raise CannotMove(f"The copy \"{n['name']}\" is also using this database. Close the others first.")


def _share_files(e):
    """The output of the old jobs is on this disk: the copies on other computers will want to see it."""
    from . import jobs
    with e.transaction(True) as c:
        for t in c.execute("SELECT * FROM jobs").fetchall():
            if t["home"] and t["home"] != copies.me.home:
                continue
            if t["demo"] or not jobs.folder(t["id"]).exists():
                continue
            lines = "".join(json.dumps(x) + "\n" for x in jobs.steps(t))
            c.execute("INSERT INTO job_files(job_id,output,journal) VALUES(?,?,?) ON CONFLICT DO NOTHING", (t["id"], jobs.output(t), lines))
            c.execute("UPDATE jobs SET home=? WHERE id=?", (copies.me.home, t["id"]))


def _switch(to, keep):
    """keep(): writes on disk which one is used from now on. From there on there is no way back by itself."""
    keep()
    before = db.engine()
    db.use(to)
    dbfile.remember(to)
    before.close()


def test(o):
    """Connects and says what there is, without changing anything."""
    e = postgres.Postgres(postgres.check(o))
    try:
        v = e.server()
        if int(re.match(r"\d+", v)[0]) < 12:
            raise Failed(f"PostgreSQL {v} is too old: version 12 or later is needed.")
        return dict(version=v, empty=e.empty(), clear=postgres.in_the_clear(e.o))
    finally:
        e.close()


def to_postgres(o, who, address=None, say=lambda *x: None):
    """The panel may be open: everything waits while it is moved, a few seconds."""
    if db.shared():
        raise CannotMove("The data is already in PostgreSQL.")
    o = postgres.check(o)
    test(o)
    b = postgres.Postgres(o)
    if not b.empty():
        b.close()
        raise CannotMove("That database already has data from another installation. Use an empty one, or join that installation with \"python -m app join\".")
    a = db.engine()
    with db.gate.alone():
        with a.transaction(False) as c:
            _idle(c)
            if c.execute("SELECT 1 FROM connections WHERE demo=1").fetchone():
                raise CannotMove("Remove the demonstration first: its simulated servers cannot be moved.")
        _share_files(a)
        db.prepare_engine(b)
        count = copy(a, b, say)
        with b.transaction(True) as c:
            db.audit(c, who, address, "Data moved to PostgreSQL", f"{o['host']}, database {o['database']}. {sum(count.values())} rows, checked one by one. The original stays in {db.sqlite_file()}" + (". Without encryption, as asked" if postgres.in_the_clear(o) else ""))
        _switch(b, lambda: dbfile.PATH or postgres.save(o))
        if copies.me.id:
            copies.sign_in()
    return count


def to_sqlite(who, address=None, say=lambda *x: None):
    """Back to a single file, with today's data. The file there was before is kept with its date."""
    if not db.shared():
        raise CannotMove("The data is already in SQLite.")
    a, f = db.engine(), db.sqlite_file()
    new = f.with_name("panel.new.db")
    with db.gate.alone():
        with a.transaction(False) as c:
            _idle(c)
            _alone(c)
        for n in ("", "-wal", "-shm", "-journal"):
            new.with_name(new.name + n).unlink(missing_ok=True)
        b = db.SQLite(new)
        db.prepare_engine(b)
        count = copy(a, b, say)
        with b.transaction(True) as c:
            db.audit(c, who, address, "Data moved to SQLite", f"{sum(count.values())} rows, checked one by one. The PostgreSQL database has not been deleted.")
        import sqlite3
        k = sqlite3.connect(new)
        k.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        k.execute("PRAGMA journal_mode=DELETE")
        k.close()

        def keep():
            t = time.strftime("%Y-%m-%d-%H%M%S")
            for n in ("", "-wal", "-shm"):
                x = f.with_name(f.name + n)
                if x.exists():
                    os.replace(x, f.with_name(f"panel.before-{t}.db{n}"))
            os.replace(new, f)
            if postgres.FILE.exists():
                os.replace(postgres.FILE, postgres.FILE.with_name(f"database.before-{t}.json"))
        old = copies.me.id
        _switch(db.SQLite(f), keep)
        db.prepare_engine(db.engine())
        if old:
            copies.sign_in()
    return count


# ---------- another computer ----------
def _key(phrase, salt):
    return AESGCM(Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(phrase.replace("-", "").replace(" ", "").lower().encode()))


def invitation():
    """-> (file, phrase). The file has what another computer needs, including the key of the secrets, and is useless without the phrase."""
    if not db.shared():
        raise CannotMove("Several copies need the data to be in PostgreSQL.")
    abc = "abcdefghjkmnpqrstuvwxyz23456789"
    phrase = "-".join("".join(secrets.choice(abc) for _ in range(5)) for _ in range(5))
    salt, n = os.urandom(16), os.urandom(12)
    d = dict(database=db.engine().o, key=base64.b64encode((config.DATA_DIR / "master-key").read_bytes()).decode(), origin=config.ORIGIN, until=time.time() + JOIN_FOR)
    e = base64.b64encode
    return json.dumps({"for": config.APP_NAME, "version": 1, "salt": e(salt).decode(), "data": e(n + _key(phrase, salt).encrypt(n, json.dumps(d).encode(), b"join")).decode()}, indent=1), phrase


def join(text, phrase):
    try:
        d = json.loads(text)
        raw = base64.b64decode(d["data"])
        x = json.loads(_key(phrase, base64.b64decode(d["salt"])).decrypt(raw[:12], raw[12:], b"join"))
    except InvalidTag:
        raise CannotMove("The phrase does not open this file.")
    except (ValueError, KeyError, TypeError):
        raise CannotMove("That file is not an invitation from the panel.")
    if x["until"] < time.time():
        raise CannotMove("This invitation has expired. Ask for another one.")
    key, f = base64.b64decode(x["key"]), config.DATA_DIR / "master-key"
    if db.sqlite_file().exists() or postgres.FILE.exists():
        raise CannotMove(f"There is already data in {config.DATA_DIR}. A copy that joins starts empty: use another folder with ALLVISOR_DATA.")
    if f.exists() and f.read_bytes() != key:
        raise CannotMove(f"{f} already exists and is not the key of that installation.")
    created = not f.exists()
    if created:
        system.private_file(f, key)
    try:
        db.load_key()
        y = dbfile.read()
        if y and y["type"] != "postgresql":
            raise CannotMove(f"{dbfile.PATH} says sqlite. To share the data it must say which PostgreSQL the others use.")
        o = y or postgres.check(x["database"])
        e = dbfile.engine(o) if y else postgres.Postgres(o)
        if e.empty():
            raise CannotMove("That database is empty: it is not the one of the installation that made the invitation.")
        db.prepare_engine(e)
        dbfile.remember(e)
        e.close()
        if not y:
            postgres.save(o)
    except BaseException:
        if created:
            f.unlink(missing_ok=True)
        raise
    return x["origin"]


# ---------- console ----------
HELP = """python -m app database                                        where the data is now
python -m app database postgresql postgresql://USER@HOST:5432/DATABASE   move it to PostgreSQL. It asks for the password
      --ca FILE              authority that signed the server's certificate (PEM)
      --fingerprint SHA256   or accept exactly that certificate
      if PostgreSQL has no "ssl", on a closed network, end the address with ?sslmode=disable and put it between quotes
python -m app database move                                   if a YAML file says which database to use: take the data of this folder to it
python -m app database sqlite                                 bring it back to a file, with today's data
python -m app database sqlite --original                      go back to the file from before moving, as it was that day
python -m app database invite FILE                            create the file with which another computer joins"""


def _password():
    p = os.environ.get("ALLVISOR_DATABASE_PASSWORD")
    if p is None:
        p = getpass.getpass("Password of the PostgreSQL user: ") if system.terminal(sys.stdin) else sys.stdin.readline().rstrip("\n")
    return p


def _closed():
    config.prepare()
    if not copies.hold_folder():
        raise SystemExit("The panel is open. Close it first, or do this from Settings > Database.")


def console(args):
    try:
        _console(args)
    except (CannotMove, Failed, Unavailable, postgres.Unknown) as e:
        tail = "" if not isinstance(e, postgres.Unknown) else (f"\nIf you recognize that certificate, add this line to {dbfile.PATH}:\n  fingerprint: {e.fingerprint}" if dbfile.PATH
                                                               else f"\nIf you recognize that certificate, repeat it adding: --fingerprint {e.fingerprint}")
        raise SystemExit(f"NOT DONE. {e}{tail}")


def _to_what_the_file_says():
    """The data of this folder goes to the database of the YAML file."""
    _closed()
    y = dbfile.read()
    if not y:
        raise CannotMove("There is no YAML file: set ALLVISOR_DATABASE_FILE.")
    m = dbfile.mark() or dict(type="postgresql" if postgres.FILE.exists() else "sqlite")
    if m["type"] == y["type"]:
        db.init()
        raise CannotMove("The data is already where the file says." if y["type"] == "sqlite" else
                         "The data is already in PostgreSQL. To take it to another PostgreSQL, use its own tools (pg_dump and pg_restore) with the panel closed, and change the file.")
    db.load_key(False)
    if y["type"] == "postgresql":
        if not db.sqlite_file().exists():
            raise CannotMove(f"There is no data to move in {config.DATA_DIR}.")
        a = db.SQLite(db.sqlite_file())
        db.use(a)
        db.prepare_engine(a)
        copies.me.home = copies._home()
        n = to_postgres(y, "console", "console")
        print(f"Done: {n['users']} accounts, {n['connections']} servers and {n['audit_log']} log entries moved to PostgreSQL and checked, {sum(n.values())} rows in all.\nThe original stays untouched in {db.sqlite_file()}.\n"
              f"IMPORTANT: the key of the saved passwords is not in PostgreSQL. Keep a copy of {config.DATA_DIR / 'master-key'} somewhere else, never next to the copies of the database.")
        return
    if not postgres.FILE.exists():
        raise CannotMove(f"To bring the data from PostgreSQL, leave {dbfile.PATH.name} as it was before, run \"python -m app database sqlite\" and then write \"type: sqlite\" in it.")
    db.use(postgres.configured())
    db.prepare_engine(db.engine())
    n = to_sqlite("console", "console")
    print(f"Done: {sum(n.values())} rows moved to {db.sqlite_file()} and checked. The PostgreSQL database has not been deleted.")


def _console(args):
    if args[0] == "join":
        if len(args) != 2:
            raise SystemExit("python -m app join FILE")
        _closed()
        phrase = os.environ.get("ALLVISOR_JOIN_PHRASE") or (getpass.getpass("Phrase of the invitation: ") if system.terminal(sys.stdin) else sys.stdin.readline().strip())
        origin = join(open(args[1], encoding="utf-8").read(), phrase)
        print(f"Done. This computer now shares the data with the others. Delete {args[1]}.\nAll the copies must have ALLVISOR_ORIGIN={origin} and, if there is a balancer, ALLVISOR_PROXIES.")
        return
    what = args[1] if len(args) > 1 else ""
    if not what:
        config.prepare()
        y = dbfile.read()
        if y:
            pg = y["type"] == "postgresql"
            print((f"PostgreSQL at {', '.join(f'{h}:{p}' for h, p in postgres.hosts(y))}, database {y['database']}, user {y['user']}." if pg else f"SQLite, in {db.sqlite_file()}.")
                  + f"\nSaid by {dbfile.PATH}, which {config.APP_NAME} only reads.\n\n{HELP}")
        elif postgres.FILE.exists():
            db.load_key(False)
            d = postgres.Postgres(postgres.read()).describe()
            print(f"PostgreSQL at {', '.join(f'{h}:{p}' for h, p in postgres.hosts(d))}, database {d['database']}, user {d['user']}.\n\n{HELP}")
        else:
            print(f"SQLite, in {db.sqlite_file()}.\n\n{HELP}")
        return
    if what == "move" and len(args) == 2:
        return _to_what_the_file_says()
    if what == "postgresql" and len(args) > 2:
        if dbfile.PATH:
            raise CannotMove(f"{dbfile.PATH} says which database is used. Write the new one there and then run: python -m app database move")
        u, o = urlparse(args[2]), {}
        if u.scheme not in ("postgresql", "postgres") or not u.hostname or not u.username or len(u.path) < 2:
            raise SystemExit("The address must look like postgresql://USER@HOST:5432/DATABASE")
        if u.password:
            raise SystemExit("Do not put the password in the command: other users of this computer could see it. It is asked for.")
        for k, v in parse_qsl(u.query, keep_blank_values=True):
            if k != "sslmode":
                raise SystemExit(f"\"{k}\" cannot be used in the address. Only sslmode can.")
            o[k] = v or "empty"
        rest = args[3:]
        while rest:
            if rest[0] == "--ca" and len(rest) > 1:
                o["ca"] = open(rest[1]).read()
            elif rest[0] == "--fingerprint" and len(rest) > 1:
                o["fingerprint"] = rest[1]
            else:
                raise SystemExit(HELP)
            rest = rest[2:]
        host = u.netloc.rsplit("@", 1)[1]
        o.update(host=host, database=unquote(u.path[1:]), user=unquote(u.username), password=_password())
        if postgres.in_the_clear(postgres.check(o)):
            print(f"WARNING. {postgres.CLEAR}")
        _closed()
        db.init()
        copies.me.home = copies._home()
        n = to_postgres(o, "console", "console")
        print(f"Done: {n['users']} accounts, {n['connections']} servers and {n['audit_log']} log entries moved and checked, {sum(n.values())} rows in all.\n"
              f"The original stays untouched in {db.sqlite_file()}.\nIMPORTANT: the key of the saved passwords is not in PostgreSQL. Keep a copy of {config.DATA_DIR / 'master-key'} somewhere else, never next to the copies of the database.")
        return
    if what == "sqlite" and args[2:] == ["--original"]:
        _closed()
        y, m = dbfile.read(), dbfile.mark()
        if y and y["type"] != "sqlite":
            raise CannotMove(f"First write \"type: sqlite\", alone, in {dbfile.PATH}.")
        if not (postgres.FILE.exists() or m and m["type"] == "postgresql") or not db.sqlite_file().exists():
            raise CannotMove("There is no original to go back to.")
        if postgres.FILE.exists():
            os.replace(postgres.FILE, postgres.FILE.with_name(f"database.before-{time.strftime('%Y-%m-%d-%H%M%S')}.json"))
        dbfile.remember(db.SQLite(db.sqlite_file()))
        print(f"Done. From now on {db.sqlite_file()} is used, as it was before moving. What was done since then stays only in PostgreSQL.\nMake sure that no other copy is still open on that database: two panels must not watch the same servers.")
        return
    if what == "sqlite" and len(args) == 2:
        _closed()
        db.init()
        n = to_sqlite("console", "console")
        print(f"Done: {sum(n.values())} rows moved and checked. The PostgreSQL database has not been deleted."
              + (f"\nNow leave only \"type: sqlite\" in {dbfile.PATH}: it does not start until the file says the same." if dbfile.PATH else ""))
        return
    if what == "invite" and len(args) == 3:
        config.prepare()
        db.init()
        text, phrase = invitation()
        system.private_file(args[2], text.encode())
        print(f"Take {args[2]} to the other computer and run there: python -m app join {os.path.basename(args[2])}\nIt will ask for this phrase, which is not shown again. Send it by another route:\n\n  {phrase}\n\nIt works for 24 hours.")
        return
    raise SystemExit(HELP)
