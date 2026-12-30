"""Several copies of the program at once, on the same PostgreSQL database.

All of them serve people. What acts on the servers is done by one copy at a time, and these are the rules:
  - Each copy signs in the table "nodes" every BEAT seconds. One that cannot sign for ALONE seconds stops starting anything.
  - The others only give it up for gone after GONE seconds, more than ALONE. Then they strike it off, and a struck-off copy
    can no longer start anything, even if it wakes up: it has to sign in again under another identity, without its old jobs.
  - Whatever is started on a server is first noted down in the database, with who does it, in a transaction that checks that it is still signed in.
  - What a gone copy left halfway is never repeated blindly: each module says what is done with it (on_orphans).
  - The watching (HA, gateways) is a single role, which one copy has at any time.
With SQLite there is only one copy and all this is always true.
"""
import os
import re
import secrets
import socket
import sys
import threading
import time
from contextlib import contextmanager

from . import config, db, system
from .db import database

BEAT = float(os.environ.get("ALLVISOR_BEAT") or 5)
ALONE, GONE = BEAT * 4, BEAT * 9
START = BEAT * 4         # what an order may take to reach a server since it was checked. ALONE + START < GONE
NAME = re.sub(r"[^\w.-]", "-", os.environ.get("ALLVISOR_NAME") or (config.APP_NAME.lower() if config.CONTAINER and re.fullmatch("[0-9a-f]{12}", socket.gethostname()) else socket.gethostname()))[:60]


class NotSigned(Exception):
    """This copy no longer counts: it must not start anything."""
    def __init__(self):
        super().__init__("This copy of the panel lost contact with the others and has stopped. Nothing else was started from here.")


class Copy:
    id = home = None
    signed = 0.0       # when it last signed
    leads = False
    others = 0
    abstains = 0.0     # until when it does not want to be the one that watches
    error = ""
    busy = 0           # changes under way in this process


me = Copy()
_mine = threading.local()
_count = threading.Lock()
_orphans, _on_lead = [], []
_latch = None


def on_orphans(f):
    """f(c, live, homes): called often, inside a write transaction. live: identities signed in; homes: their data folders."""
    _orphans.append(f)
    return f


def on_lead(f):
    _on_lead.append(f)
    return f


def name_of(node):
    return node.rsplit(".", 1)[0] if node else "?"


# ---------- only one per data folder ----------
def hold_folder():
    """False if another process is already using this data folder."""
    global _latch
    f = open(config.DATA_DIR / "panel.lock", "a+")
    if not system.lock(f):
        f.close()
        return False
    _latch = f
    return True


def free_folder():
    global _latch
    if _latch:
        _latch.close()
        _latch = None


def _home():
    f = config.DATA_DIR / "copy-id"
    if not f.exists():
        system.private_file(f, secrets.token_hex(8).encode())
    return f.read_text().strip()


# ---------- signing in ----------
def sign_in():
    """Raises SystemExit if this copy cannot live with the ones already open."""
    me.home, new = _home(), f"{NAME}.{secrets.token_hex(4)}"
    t0 = time.time()
    with database(write=True) as c:
        t = db.now(c)
        if not db.shared():
            c.execute("DELETE FROM nodes")       # the lock on the folder says that there is no other
        else:
            for n in c.execute("SELECT * FROM nodes WHERE beat>? AND leaving=0", (t - GONE,)).fetchall():
                if n["home"] == me.home:
                    if n["name"] != NAME:
                        raise SystemExit(f"The copy \"{n['name']}\" uses the same data folder identity: this folder was copied from there. Delete {config.DATA_DIR / 'copy-id'} and open it again.")
                    continue      # this same one, before restarting
                if n["origin"] != config.ORIGIN:
                    raise SystemExit(f"The copy \"{n['name']}\" is published at {n['origin']} and this one at {config.ORIGIN}. All must have the same ALLVISOR_ORIGIN: the address of the balancer.")
                if n["name"] == NAME:
                    raise SystemExit(f"There is already an open copy called \"{NAME}\". Give this one another name with ALLVISOR_NAME.")
                if c.execute("SELECT 1 FROM connections WHERE demo=1").fetchone():
                    raise SystemExit("The demonstration is active and its simulated servers live inside the other copy. Remove it there before adding this one.")
            c.execute("DELETE FROM nodes WHERE home=?", (me.home,))
        c.execute("INSERT INTO nodes(id,home,name,version,schema,origin,started,beat) VALUES(?,?,?,?,?,?,?,?)",
                  (new, me.home, NAME, config.VERSION, db.VERSION, config.ORIGIN, t, t))
    me.id, me.signed, me.leads = new, t0, False


def beat():
    t0 = time.time()
    with database(write=True) as c:
        t = db.now(c)
        ok = c.execute("UPDATE nodes SET beat=?, skew=? WHERE id=? AND leaving=0", (t, time.time() - t, me.id)).rowcount
        if ok:
            c.execute("DELETE FROM nodes WHERE beat<?", (t - GONE,))
            rows = c.execute("SELECT * FROM nodes").fetchall()
            live = {n["id"] for n in rows if not n["leaving"]}
            r = c.execute("SELECT node FROM leases WHERE name='watch'").fetchone()
            owner = r["node"] if r and r["node"] in live else None
            if owner == me.id and len(live) > 1 and me.abstains > t0:
                c.execute("DELETE FROM leases WHERE name='watch'")
                owner = None
            elif not owner and (me.abstains < t0 or len(live) == 1):
                c.execute("DELETE FROM leases WHERE name='watch'")
                c.execute("INSERT INTO leases(name,node,since) VALUES('watch',?,?)", (me.id, t))
                owner = me.id
            for f in _orphans:
                f(c, live, {n["home"] for n in rows})
            me.others = len(live) - 1
    if not ok:      # the others gave it up for gone: whatever it had halfway is no longer its own
        me.leads = False
        print(f"{config.APP_NAME}: this copy was struck off by the others and signs in again.", file=sys.stderr, flush=True)
        return sign_in()
    me.signed, me.error = t0, ""
    if owner == me.id and not me.leads:
        for f in _on_lead:
            f()
    me.leads = owner == me.id


def _fresh():
    return not db.shared() or 0 <= time.time() - me.signed < ALONE


def watch():
    while True:
        time.sleep(BEAT)
        try:
            beat()
        except SystemExit as e:       # it no longer fits with the others: it stays closed, saying why
            me.error, me.leads = str(e), False
        except Exception as e:
            if not isinstance(e, db.Unavailable) or not me.error:
                print("Copies:", repr(e), file=sys.stderr, flush=True)
            me.error = str(e)


def leave():
    """Orderly close: another one can watch at once. Its migrations have a while, in case it is only restarting."""
    try:
        with database(write=True) as c:
            c.execute("UPDATE nodes SET leaving=1 WHERE id=?", (me.id,))
            c.execute("DELETE FROM leases WHERE node=?", (me.id,))
    except Exception:
        pass
    me.leads = False


def step_aside(seconds):
    me.abstains = time.time() + seconds


def leads():
    return me.leads and _fresh()


# ---------- before touching a server ----------
@contextmanager
def working(mark=None):
    """The block is a job of this copy as it is signed in now. If it is struck off halfway, start() and note() fail inside."""
    before = getattr(_mine, "mark", None)
    _mine.mark = mark or me.id
    with _count:
        me.busy += 1
    try:
        yield _mine.mark
    finally:
        with _count:
            me.busy -= 1
        _mine.mark = before


def mark():
    return getattr(_mine, "mark", None)


def start():
    """Call right before giving an order to a server."""
    mark = getattr(_mine, "mark", None)
    if mark and (mark != me.id or not _fresh()):
        raise NotSigned


@contextmanager
def note():
    """Transaction to note down something that is about to be done."""
    with database(write=True) as c:
        mark = getattr(_mine, "mark", None) or me.id
        if not c.execute("SELECT 1 FROM nodes WHERE id=? AND leaving=0", (mark,)).fetchone():
            raise NotSigned
        yield c
    start()


def healthy():
    return bool(me.id) and not me.error and _fresh()


def listing():
    with database() as c:
        t = db.now(c)
        w = c.execute("SELECT node FROM leases WHERE name='watch'").fetchone()
        return [dict(name=n["name"], version=n["version"], me=n["id"] == me.id, watches=bool(w) and w["node"] == n["id"], started=n["started"], silent=max(0, round(t - n["beat"])),
                     skew=round(n["skew"], 1), leaving=bool(n["leaving"]), late=t - n["beat"] > ALONE) for n in c.execute("SELECT * FROM nodes ORDER BY name")]
