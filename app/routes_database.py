"""Settings > Database: where the data is, moving it, and the copies that share it."""
import socket

from fastapi import APIRouter, Body, Depends, Request

from . import config, copies, db, dbfile, move, postgres
from .auth import error, ip, role
from .db import Failed, Unavailable, audit, database

router = APIRouter(prefix="/api/database")


def _attempt(f):
    try:
        return f()
    except postgres.Unknown as e:
        x = error(409, str(e), "certificate")
        x.detail["fingerprint"] = e.fingerprint
        raise x
    except (move.CannotMove, Failed) as e:
        raise error(400, str(e))
    except Unavailable as e:
        raise error(502, str(e))
    except SystemExit as e:
        raise error(409, str(e))


def _free():
    if dbfile.PATH:
        raise error(409, f"{dbfile.PATH} says which database is used. It is changed there, not from the panel.")


def _ha_note():
    """The panel cannot start the VM that carries its own database."""
    d = db.describe()
    if d["type"] != "postgresql":
        return None
    here = [h for h, _ in postgres.hosts(d)]
    with database() as c:
        on = {x["address"]: x["name"] for x in c.execute("SELECT * FROM connections WHERE demo=0")}
    for h in here:
        try:
            a = {x[4][0] for x in socket.getaddrinfo(h, None)}
        except OSError:
            a = set()
        for x in {h, *a} & set(on):
            return f"PostgreSQL runs on {on[x]}, one of the servers of this panel. If it fails, the panel stops with it."
    return None


@router.get("")
def view(s=Depends(role("admin"))):
    r = dict(**db.describe(), key=str(config.DATA_DIR / "master-key"), original=str(db.sqlite_file()) if db.shared() and db.sqlite_file().exists() else None, copies=copies.listing(), origin=config.ORIGIN, proxies=[str(x) for x in config.PROXIES], note=_ha_note(),
             fixed=str(dbfile.PATH) if dbfile.PATH else None, container=config.CONTAINER)
    if db.shared():
        r["server"] = db.engine().server()
    return r


@router.post("/test")
def test(d: dict = Body(), s=Depends(role("admin", True))):
    return _attempt(lambda: move.test(d))


@router.post("/postgresql")
def to_postgresql(req: Request, d: dict = Body(), s=Depends(role("admin", True))):
    _free()
    n = _attempt(lambda: move.to_postgres(d, s["name"], ip(req)))
    return dict(rows=sum(n.values()), users=n["users"], connections=n["connections"])


@router.post("/sqlite")
def to_sqlite(req: Request, s=Depends(role("admin", True))):
    _free()
    n = _attempt(lambda: move.to_sqlite(s["name"], ip(req)))
    return dict(rows=sum(n.values()))


@router.post("/invite")
def invite(req: Request, s=Depends(role("admin", True))):
    text, phrase = _attempt(move.invitation)
    with database(write=True) as c:
        audit(c, s["name"], ip(req), "Invitation for another copy", "Valid for 24 hours")
    return dict(file=text, phrase=phrase)
