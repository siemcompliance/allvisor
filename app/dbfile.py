"""The database decided from outside: a YAML file that a person writes and AllVisor only reads (ALLVISOR_DATABASE_FILE).

It rules over anything else. This module also remembers, in the data folder, which database the data of this installation is in, so that
a mistake in the file never opens an empty panel without a word.
"""
import json
import os
import re
import sqlite3
from pathlib import Path

import yaml

from . import config, db, postgres, system
from .db import Failed

PATH = Path(os.environ["ALLVISOR_DATABASE_FILE"]).absolute() if os.environ.get("ALLVISOR_DATABASE_FILE") else None
ABSENT = None
if PATH and config.CONTAINER:      # the image always says where the file would be. If nobody put it there, there is no file: the data begins in the volume
    try:
        PATH.lstat()
    except FileNotFoundError:
        ABSENT, PATH = PATH, None
    except OSError:
        pass
KEYS = ("type", "host", "port", "database", "user", "password", "password_file", "ca", "ca_file", "fingerprint", "sslmode")
MARK = config.DATA_DIR / "database-in-use.json"
NAMES = {"postgresql": "PostgreSQL", "sqlite": "a file"}


# ---------- the file ----------
def _text(f, what):
    try:
        return f.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise Failed(f"{f} does not exist. It is {what}.")
    except IsADirectoryError:
        raise Failed(f"{f} is a folder, not a file. Docker creates one when the file to mount did not exist: delete that folder outside, create the file and start again.")
    except PermissionError:
        who = f"user {os.getuid()}" if hasattr(os, "getuid") else "the user that runs the panel"
        raise Failed(f"{f} exists, but {who} cannot read it. "
                     + ("Outside, let everybody read it and the folder it is in (chmod 755 the folder, 644 the file), and close the folder above (chmod 700)." if config.CONTAINER else "Change its permissions."))
    except (OSError, UnicodeDecodeError) as e:
        raise Failed(f"{f} cannot be read: {type(e).__name__}.")


def _parse(text):
    """Everything is text, so that a password like 0123 or yes is not turned into something else. Errors never show what the file says: it may have a password."""
    try:
        root = yaml.compose(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError as e:
        m = getattr(e, "problem_mark", None)
        raise Failed(f"{PATH} is not valid YAML{f', line {m.line + 1}' if m else ''}. If a value has symbols, put it between single quotes.")
    if root is None:
        raise Failed(f"{PATH} is empty.")
    if not isinstance(root, yaml.MappingNode):
        raise Failed(f"{PATH} must have lines like \"host: db.example.com\".")
    d = {}
    for k, v in root.value:
        line = k.start_mark.line + 1
        if not isinstance(k, yaml.ScalarNode) or k.value not in KEYS:
            raise Failed(f"{PATH}, line {line}: that setting is not known. The valid ones are: {', '.join(KEYS)}.")
        if k.value in d:
            raise Failed(f"{PATH}, line {line}: \"{k.value}\" is repeated.")
        if k.value == "host" and isinstance(v, yaml.SequenceNode) and v.value and all(isinstance(x, yaml.ScalarNode) for x in v.value):
            d["host"] = ",".join(x.value for x in v.value)
        elif isinstance(v, yaml.ScalarNode):
            if k.value == "password" and v.style is None and text[v.end_mark.index:].split("\n", 1)[0].strip():
                raise Failed(f"{PATH}, line {line}: the password has a space followed by \"#\", which starts a comment. Put it between single quotes.")
            d[k.value] = v.value
        else:
            raise Failed(f"{PATH}, line {line}: \"{k.value}\" must be a single value.")
    return d


def read():
    """-> None without a file, or dict(type="sqlite") or dict(type="postgresql", and the options of the connection)."""
    if not PATH:
        return None
    d = _parse(_text(PATH, "the file with the settings of the database, named in ALLVISOR_DATABASE_FILE"))
    kind = d.pop("type", "postgresql").lower()
    if kind == "sqlite":
        if d:
            raise Failed(f"{PATH}: with \"type: sqlite\" there is nothing else to say. Remove: {', '.join(d)}.")
        return dict(type="sqlite")
    if kind != "postgresql":
        raise Failed(f"{PATH}: \"type\" must be postgresql or sqlite.")
    for k in ("password", "ca"):
        if d.get(k) and d.get(k + "_file"):
            raise Failed(f"{PATH}: \"{k}\" and \"{k}_file\" cannot be used together.")
        if d.get(k + "_file"):
            t = _text(PATH.parent / d[k + "_file"], f"the \"{k}_file\" of {PATH}")
            d[k] = re.sub(r"\r?\n\Z", "", t) if k == "password" else t
        d.pop(k + "_file", None)
    if d.get("ca") and d.get("fingerprint"):
        raise Failed(f"{PATH}: use an authority or a fingerprint, not both.")
    if not d.get("password"):
        raise Failed(f"{PATH}: the password is missing. Use \"password_file\" or \"password\".")
    try:
        return dict(postgres.check(d), type="postgresql")
    except Failed as e:
        raise Failed(f"{PATH}: {e}")


def engine(d):
    return postgres.Postgres({k: v for k, v in d.items() if k != "type"}) if d["type"] == "postgresql" else db.SQLite(db.sqlite_file())


# ---------- where the data of this folder is ----------
def _where(e):
    d = e.describe()
    return f"{d['host']}, database {d['database']}" if e.shared else d["file"]


def _inside(e):
    """-> (does it have accounts?, name of the installation)"""
    if not e.shared and not db.sqlite_file().exists() or e.shared and e.stored_version() is None:
        return False, None
    try:
        with e.transaction(False) as c:
            return bool(c.execute("SELECT 1 FROM users LIMIT 1").fetchone()), db.setting(c, "installation")
    except (sqlite3.OperationalError, Failed):      # tables that are not there yet
        return False, None


def mark():
    try:
        return json.loads(MARK.read_text())
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        raise Failed(f"{MARK} cannot be read.")


def remember(e):
    """Only once there is something to lose."""
    used, name = _inside(e)
    if not used:
        return
    m = dict(type="postgresql" if e.shared else "sqlite", where=_where(e), installation=name)
    if m != mark():
        t = MARK.with_suffix(".tmp")
        t.unlink(missing_ok=True)
        system.private_file(t, json.dumps(m, indent=1).encode())
        os.replace(t, MARK)


def agree(e):
    """The database that is going to be opened must be the one with the data of this folder. Failed if not, saying what can be done."""
    now, m = "postgresql" if e.shared else "sqlite", mark()
    if not m and PATH and postgres.FILE.exists():      # an installation from before this file existed
        m = dict(type="postgresql", where="the one in " + str(postgres.FILE), installation=None)
    if not m and e.shared and _inside(db.SQLite(db.sqlite_file()))[0]:
        m = dict(type="sqlite", where=str(db.sqlite_file()), installation=None)
    if not m:
        return
    used, name = _inside(e)
    said = f"The data of {config.DATA_DIR} is in {NAMES[m['type']]} ({m['where']})"
    if m["type"] != now:
        if m["type"] == "sqlite" and not _inside(db.SQLite(db.sqlite_file()))[0]:
            return
        if not PATH:
            raise Failed(f"{said}, as said by a YAML file that is no longer given. " + (f"Put {ABSENT} back." if ABSENT else "Set ALLVISOR_DATABASE_FILE again."))
        how = ("To take it there: python -m app database move" if m["type"] == "sqlite" or postgres.FILE.exists() else
               f"To bring it back to a file, leave {PATH.name} as it was and run: python -m app database sqlite")
        raise Failed(f"{said}, but {PATH} says {'PostgreSQL' if e.shared else 'sqlite'}. Nothing has been changed.\n{how}")
    if e.shared and (not used or m["installation"] and name != m["installation"]):
        raise Failed(f"{said}, but the database now given ({_where(e)}) {'belongs to another installation' if used else 'is empty'}. Nothing has been changed.\n"
                     f"Check the address and the name of the database. If the data was moved there with PostgreSQL's own tools, finish that first. To start from nothing, use another data folder.")
