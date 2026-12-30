"""The database said by a YAML file from outside, which the panel only reads."""
import json
import os
import shutil
import sqlite3
import tempfile

import pytest

import conftest as cf
from test_database import order

needs_pg = pytest.mark.skipif(not cf.PG, reason="needs ALLVISOR_TEST_PG")
SECRET = "pa ss'w0rd"


@pytest.fixture
def box():
    d = tempfile.mkdtemp(prefix="panel-", dir=None if os.name == "nt" else "/tmp")
    yield d
    shutil.rmtree(d)


def says(box, text, rc=0, *a, **env):
    f = box + "/database.yaml"
    if text is not None:
        with open(f, "w", encoding="utf-8") as h:
            h.write(text)
    return order(box + "/data", *(a or ("database",)), rc=rc, ALLVISOR_DATABASE_FILE=f, **env)


GOOD = "host: db.example.com\ndatabase: allvisor\nuser: allvisor\n"


def test_what_the_file_may_say(box):
    with open(box + "/pw", "w") as h:
        h.write(SECRET + "\n")
    for t in ("type: postgresql\n" + GOOD + "port: 5433\npassword: 'pa ss''w0rd'\n", GOOD + "port: \"5433\"\npassword_file: pw\n", GOOD + "port: 5433\npassword: 0123\n"):
        r = says(box, t)
        assert "db.example.com:5433" in r and "only reads" in r and SECRET not in r, r
    assert "a.example:5432, b.example:6000" in says(box, "host: [a.example, 'b.example:6000']\ndatabase: x\nuser: y\npassword: z\n")
    assert "SQLite" in says(box, "type: sqlite\n")
    bad = {"": "is empty", "just text": "must have lines", GOOD: "password is missing", GOOD + "password:\n": "password is missing",
           GOOD + "password: a\npasword_file: b\n": "line 5: that setting is not known", GOOD + "password: a\npassword: b\n": "repeated",
           GOOD + "password: Secr3t #1\n": "starts a comment", GOOD + "password: @Secr3t\n": "not valid YAML, line 4", GOOD + "password: [Secr3t]\n": "single value",
           GOOD + "password: a\npassword_file: pw\n": "cannot be used together", GOOD + "password_file: none\n": "does not exist", GOOD + "password: a\nport: x\n": "port",
           GOOD + "password: a\nca: x\n": "PEM", GOOD + "password: a\nfingerprint: 12:34\n": "64", GOOD + "password: a\nsslmode: prefer\n": "can only be disable", GOOD + "password: a\nsslmode: disable\nca_file: pw\n": "no certificate to check", "type: mysql\n": "postgresql or sqlite", "type: sqlite\nhost: x\n": "nothing else",
           GOOD + "password: !!python/object/apply:os.system ['echo Secr3t']\n": "single value"}
    for t, why in bad.items():
        r = says(box, t, 1)
        assert why in r and "Secr3t" not in r, (t, r)
    os.remove(box + "/database.yaml")
    assert "does not exist" in says(box, None, 1)
    os.mkdir(box + "/database.yaml")      # what Docker leaves if there was nothing to mount
    assert "Docker creates one" in says(box, None, 1)
    assert not [f for f in os.listdir(box + "/data") if f in ("master-key", "panel.db", "database.json")]


def test_sqlite_by_file_and_never_an_empty_panel(box):
    """The panel does not change the database, and without the file it does not open an empty one."""
    f = box + "/database.yaml"
    with open(f, "w") as h:
        h.write("type: sqlite\n")
    os.environ["ALLVISOR_DATABASE_FILE"] = f
    try:
        p = cf.Panel(sqlite=True)
        try:
            c = p.client()
            c.initial()
            v = c("database")
            assert v["type"] == "sqlite" and v["fixed"] == f
            assert f in c("database/postgresql", dict(host="x", database="x", user="x"), wait=409)["error"]
            m = json.load(open(p.data + "/database-in-use.json"))
            assert m["type"] == "sqlite" and m["installation"]
            p.close()
            with open(f, "w") as h:
                h.write(GOOD.replace("db.example.com", "localhost") + "port: 1\npassword: x\n")
            assert "cannot reach" in order(p.data, ALLVISOR_DATABASE_WAIT="1", rc=1)
            assert open(f).read().endswith("password: x\n")
        finally:
            p.finish()
    finally:
        del os.environ["ALLVISOR_DATABASE_FILE"]


@needs_pg
def test_postgresql_by_file(box):
    base, other = cf.Base(), cf.Base()
    f = box + "/database.yaml"

    def write(b, *more):
        with open(box + "/pw", "w") as h:
            h.write(cf.PG["password"] + "\n")
        with open(f, "w") as h:
            h.write("\n".join([f"host: {cf.PG['host']}", f"port: {cf.PG['port']}", f"database: {b.name}", f"user: {cf.PG['user']}", "password_file: pw", *(more or [f"ca_file: {cf.PG['ca']}"])]) + "\n")
    p = cf.Panel(sqlite=True)
    env = dict(ALLVISOR_DATABASE_FILE=f, ALLVISOR_PORT=str(p.port))
    try:
        # an installation on SQLite whose owner writes the file
        c = p.client()
        c.initial()
        c("datacenters", dict(name="First"))
        p.close()
        write(base)
        r = order(p.data, rc=1, **env)
        assert "database move" in r and "Nothing has been changed" in r, r
        assert not base.sql("SELECT 1 FROM pg_namespace WHERE nspname='allvisor'")
        write(base, "")
        r = order(p.data, rc=1, **env)      # an authority nobody knows
        print_ = r.split("fingerprint: ")[1].split()[0]
        write(base, f"fingerprint: {print_}")
        order(p.data, "database", "move", **env)
        assert base.sql("SELECT name FROM datacenters") == [("First",)] and not os.path.exists(p.data + "/database.json")
        assert "already in PostgreSQL" in order(p.data, "database", "move", rc=1, **env)
        os.environ["ALLVISOR_DATABASE_FILE"] = f
        before = open(f).read(), os.stat(f).st_mtime
        p.start_up()
        d = p.client()
        d.seed, d.used_at = c.seed, c.used_at
        d("enter", dict(name="boss", password=cf.PASSWORD))
        d("second_factor", dict(code=d.code()))
        v = d("database")
        assert v["type"] == "postgresql" and v["fixed"] == f and v["verified"] == "fingerprint"
        assert "changed there" in d("database/sqlite", {}, wait=409)["error"]
        invitation = d("database/invite", {})
        p.close()
        assert (open(f).read(), os.stat(f).st_mtime) == before
        del os.environ["ALLVISOR_DATABASE_FILE"]

        # without the file it does not go back to the old data
        assert "no longer given" in order(p.data, rc=1, ALLVISOR_PORT=str(p.port))
        # and with another database in it, neither
        write(other)
        assert "is empty" in order(p.data, rc=1, **env)
        with open(f, "w") as h:
            h.write("type: sqlite\n")
        assert "leave database.yaml as it was" in order(p.data, rc=1, **env)

        # the folder is lost and PostgreSQL has data: no other key is made up
        write(base)
        r = order(box + "/lost", rc=1, **env)
        assert "no other key has been created" in r and not os.path.exists(box + "/lost/master-key")
        os.makedirs(box + "/wrong")
        with open(box + "/wrong/master-key", "wb") as h:
            h.write(b"\7" * 32)
        assert "another key" in order(box + "/wrong", rc=1, **env)
        # with the key alone it is enough
        shutil.copy(p.data + "/master-key", box + "/lost/master-key")
        assert "Nothing is under way" in order(box + "/lost", "busy", **env)

        # another computer with the same file joins with the invitation
        with open(box + "/invitation", "w") as h:
            h.write(invitation["file"])
        order(box + "/second", "join", box + "/invitation", input=invitation["phrase"] + "\n", **env)
        assert open(box + "/second/master-key", "rb").read() == open(p.data + "/master-key", "rb").read() and not os.path.exists(box + "/second/database.json")

        # and back to a file, with today's data
        base.sql("INSERT INTO datacenters(name) VALUES('Second')")
        assert "type: sqlite" in order(p.data, "database", "sqlite", **env)
        assert "database move" in order(p.data, rc=1, **env)
        with open(f, "w") as h:
            h.write("type: sqlite\n")
        order(p.data, "busy", **env)
        k = sqlite3.connect(p.data + "/panel.db")
        assert [r[0] for r in k.execute("SELECT name FROM datacenters ORDER BY name")] == ["First", "Second"]
        k.close()
    finally:
        os.environ.pop("ALLVISOR_DATABASE_FILE", None)
        p.finish()
        base.drop()
        other.drop()


@needs_pg
def test_the_file_with_a_database_json_from_before(box):
    """An installation that moved to PostgreSQL from the panel, and then gets the file."""
    p = cf.Panel()
    other = cf.Base()
    try:
        p.client().initial()
        p.close()
        t = "\n".join([f"host: {cf.PG['host']}", f"port: {cf.PG['port']}", "database: DB", f"user: {cf.PG['user']}", "password: '" + cf.PG["password"].replace("'", "''") + "'", f"ca_file: {cf.PG['ca']}"])
        f = box + "/database.yaml"
        for name, rc in ((other.name, 1), (p.base.name, 0)):
            with open(f, "w") as h:
                h.write(t.replace("DB", name))
            r = order(p.data, "busy", rc=rc, ALLVISOR_DATABASE_FILE=f)
            assert ("is empty" in r) == bool(rc), r
        with open(f, "w") as h:
            h.write("type: sqlite\n")
        os.remove(p.data + "/database-in-use.json")
        assert "database move" in order(p.data, rc=1, ALLVISOR_DATABASE_FILE=f)
        order(p.data, "database", "move", ALLVISOR_DATABASE_FILE=f)
        order(p.data, "busy", ALLVISOR_DATABASE_FILE=f)
        assert [r[0] for r in p.base.sql("SELECT name FROM users")] == ["boss"]
    finally:
        p.base.drop()
        p.finish()
        other.drop()
