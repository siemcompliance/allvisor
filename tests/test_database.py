"""Moving the data to PostgreSQL and back, and adding another computer. Needs a real PostgreSQL: see conftest.py."""
import hashlib
import json
import os
import select
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time

import httpx
import pytest

import conftest as cf

pytestmark = pytest.mark.skipif(not cf.PG, reason="needs ALLVISOR_TEST_PG")
UNSIGNED = "a3" * 32


@pytest.fixture
def base():
    b = cf.Base()
    yield b
    b.drop()


@pytest.fixture
def panel():
    p = cf.Panel(sqlite=True)
    yield p
    p.finish()


def where(b, **k):
    return dict(dict(host=cf.PG["host"], port=cf.PG["port"], database=b.name, user=cf.PG["user"], password=cf.PG["password"], ca=open(cf.PG["ca"]).read()), **k)


def order(data, *a, input="", rc=0, **env):
    r = subprocess.run([sys.executable, "-B", "-m", "app", *a], cwd=cf.ROOT_DIR, input=input, text=True, capture_output=True, env={**os.environ, "ALLVISOR_DATA": data, **env})
    assert (r.returncode != 0) == bool(rc), r.stdout + r.stderr
    assert "Traceback" not in r.stderr, r.stderr
    return r.stdout + r.stderr


def content(f):
    c = sqlite3.connect(f"file:{f}?mode=ro", uri=True)
    r = {t: sorted(map(repr, c.execute(f'SELECT * FROM "{t}"'))) for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    c.close()
    return r


def fill(panel):
    """The odd things that a real installation may have."""
    panel.sql("INSERT INTO connections(name,type,address,port,\"user\",fingerprint,inventory) VALUES(?,?,?,?,?,?,?)", "Ñandú 'x' \"y\" ☃", "esxi", "10.255.255.1", 22, "root", "SHA256:x", json.dumps({"vms": [], "n": "ñ\\u0000"}))
    panel.sql("INSERT INTO connections(name,type,address,port,\"user\",fingerprint) VALUES('gone','esxi','10.255.255.2',22,'root','SHA256:y')")
    panel.sql("DELETE FROM connections WHERE name='gone'")
    for i in range(60):
        panel.sql("INSERT INTO audit_log(at,\"user\",ip,action,detail,ok) VALUES(?,?,?,?,?,?)", 1.7e9 + i / 7, "bóss", None, "Test ☃", f"row {i}\nwith 'quotes' \\ and %s ? :a", i % 2)
    panel.sql("INSERT INTO audit_log(at,\"user\",action,detail,ok) VALUES(1.5,'x','NUL',?,1)", "a\0b")


def test_move_with_the_panel_open_and_back(panel, base):
    a = panel.client()
    a.initial()
    fill(panel)
    f = panel.data + "/panel.db"
    users = panel.sql("SELECT count(*) FROM users")[0][0]
    v = a("database")
    assert v["type"] == "sqlite"
    # what cannot be: wrong password, unknown certificate, an authority that did not sign it, a name it was not issued to
    assert "password" in a("database/test", where(base, password="other"), wait=400)["error"]
    r = a("database/test", where(base, ca=""), wait=409)
    assert r["code"] == "certificate" and len(r["fingerprint"]) == 64, r
    assert a("database/test", where(base, ca="", fingerprint=r["fingerprint"]))["empty"]
    assert "certificate" in a("database/test", where(base, ca="", fingerprint=UNSIGNED), wait=502)["error"]
    assert "not for" in a("database/test", where(base, host="127.0.0.1"), wait=400)["error"]
    assert a("database/test", where(base))["empty"]
    assert a("database")["type"] == "sqlite"

    # people keep using it while it is moved
    errors, finish = [], threading.Event()
    other = httpx.Client(base_url=panel.url + "/api/", cookies=a.c.cookies, headers={"X-Panel": "1"}, verify=panel.tls, timeout=60)

    def use():
        while not finish.is_set():
            x = other.get("connections")
            if x.status_code != 200:
                errors.append((x.status_code, x.text))
    t = threading.Thread(target=use)
    t.start()
    n = a("database/postgresql", where(base))
    time.sleep(1)
    finish.set()
    t.join()
    other.close()
    assert not errors and n["users"] == users and n["connections"] == 1, (errors[:3], n)
    v = a("database")      # the same session goes on
    assert v["type"] == "postgresql" and v["original"] == f and "password" not in json.dumps(v)
    assert base.sql("SELECT name FROM connections") == [("Ñandú 'x' \"y\" ☃",)]
    assert base.sql("SELECT detail FROM audit_log WHERE action='NUL'") == [("a\ufffdb",)]
    assert base.sql("SELECT count(*) FROM audit_log WHERE action='Test ☃'") == [(60,)]

    # the password is only encrypted, and nobody else reads the file
    g = panel.data + "/database.json"
    assert stat.S_IMODE(os.stat(g).st_mode) == 0o600
    for r, _, fs in os.walk(panel.data):
        for x in fs:
            b = open(f"{r}/{x}", "rb").read()
            assert cf.PG["password"].encode() not in b, x
    assert cf.PG["password"] not in open(panel.data + ".log").read()

    # the original stays as it was: what is done now goes only to PostgreSQL
    before = hashlib.sha256(open(f, "rb").read()).hexdigest(), content(f)
    a("datacenters", dict(name="After"))
    assert a("datacenters", dict(name="AFTER"), wait=409)
    assert (hashlib.sha256(open(f, "rb").read()).hexdigest(), content(f)) == before
    # the number of a deleted one is not used again: the log talks about it
    base.sql("INSERT INTO connections(name,type,address,port,\"user\",fingerprint) VALUES('new','esxi','10.255.255.3',22,'root','z')")
    assert base.sql("SELECT id FROM connections WHERE name='new'") == [(3,)]

    # it opens again on PostgreSQL, and the same account signs in
    panel.close()
    panel.start_up()
    b = panel.client()
    b.seed, b.used_at = a.seed, a.used_at
    b("enter", dict(name="BOSS", password=cf.PASSWORD))
    b("second_factor", dict(code=b.code()))
    assert b("database")["type"] == "postgresql"

    # and back, with today's data
    n = b("database/sqlite", {})
    assert b("database")["type"] == "sqlite"
    assert [r[0] for r in panel.sql("SELECT name FROM datacenters")] == ["After"]
    assert [f for f in os.listdir(panel.data) if f.startswith("panel.before-")] and not os.path.exists(g)
    panel.sql("INSERT INTO connections(name,type,address,port,\"user\",fingerprint) VALUES('later','esxi','10.255.255.4',22,'root','z')")
    assert panel.sql("SELECT id FROM connections WHERE name='later'") == [(4,)]
    panel.close()
    panel.start_up()
    assert panel.sql("SELECT count(*) FROM datacenters") == [(1,)]


def test_from_the_console(base):
    d = tempfile.mkdtemp(prefix="panel-", dir="/tmp")
    url = f"postgresql://{cf.PG['user']}@{cf.PG['host']}:{cf.PG['port']}/{base.name}"
    p = cf.Panel(sqlite=True)
    try:
        c = p.client()
        c.initial()
        c("datacenters", dict(name="First"))
        assert "is open" in order(p.data, "database", "postgresql", url, "--ca", cf.PG["ca"], input=cf.PG["password"] + "\n", rc=1)
        p.close()
        assert "other users of this computer" in order(p.data, "database", "postgresql", url.replace("@", ":secret@"), rc=1)
        r = order(p.data, "database", "postgresql", url, input=cf.PG["password"] + "\n", rc=1)
        h = r.split("--fingerprint ")[1].strip()
        assert "is used" not in r and "SQLite" in order(p.data, "database")
        assert "master-key" in order(p.data, "database", "postgresql", url, "--fingerprint", h, input=cf.PG["password"] + "\n")
        assert "PostgreSQL" in order(p.data, "database")

        # another installation cannot take over a database with data
        assert "already has data" in order(d, "database", "postgresql", url, "--ca", cf.PG["ca"], input=cf.PG["password"] + "\n", rc=1)
        assert not os.path.exists(d + "/database.json")

        # another computer joins with the file and the phrase
        r = order(p.data, "database", "invite", d + "/x.invite")
        phrase = next(l.strip() for l in r.splitlines() if l.count("-") == 4 and " " not in l.strip())
        t = open(d + "/x.invite").read()
        assert phrase not in t and stat.S_IMODE(os.stat(d + "/x.invite").st_mode) == 0o600
        e = tempfile.mkdtemp(prefix="panel-", dir="/tmp")
        assert "does not open" in order(e, "join", d + "/x.invite", input="aaaaa-bbbbb-ccccc-ddddd-eeeee\n", rc=1)
        assert not os.path.exists(e + "/database.json") and not os.path.exists(e + "/master-key")
        order(e, "join", d + "/x.invite", input=phrase.upper() + "\n")
        assert open(e + "/master-key", "rb").read() == open(p.data + "/master-key", "rb").read()
        assert "already data" in order(e, "join", d + "/x.invite", input=phrase + "\n", rc=1)

        # with another key it does not start: it would write secrets that the others cannot read
        os.chmod(e + "/master-key", 0o600)
        open(e + "/master-key", "wb").write(b"\7" * 32)
        r = order(e, ALLVISOR_PORT=str(p.port), rc=1)
        assert "key" in r, r
        shutil.rmtree(e)

        # back to the day before moving
        base.sql("INSERT INTO datacenters(name) VALUES('Second')")
        order(p.data, "database", "sqlite", "--original")
        assert p.sql("SELECT name FROM datacenters") == [("First",)] and "SQLite" in order(p.data, "database")
    finally:
        p.finish()
        shutil.rmtree(d)


def test_nothing_changes_if_it_fails(panel, base):
    a = panel.client()
    a.initial()
    panel.sql("INSERT INTO connections(name,type,address,port,\"user\",fingerprint) VALUES('odd','esxi','10.255.255.1',?,'root','x')", "twenty-two")
    before = content(panel.data + "/panel.db")
    r = a("database/postgresql", where(base), wait=400)
    assert "connections.port" in r["error"], r
    assert content(panel.data + "/panel.db").keys() == before.keys() and a("database")["type"] == "sqlite" and not os.path.exists(panel.data + "/database.json")
    # with that corrected it can be tried again on the same database
    panel.sql("UPDATE connections SET port=22")
    panel.sql("INSERT INTO jobs(id,type,source_id,source,vm,options,demo,state,\"user\",created,home) VALUES('j','migrate',1,'odd','vm','{}',0,'running','x',?,'elsewhere')", time.time())
    assert "is running" in a("database/postgresql", where(base), wait=400)["error"]
    panel.sql("DELETE FROM jobs")
    a("database/postgresql", where(base))
    assert a("database")["type"] == "postgresql"


def test_a_newer_database_is_not_touched(base):
    p = cf.Panel(sqlite=True)
    try:
        p.close()
        base.move(p.data)
        assert base.sql("UPDATE settings SET value='99' WHERE key='schema' RETURNING key")
        assert "newer" in order(p.data, ALLVISOR_PORT=str(p.port), rc=1)
    finally:
        p.finish()



def test_it_finds_its_own_database_in_the_cluster(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(cf.ROOT_DIR)
    monkeypatch.setenv("ALLVISOR_DATA", str(tmp_path))
    from app import db, ha

    class Link:
        def __init__(self, x, *a):
            self.x = x

        def run(self, order, **k):
            if self.x["id"] == 1:
                raise ha.Failure("off")
            return '7 ipAddress = "10.1.1.7"\n7 ipAddress = "fe80::1"\n9 ipAddress = "10.1.1.9"\n' if "get.guest" in order else "Vmid Name File\n7   web   [d] web/web.vmx   x   vmx-19\n9   data base   [d] db/db.vmx   x   vmx-19\n"
    monkeypatch.setattr(ha, "link", Link)
    hosts = [dict(id=1, demo=0), dict(id=2, demo=0)]
    for host, want in (("10.1.1.9", "data base"), ("10.1.1.8,10.1.1.7:5433", "web"), ("10.1.1.8", None), ("localhost", None)):
        monkeypatch.setattr(db, "describe", lambda: dict(type="postgresql", host=host, port=5432))
        assert ha.database_inside(hosts) == want, host


@pytest.mark.skipif(os.name == "nt", reason="needs signals of Unix")
def test_a_computer_frozen_while_writing_does_not_stop_the_others(base):
    code = ("import json, os, signal, sys; from app import postgres\n"
            "with postgres.Postgres(json.loads(sys.stdin.readline())).transaction(True):\n"
            "    print('IN', flush=True); os.kill(os.getpid(), signal.SIGSTOP)\n")
    p = subprocess.Popen([sys.executable, "-B", "-c", code], cwd=cf.ROOT_DIR, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        p.stdin.write(json.dumps(where(base)) + "\n")
        p.stdin.flush()
        assert p.stdout.readline() == "IN\n"
        from app import postgres
        start = time.time()
        with postgres.Postgres(where(base)).transaction(True) as c:      # waits its turn, without an error
            assert c.execute("SELECT 1").fetchone()[0] == 1
        assert time.time() - start < 9.5
        p.send_signal(signal.SIGCONT)
        assert "The connection with PostgreSQL was lost" in p.communicate(timeout=20)[1]      # what it was writing is not kept
    finally:
        p.kill()


class WithoutSSL:
    """A PostgreSQL that has no "ssl", in 127.0.0.2, which does not count as this computer: it says no to encryption and, inside, talks to the real one."""
    def __init__(self):
        self.s, self.asked, self.plain = socket.create_server(("127.0.0.2", 0)), 0, 0
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                x = self.s.accept()[0]
            except OSError:
                return
            threading.Thread(target=self.serve, args=(x,), daemon=True).start()

    def serve(self, x):
        with x:
            first = x.recv(8, socket.MSG_WAITALL)
            if first == ASK_SSL:
                self.asked += 1
                x.sendall(b"N")
                first = x.recv(8, socket.MSG_WAITALL)
            if not first:
                return
            self.plain += 1
            y = socket.create_connection((cf.PG["host"], cf.PG["port"]))
            y.sendall(ASK_SSL)
            assert y.recv(1) == b"S"
            c = ssl.create_default_context(cafile=cf.PG["ca"])
            c.verify_flags &= ~ssl.VERIFY_X509_STRICT
            with c.wrap_socket(y, server_hostname=cf.PG["host"]) as y:
                y.sendall(first)
                x.setblocking(False)
                y.setblocking(False)
                while True:
                    select.select([x, y], [], [], 1)
                    for a, b in ((x, y), (y, x)):
                        try:
                            while t := a.recv(65536):
                                b.setblocking(True)
                                b.sendall(t)
                                b.setblocking(False)
                            return
                        except (BlockingIOError, ssl.SSLWantReadError):
                            pass
                        except OSError:
                            return


ASK_SSL = b"\0\0\0\x08\x04\xd2\x16\x2f"


def test_without_ssl_only_if_asked(base):
    w = WithoutSSL()
    url, pw = f"postgresql://{cf.PG['user']}@127.0.0.2:{w.port}/{base.name}", cf.PG["password"] + "\n"
    p = cf.Panel(sqlite=True)
    try:
        c = p.client()
        c.initial()
        o = where(base, host="127.0.0.2", port=w.port, ca="")
        r = c("database/test", o, wait=400)["error"]
        assert "encrypted" in r and "sslmode=disable" in r and w.asked and not w.plain, r
        for m in ("prefer", "allow", "x"):
            assert "can only be disable" in c("database/test", dict(o, sslmode=m), wait=400)["error"]
        assert "encrypted" in c("database/test", dict(o, sslmode="require"), wait=400)["error"]
        assert "no certificate" in c("database/test", dict(o, sslmode="disable", ca=where(base)["ca"]), wait=400)["error"]
        assert not w.plain
        r = c("database/test", dict(o, sslmode="disable"))
        assert r["empty"] and r["clear"] and w.plain
        p.close()
        assert "sslmode=disable" in order(p.data, "database", "postgresql", url, input=pw, rc=1)
        assert "Only sslmode" in order(p.data, "database", "postgresql", url + "?ssl=no", input=pw, rc=1)
        assert "can only be" in order(p.data, "database", "postgresql", url + "?sslmode=", input=pw, rc=1)
        assert "SQLite" in order(p.data, "database")
        r = order(p.data, "database", "postgresql", url + "?sslmode=disable", input=pw)
        assert "NOT encrypted" in r and "Done" in r, r
        p.start_up()        # it remembers it, and reminds of it
        assert "NOT encrypted" in open(p.data + ".log").read()
        d = p.client()
        d.seed, d.used_at = c.seed, c.used_at
        d("enter", dict(name="BOSS", password=cf.PASSWORD))
        d("second_factor", dict(code=d.code()))
        v = d("database")
        assert v["type"] == "postgresql" and v["clear"] and v["verified"] == "none" and cf.PG["password"] not in json.dumps(v)
        # and the other computers that join do the same
        p.close()
        with open(p.data + "/database.yaml", "w") as h:
            h.write(f"host: 127.0.0.2\nport: {w.port}\ndatabase: {base.name}\nuser: {cf.PG['user']}\npassword: '{cf.PG['password'].replace(chr(39), chr(39) * 2)}'\nsslmode: disable\n")
        e = tempfile.mkdtemp(prefix="panel-", dir="/tmp")
        shutil.copy(p.data + "/master-key", e)
        assert f"127.0.0.2:{w.port}" in order(e, "database", ALLVISOR_DATABASE_FILE=p.data + "/database.yaml")
        shutil.rmtree(e)
        t = p.data + "/x.invite"
        phrase = next(l.strip() for l in order(p.data, "database", "invite", t).splitlines() if l.count("-") == 4 and " " not in l.strip())
        e = tempfile.mkdtemp(prefix="panel-", dir="/tmp")
        order(e, "join", t, input=phrase + "\n")
        assert json.load(open(e + "/database.json"))["sslmode"] == "disable"
        shutil.rmtree(e)
    finally:
        p.finish()
        w.s.close()
