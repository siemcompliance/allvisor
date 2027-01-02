"""Starts the real panel, on another port and with temporary data.

With ALLVISOR_TEST_PG, a JSON with host, port, user, password and ca (path of the PEM), every panel of the tests keeps its data in a
new database of that PostgreSQL. The user must be able to create databases.
"""
import atexit
import json
import os
import shutil
import secrets
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time

import httpx
import pyotp
import pytest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASSWORD = "horse-correct-9"
os.environ["ALLVISOR_DATA"] = tempfile.mkdtemp(prefix="allvisor-tests-")       # for the tests that use the program without starting a panel: never the data of whoever runs them
atexit.register(shutil.rmtree, os.environ["ALLVISOR_DATA"], True)
if os.name == "nt":      # the simulated servers need a Unix shell
    os.environ["PYTHONUTF8"] = "1"      # like start.cmd: without it the program starts another one, which would survive the first
    collect_ignore_glob = [f for f in os.listdir(os.path.dirname(__file__)) if f.startswith("test_") and f not in ("test_panel.py", "test_passkey.py", "test_tls.py", "test_upgrade.py")]


PG = json.loads(os.environ.get("ALLVISOR_TEST_PG") or "null")


class Base:
    """A new PostgreSQL database for one test."""
    def __init__(self):
        self.name = "t_" + secrets.token_hex(5)
        self.sql(f"CREATE DATABASE {self.name}", base="postgres")
        self.url = f"postgresql://{PG['user']}@{PG['host']}:{PG['port']}/{self.name}"

    def sql(self, q, *values, base=None):
        from pg8000.dbapi import Connection
        x = ssl.create_default_context(cafile=PG["ca"])
        x.verify_flags &= ~ssl.VERIFY_X509_STRICT
        c = Connection(PG["user"], host=PG["host"], port=PG["port"], password=PG["password"], database=base or self.name, ssl_context=x)
        try:
            c.autocommit = True
            k = c.cursor()
            base or k.execute("SET search_path TO allvisor")
            k.execute(q.replace("?", "%s"), values)
            return [tuple(r) for r in k.fetchall()] if k.description else []
        finally:
            c.close()

    def move(self, data, **env):
        r = subprocess.run([sys.executable, "-B", "-m", "app", "database", "postgresql", self.url, "--ca", PG["ca"]], cwd=ROOT_DIR, input=PG["password"] + "\n", text=True, capture_output=True,
                           env={**os.environ, "ALLVISOR_DATA": data, **env})
        assert r.returncode == 0, r.stdout + r.stderr
        return r.stdout

    def drop(self):
        self.sql(f"DROP DATABASE IF EXISTS {self.name} WITH (FORCE)", base="postgres")


class Panel:
    def __init__(self, sqlite=False):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.data = tempfile.mkdtemp(prefix="panel-", dir=None if os.name == "nt" else "/tmp")
        self.clients = []
        self.url = f"https://localhost:{self.port}"
        self.base = Base() if PG and not sqlite else None
        if self.base:
            self.base.move(self.data)
        self.start_up()

    def sql(self, q, *values):
        """Straight to the database, behind the panel's back."""
        if self.base:
            return self.base.sql(q, *values)
        c = sqlite3.connect(self.data + "/panel.db")
        try:
            r = c.execute(q, values).fetchall()
            c.commit()
            return r
        finally:
            c.close()

    def stored(self, secret):
        """Is it readable anywhere in the database?"""
        secret = secret if isinstance(secret, bytes) else secret.encode()
        if self.base:
            tables = [r[0] for r in self.base.sql("SELECT tablename FROM pg_tables WHERE schemaname='allvisor'")]
            return any(secret in "\n".join(r[0] for r in self.base.sql(f"SELECT t::text FROM {t} t")).encode() for t in tables)
        return any(secret in open(self.data + "/" + f, "rb").read() for f in ("panel.db", "panel.db-wal") if os.path.exists(self.data + "/" + f))

    def start_up(self):
        self.p = subprocess.Popen([sys.executable, "-B", "-m", "app"], cwd=ROOT_DIR, stdin=subprocess.DEVNULL,
                                  env={**os.environ, "ALLVISOR_DATA": self.data, "ALLVISOR_PORT": str(self.port)},
                                  stdout=open(self.data + ".log", "a"), stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                self.tls = ssl.create_default_context(cafile=self.data + "/tls/ca.pem")
                httpx.get(self.url + "/api/state", verify=self.tls)
                return
            except (httpx.HTTPError, OSError):
                time.sleep(.1)
        raise RuntimeError(open(self.data + ".log").read())

    def client(self):
        self.clients.append(Client(self))
        return self.clients[-1]

    def initial_code(self):
        return open(self.data + "/initial-code").read()

    def close(self):
        for x in self.clients:     # an open and silent TLS connection delays closing by 30 s
            x.c.close()
        self.p.terminate()
        self.p.wait()

    def finish(self):
        self.close()
        self.base and self.base.drop()
        shutil.rmtree(self.data, ignore_errors=True)
        os.path.exists(self.data + ".log") and os.remove(self.data + ".log")


class Client:
    def __init__(self, panel):
        self.panel = panel
        self.c = httpx.Client(base_url=panel.url + "/api/", headers={"X-Panel": "1"}, timeout=60, verify=panel.tls)
        self.seed = None
        self.used_at = 0

    def __call__(self, path, data=None, method=None, wait=200):
        r = self.c.request(method or ("GET" if data is None else "POST"), path, json=data)
        if r.status_code == 403 and wait == 200 and self.seed and r.json().get("code") == "step_up":     # slow computers: like the browser, confirm again and go on
            assert self.c.post("step_up", json={"code": self.code()}).status_code == 200
            r = self.c.request(method or ("GET" if data is None else "POST"), path, json=data)
        assert r.status_code == wait, (path, r.status_code, r.text)
        return r.json() if "json" in r.headers.get("content-type", "") else r.text

    def code(self):
        """A code that has not been used yet (each 30 s step is valid once)."""
        n = max(int(time.time()) // 30 - 1, self.used_at + 1)
        while n > int(time.time()) // 30 + 1:
            time.sleep(.5)
        self.used_at = n
        return pyotp.HOTP(self.seed).at(n)

    def enroll_totp(self):
        self.seed = self("security/totp", {})["key"].replace(" ", "")
        return self("security/totp/activate", {"code": self.code()})["codes"]

    def initial(self):
        self("initial", dict(initial=self.panel.initial_code(), name="boss", password=PASSWORD))
        return self.enroll_totp()

    def job(self, path, data, wait=90):
        tid = self(path, data)["id"]
        finish = time.time() + wait
        while time.time() < finish:
            t = self("jobs/" + tid)
            if t["state"] != "running":
                return t
            time.sleep(.2)
        raise AssertionError(t)


@pytest.fixture(scope="module")
def panel():
    p = Panel()
    yield p
    p.finish()


@pytest.fixture(scope="module")
def admin(panel):
    c = panel.client()
    c.recovery = c.initial()
    return c
