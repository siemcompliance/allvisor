"""Two copies at once: people, sessions, the balancer and who watches."""
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import time

import httpx
import pytest

import conftest as cf
import several
from several import until

pytestmark = several.needed


@pytest.fixture(scope="module")
def panel():
    p = several.Several()
    yield p
    p.finish()


def patient(f, t=30):
    """What the web page does: a read that falls on a dead copy is asked again."""
    why = []

    def once():
        try:
            return f() or True
        except (AssertionError, httpx.HTTPError) as e:
            why.append(repr(e)[:300])
    return until(once, t, lambda: why[-3:])


def test_the_session_survives_its_copy(panel, admin):
    assert "ALLVISOR_COPY" in admin.c.cookies
    a = panel.serving(admin)
    assert all(panel.serving(admin) is a for _ in range(10))      # it stays on the same one
    assert all(c["name"] for c in admin("database")["copies"]) and len(admin("database")["copies"]) == 2
    admin("datacenters", dict(name="One"))
    t0 = time.time()
    a.kill()
    patient(lambda: admin("datacenters"))
    b = panel.serving(admin)
    assert b is not a and "One" in str(admin("datacenters"))
    assert time.time() - t0 < 10
    until(lambda: panel.watching() is b, 30)      # and that one takes charge of watching
    assert until(lambda: len(admin("database")["copies"]) == 1, 30)
    admin("datacenters", dict(name="Two"))      # also what needs the second factor and writes
    a.start()
    until(lambda: len(admin("database")["copies"]) == 2)
    assert panel.watching() is b      # nobody takes it from the one that is well


def test_closing_in_order_does_not_cut_anyone(panel, admin):
    a = panel.serving(admin)
    a.p.terminate()
    a.p.wait(40)
    patient(lambda: admin("connections"))
    assert until(lambda: panel.watching() is panel.other(a), 6)
    a.start()


def test_real_address_only_from_the_balancer(panel, admin):
    c = panel.client(source="127.0.0.77")
    c.c.headers["X-Forwarded-For"] = "6.6.6.6"
    c("enter", dict(name="boss", password="wrong-one-1"), wait=401)
    ips = {r[0] for r in panel.sql("SELECT ip FROM audit_log WHERE ip IS NOT NULL")}
    assert "127.0.0.77" in ips and "6.6.6.6" not in ips, ips
    # straight to a copy, without going through the balancer: what it says is ignored
    k = panel.copies[0]
    with httpx.Client(transport=httpx.HTTPTransport(verify=False, local_address="127.0.0.88")) as h:
        h.post(f"https://127.0.0.1:{k.port}/api/enter", json=dict(name="boss", password="x"), headers={"X-Panel": "1", "Host": panel.url[8:], "X-Forwarded-For": "7.7.7.7"})
    ips = {r[0] for r in panel.sql("SELECT ip FROM audit_log WHERE ip IS NOT NULL")}
    assert "127.0.0.88" in ips and "7.7.7.7" not in ips, ips


def test_attempts_are_counted_together(panel, admin):
    """Whoever tries passwords does not get twice as many by having two copies."""
    direct = [httpx.Client(transport=httpx.HTTPTransport(verify=False, local_address="127.0.0.99"), base_url=f"https://127.0.0.1:{c.port}/api/", headers={"X-Panel": "1", "Host": panel.url[8:]}) for c in panel.copies]
    r = [direct[i % 2].post("enter", json=dict(name="guessed", password="x")).status_code for i in range(30)]
    for d in direct:
        d.close()
    assert 429 in r and r.index(429) <= 12 and set(r[r.index(429):]) == {429}, r


def test_a_code_is_valid_once_even_if_it_arrives_at_both(panel, admin):
    k = [cf.Client(panel) for _ in "ab"]
    for x, c in zip(k, panel.copies):
        x.c.close()
        x.c = httpx.Client(base_url=f"https://allvisor-{c.n}.test:{c.port}/api/", headers={"X-Panel": "1", "Host": panel.url[8:]}, verify=False, timeout=60)
        x("enter", dict(name="boss", password=cf.PASSWORD))
    cod = admin.code()
    with concurrent.futures.ThreadPoolExecutor() as e:
        r = list(e.map(lambda x: x.c.post("second_factor", json=dict(code=cod)).status_code, k))
    assert sorted(r) == [200, 400], r
    for x in k:
        x.c.close()


def test_a_frozen_copy_does_not_go_on_as_if_nothing(panel, admin):
    a = panel.watching()
    a.freeze()
    b = panel.other(a)
    until(lambda: panel.watching() is b, 40)
    assert not [n for (n,) in panel.sql("SELECT id FROM nodes") if n.startswith(a.name)]
    a.wake()
    until(a.health, 20)
    until(lambda: len(panel.sql("SELECT 1 FROM nodes")) == 2)
    assert panel.watching() is b


def test_without_database(panel, admin):
    """While PostgreSQL is out, they say so and do nothing; when it is back, they go on by themselves."""
    cut = os.environ.get("ALLVISOR_TEST_PG_CUT")
    if not cut:
        pytest.skip("needs ALLVISOR_TEST_PG_CUT, an order that accepts stop and start")
    subprocess.run([*cut.split(), "stop"], check=True, capture_output=True)
    try:
        until(lambda: not any(c.health() for c in panel.copies), 30)
        r = admin.c.get("connections")
        assert r.status_code == 503, json.dumps(r.text)
    finally:
        subprocess.run([*cut.split(), "start"], check=True, capture_output=True)
    until(lambda: all(c.health() for c in panel.copies), 40)
    patient(lambda: admin("connections"))
    assert all(c.p.poll() is None for c in panel.copies)


def test_who_cannot_join(panel, admin):
    a, b = panel.copies
    b.close()
    for env, text in ((dict(ALLVISOR_NAME=a.name), "already an open copy"), (dict(ALLVISOR_ORIGIN="https://other.test"), "same ALLVISOR_ORIGIN")):
        b.start(wait=False, **env)
        assert b.p.wait(30) != 0
        assert text in open(b.data + ".log").read(), text
    b.start()
    assert "is open" in subprocess.run([sys.executable, "-B", "-m", "app", "database", "sqlite"], cwd=cf.ROOT_DIR, capture_output=True, text=True, env={**os.environ, "ALLVISOR_DATA": a.data}).stderr
    assert "also using" in admin("database/sqlite", {}, wait=400)["error"]


@pytest.mark.parametrize("kind", ["haproxy", "nginx"])
def test_the_other_balancers(panel, admin, kind):
    if not shutil.which(kind):
        pytest.skip("not installed")
    panel.stop_balancer()
    panel.balancer(kind)
    c = panel.client(source="127.0.0.66")
    c.seed, c.used_at = admin.seed, admin.used_at
    c.c.headers["X-Forwarded-For"] = "6.6.6.6"
    c("enter", dict(name="boss", password=cf.PASSWORD))
    c("second_factor", dict(code=c.code()))
    admin.used_at = c.used_at
    a = panel.serving(c)
    assert all(panel.serving(c) is a for _ in range(6))
    a.kill()
    patient(lambda: c("connections"))
    assert panel.serving(c) is not a
    a.start()
    ips = {r[0] for r in panel.sql("SELECT ip FROM audit_log WHERE ip IS NOT NULL")}
    assert "127.0.0.66" in ips and "6.6.6.6" not in ips


@pytest.mark.parametrize("kind", ["apache", "haproxy", "nginx"])
def test_screen_of_a_vm(panel, admin, kind):
    """The WebSocket of the screen goes through the balancer, also if nothing moves in it for a while."""
    import asyncio

    import test_console as tc
    if not shutil.which(dict(apache="apache2").get(kind, kind)):
        pytest.skip("not installed")
    panel.stop_balancer()
    panel.balancer(kind)
    patient(lambda: admin("connections"))
    a = panel.serving(admin)
    panel.other(a).close()
    until(lambda: len(admin("database")["copies"]) == 1, 30)
    try:
        until(lambda: admin.c.post("demo", json=dict(active=True)).status_code == 200, 20)
        c = until(lambda: next((c for c in admin("connections") if c["type"] == "proxmox" and c["inventory"]), None), 30)
        vm = next(v["path"] for v in c["inventory"]["vms"] if v["state"] == "powered_on")
        admin(f"connections/{c['id']}/permissions", dict(root_password="demo")) if kind == "apache" else None

        async def look():
            p = admin(f"connections/{c['id']}/console", dict(path=vm))
            async with tc.opens(panel, admin, p["ticket_id"]) as w:
                assert await tc.goes_in(w, p["password"])
                if kind == "apache":
                    await asyncio.sleep(70)
                    await asyncio.wait_for(await w.ping(), 10)
            await tc.denied(panel, admin, admin(f"connections/{c['id']}/console", dict(path=vm))["ticket_id"], source="https://other.example")
        asyncio.run(look())
    finally:
        admin("demo", dict(active=False))
        panel.other(a).start()


def test_versions(panel, admin):
    """While they are updated: one that is newer than the tables may enter only if the others are closed, and an old one does not open what it does not know."""
    a, b = panel.copies
    b.close()
    run = "import sys; sys.argv = ['app']; from app import db; db.VERSION = {}; db.LIVES_WITH = {}; import app.__main__"
    env = {**os.environ, "ALLVISOR_DATA": b.data, "ALLVISOR_PORT": str(b.port), "ALLVISOR_NAME": b.name, "ALLVISOR_ORIGIN": panel.url, "ALLVISOR_PROXIES": "127.0.0.1"}
    r = subprocess.run([sys.executable, "-B", "-c", run.format(99, 99)], cwd=cf.ROOT_DIR, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode and "still open: " + a.name in r.stderr, r.stderr
    r = subprocess.run([sys.executable, "-B", "-c", run.format(1, 1)], cwd=cf.ROOT_DIR, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode and "newer version" in r.stderr, r.stderr
    assert a.health()
    b.start()
