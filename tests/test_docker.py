"""The real image, with the real compose files. ALLVISOR_TEST_DOCKER=allvisor:1.3.1 says which image; it is not built here."""
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time

import httpx
import pytest

import conftest as cf

IMAGE = os.environ.get("ALLVISOR_TEST_DOCKER")
pytestmark = pytest.mark.skipif(not IMAGE, reason="needs ALLVISOR_TEST_DOCKER")
PG_FILE = "type: postgresql\nhost: postgres\ndatabase: allvisor\nuser: allvisor\npassword_file: /run/secrets/database_password\nca_file: /certificate/server.crt\n"


def docker(*a, rc=0, **k):
    r = subprocess.run(["docker", *a], text=True, capture_output=True, **k)
    assert rc is None or (r.returncode != 0) == bool(rc), (a, r.stdout, r.stderr)
    return r.stdout + r.stderr


class Stack:
    """What a person does: copy the folder, write the files, create the volumes and bring it up."""
    def __init__(self, yaml, postgres, **more):
        self.id = "avt" + secrets.token_hex(3)
        self.dir = tempfile.mkdtemp(prefix="docker-", dir="/tmp")
        shutil.copytree(cf.ROOT_DIR + "/deploy/docker", self.dir, dirs_exist_ok=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.url = f"https://localhost:{self.port}"
        self.write(".env", f"COMPOSE_PROJECT_NAME={self.id}\nCOMPOSE_FILE=compose.yaml{':compose.postgres.yaml' if postgres else ''}\nALLVISOR_IMAGE={IMAGE}\nALLVISOR_VOLUME={self.id}-data\n"
                   f"ALLVISOR_POSTGRES_VOLUME={self.id}-pg\nALLVISOR_PUBLISH=127.0.0.1:{self.port}\nALLVISOR_ORIGIN={self.url}\n"
                   + "".join(f"{k}={v}\n" for k, v in more.items()))
        self.write("config/database.yaml", yaml)
        self.write("secrets/database_password", secrets.token_urlsafe(18) + "'# \n")
        for v in ("data", "pg"):
            docker("volume", "create", f"{self.id}-{v}")

    def write(self, f, text):
        with open(f"{self.dir}/{f}", "w") as h:
            h.write(text)
        os.chmod(f"{self.dir}/{f}", 0o644)

    def compose(self, *a, **k):
        return docker("compose", *a, cwd=self.dir, **k)

    def up(self, *a, well=True):
        self.compose("up", "-d", *a)
        for _ in range(120):
            log = self.compose("logs", "--tail", "15", "allvisor")
            if not well and "DID NOT START" in log:
                return log
            if well and "healthy" in self.compose("ps", "allvisor") and "unhealthy" not in self.compose("ps", "allvisor"):
                break
            time.sleep(1)
        else:
            raise AssertionError(log)
        f = "ca.pem" if "PROXIES" not in open(self.dir + "/.env").read() else "balancer-ca.pem"
        self.compose("cp", f"allvisor:/data/tls/{f}", f"{self.dir}/ca.pem")
        self.tls = ssl.create_default_context(cafile=self.dir + "/ca.pem")

    def app(self, *a, **k):
        return self.compose("exec", "-T", "allvisor", "python", "-m", "app", *a, **k)

    def initial_code(self):
        return self.compose("logs", "allvisor").split("#setup=")[-1].split()[0]

    def client(self):
        return cf.Client(self)

    def end(self):
        self.compose("kill", rc=None)
        self.compose("down", "-v", "--remove-orphans", rc=None)
        docker("volume", "rm", "-f", f"{self.id}-data", f"{self.id}-pg", rc=None)
        shutil.rmtree(self.dir)


@pytest.fixture
def stack(request):
    s = Stack(*request.param)
    yield s
    s.end()


def again(s, a):
    c = s.client()
    c.seed, c.used_at = a.seed, a.used_at
    c("enter", dict(name="boss", password=cf.PASSWORD))
    c("second_factor", dict(code=c.code()))
    return c


def migrate(c, wait=0):
    """Starts one in the demonstration. -> its number"""
    conn = c("connections")
    by = {x["name"]: x["id"] for x in conn}
    t = c.job("prechecks", dict(source=by["esxi-demo-1"], target=by["esxi-demo-2"], vm="demo-erp", target_datastore="demo-local"))
    assert t["state"] == "correct", json.dumps(t)
    tid = c("migrations", dict(check_result=t["id"], confirmation="demo-erp"))["id"]
    time.sleep(wait)
    return tid


@pytest.mark.parametrize("stack", [(PG_FILE, True)], indirect=True)
def test_postgresql_recreating_it_in_the_middle_of_a_migration(stack):
    s = stack
    s.up()
    a = s.client()
    a.initial()
    v = a("database")
    assert v["type"] == "postgresql" and v["fixed"] == "/etc/allvisor/database.yaml" and v["container"] and v["verified"] == "authority"

    # without privileges, and unable to write outside its data
    p = json.loads(docker("inspect", s.compose("ps", "-q", "allvisor").strip()))[0]
    assert p["Config"]["User"] == "10001:10001" and p["HostConfig"]["ReadonlyRootfs"] and p["HostConfig"]["CapDrop"] == ["ALL"]
    r = s.compose("exec", "-T", "allvisor", "sh", "-c", "touch /etc/allvisor/x; touch /opt/allvisor/x; echo >> /etc/allvisor/database.yaml; ping -c 1 127.0.0.1 >/dev/null && echo pings; grep CapEff /proc/1/status", rc=None)
    assert r.count("Read-only file system") == 2 and "cannot create" in r and "pings" in r and "0000000000000000" in r, r
    password = open(s.dir + "/secrets/database_password").read().strip("\n")
    assert password not in s.compose("logs") + json.dumps(p)

    a("demo", dict(active=True))
    assert "Nothing is under way" in s.app("busy")
    tid = migrate(a, 1)
    assert "Migration of demo-erp" in s.app("busy", rc=1)
    old = s.compose("ps", "-q", "allvisor").strip()
    t = threading.Thread(target=s.up, args=("--force-recreate", "allvisor"))
    t.start()
    seen = []
    while time.sleep(.3) or not seen:
        r = a.c.post("datacenters", json=dict(name="late"))      # nothing new, but one can still look
        if r.status_code == 503:
            seen.append(r.json()["error"])
    assert "about to close" in seen[0]
    assert a("jobs/" + tid)["state"] == "running" and a("ai/alerts")["closing"]
    assert httpx.get(s.url + "/api/health", verify=s.tls).status_code == 503
    t.join()
    assert s.compose("ps", "-q", "allvisor").strip() != old
    b = again(s, a)      # same accounts, another container
    r = b("jobs/" + tid)
    assert r["state"] == "correct" and r["result"]["pause"], r

    # a power cut in the middle: it is said, and nothing is repeated
    b("demo", dict(active=True))
    tid = migrate(b, 1)
    s.compose("kill", "allvisor")
    s.up()
    c = again(s, b)
    for _ in range(40):
        r = c("jobs/" + tid)
        if r["state"] != "running":
            break
        time.sleep(1)
    assert r["state"] in ("interrupted", "halted"), r

    # the data volume is lost: PostgreSQL has everything, but encrypted with a key that is no longer there
    s.compose("cp", "allvisor:/data/master-key", s.dir + "/master-key")
    s.compose("down", "-v")
    assert f"{s.id}-data" in docker("volume", "ls", "-q")
    docker("volume", "rm", f"{s.id}-data")
    docker("volume", "create", f"{s.id}-data")
    r = s.up(well=False)
    assert "no other key has been created" in r, r
    s.compose("stop", "allvisor")
    # with its copy it works again
    docker("run", "--rm", "-u", "0", "-v", f"{s.id}-data:/data", "-v", f"{s.dir}/master-key:/from:ro", "--entrypoint", "install", IMAGE, "-o", "10001", "-g", "10001", "-m", "600", "/from", "/data/master-key")
    s.up()
    assert again(s, c)("database")["type"] == "postgresql"


@pytest.mark.parametrize("stack", [("type: sqlite\n", True)], indirect=True)
def test_from_an_installation_without_docker_to_postgresql(stack):
    """The folder ~/.allvisor of a computer goes to the volume, and from there to PostgreSQL."""
    s = stack
    p = cf.Panel(sqlite=True)
    try:
        a = p.client()
        a.initial()
        a("datacenters", dict(name="From before"))
        os.makedirs(p.data + "/venv/bin", exist_ok=True)
        p.close()
        docker("run", "--rm", "-u", "0", "-v", f"{p.data}:/from:ro", "-v", f"{s.id}-data:/to", "--entrypoint", "sh", IMAGE, "-c",
               "cd /from && tar c --exclude=./venv . | tar x -C /to && chown -R 10001:10001 /to")
    finally:
        p.finish()
    s.up()
    b = again(s, a)
    assert b("database")["type"] == "sqlite" and [x["name"] for x in b("datacenters")["datacenters"]] == ["From before"]
    assert "Second factor" not in s.compose("logs", "allvisor") and "Done" in s.app("reset-2fa", "boss")
    s.compose("stop", "allvisor")
    s.write("config/database.yaml", PG_FILE)
    assert "database move" in s.up(well=False)
    s.compose("stop", "allvisor")
    r = s.compose("run", "--rm", "-T", "allvisor", "database", "move")
    assert "1 accounts" in r, r
    s.up()
    c = s.client()
    c("enter", dict(name="boss", password=cf.PASSWORD))
    c.enroll_totp()
    assert c("database")["type"] == "postgresql" and [x["name"] for x in c("datacenters")["datacenters"]] == ["From before"]


def test_two_copies_behind_a_balancer():
    """Each on its own volume, as on two computers. The second one joins with the invitation of the first. Here the test plays the balancer."""
    more = dict(ALLVISOR_ORIGIN="https://panel.test", ALLVISOR_PROXIES="172.16.0.0/12,192.168.0.0/16")
    a, b = Stack(PG_FILE, True, ALLVISOR_NAME="copy-1.test", **more), Stack(PG_FILE, False, ALLVISOR_NAME="copy-2.test", **more)
    real = socket.getaddrinfo
    socket.getaddrinfo = lambda h, *x, **k: real("127.0.0.1" if str(h).endswith(".test") else h, *x, **k)
    try:
        a.up()
        shutil.copy(a.dir + "/secrets/database_password", b.dir + "/secrets/database_password")
        b.write("compose.more.yaml", f"services:\n  allvisor:\n    volumes: [\"certificate:/certificate:ro\"]\nvolumes:\n  certificate: {{name: {a.id}_certificate, external: true}}\nnetworks:\n  default: {{name: {a.id}_default, external: true}}\n")
        with open(b.dir + "/.env", "a") as h:
            h.write("COMPOSE_FILE=compose.yaml:compose.more.yaml\n")

        def person(s, name):
            return httpx.Client(base_url=f"https://{name}:{s.port}/api/", headers={"X-Panel": "1", "Host": "panel.test", "X-Forwarded-For": "203.0.113.7"}, verify=a.tls, timeout=60, trust_env=False)
        c = cf.Client.__new__(cf.Client)
        c.panel, c.c, c.seed, c.used_at = a, person(a, "copy-1.test"), None, 0
        c.initial()
        assert "203.0.113.7" in json.dumps(c("audit_log"))      # the balancer in front is believed, and only it
        r = b.up(well=False)
        assert "no other key has been created" in r
        b.compose("stop", "allvisor")
        i = c("database/invite", {})
        b.write("allvisor-join.json", i["file"])
        b.compose("run", "--rm", "-T", "-v", "./allvisor-join.json:/join.json:ro", "allvisor", "join", "/join.json", input=i["phrase"] + "\n")
        b.up()
        d = person(b, "copy-2.test")
        d.headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in c.c.cookies.items())
        assert d.get("state").json()["user"] == "boss"      # without signing in again
        copies = c("database")["copies"]
        assert {x["name"] for x in copies} == {"copy-1.test", "copy-2.test"} and sum(x["watches"] for x in copies) == 1
        # one is updated while the other works, and it comes back with its name
        a.up("--force-recreate", "allvisor")
        assert d.get("state").json()["user"] == "boss" and person(a, "copy-1.test").get("health").status_code == 200
        assert len(d.get("database").json()["copies"]) == 2
    finally:
        socket.getaddrinfo = real
        b.end()
        a.end()


def test_with_a_certificate_of_ones_own(tmp_path):
    s = Stack("type: sqlite\n", False, ALLVISOR_CERT="/etc/allvisor/tls.crt", ALLVISOR_TLS_KEY="/etc/allvisor/tls.key", ALLVISOR_ORIGIN="https://panel.test")
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "90", "-subj", "/CN=x", "-addext", "subjectAltName=DNS:panel.test",
                        "-keyout", s.dir + "/config/tls.key", "-out", s.dir + "/config/tls.crt"], check=True, capture_output=True)
        os.chmod(s.dir + "/config/tls.key", 0o600)
        s.compose("up", "-d")
        time.sleep(4)
        assert "Permission denied" in s.compose("logs", "allvisor") and "Traceback" not in s.compose("logs", "allvisor")
        os.chmod(s.dir + "/config/tls.key", 0o644)
        s.compose("restart", "allvisor")
        x = ssl.create_default_context(cafile=s.dir + "/config/tls.crt")
        x.check_hostname = False
        for _ in range(60):
            try:
                r = httpx.get(f"https://127.0.0.1:{s.port}/api/state", headers={"Host": "panel.test"}, verify=x)
                break
            except httpx.HTTPError:
                time.sleep(.5)
        assert r.status_code == 200 and "https://panel.test/#setup=" in s.compose("logs", "allvisor")
        assert httpx.get(f"https://127.0.0.1:{s.port}/", headers={"Host": "other.test"}, verify=x).status_code == 421
    finally:
        s.end()


def test_what_is_inside():
    """No secrets, tests or files of whoever builds it."""
    r = docker("run", "--rm", "--entrypoint", "find", IMAGE, "/opt/allvisor", "/etc/allvisor", "/data", "-not", "-path", "*/web/*")
    for x in (".git", "tests", ".env", "database.yaml", "master-key", "database_password", "deploy"):
        assert not [l for l in r.splitlines() if l.rsplit("/", 1)[-1] == x], x
    assert "/run/secrets" not in docker("history", "--no-trunc", "--format", "{{.CreatedBy}}", IMAGE).replace("/run/secrets/ca", "")


def code_of(log):
    return log.split("Setup code:")[1].split()[0]


def test_one_command_and_nothing_else():
    """docker run, open https://IP:PORT and create the account. Recreating the container loses nothing."""
    n = "avt" + secrets.token_hex(3)
    try:
        run = ["run", "-d", "--name", n, "-p", "8701", "-v", f"{n}:/data", IMAGE]
        docker(*run)

        def person(host):
            port = docker("port", n, "8701").split()[0].rsplit(":", 1)[1]
            x = httpx.Client(base_url=f"https://127.0.0.1:{port}/api/", headers={"X-Panel": "1", "Host": f"{host}:{port}", "Origin": f"https://{host}:{port}"}, verify=False, timeout=60, trust_env=False)
            for _ in range(60):
                try:
                    return x if x.get("health").status_code == 200 else time.sleep(.5) or x
                except httpx.HTTPError:
                    time.sleep(.5)
        x = person("192.0.2.7")
        log = docker("logs", n)
        assert "https://IP-OF-THIS-SERVER:8701" in log and "WARNING" not in log, log
        me = dict(name="boss", password=cf.PASSWORD)
        assert x.post("initial", json=dict(me, initial="aaaaa-bbbbb-ccccc-ddddd")).status_code == 403
        assert person("panel.test").get("state").status_code == 200      # there is nobody yet: the first person chooses the address
        assert x.post("initial", json=dict(me, initial=code_of(log)), headers={"Origin": "https://evil.test"}).status_code == 403
        assert x.post("initial", json=dict(me, initial=code_of(log))).status_code == 200
        r = x.get("state")
        assert r.json()["stage"] == "enroll" and "strict-transport-security" not in r.headers
        key = docker("exec", n, "sha256sum", "/data/master-key")
        docker("rm", "-f", n)
        docker(*run)
        y = person("192.0.2.8")      # the address of the server may change
        assert y.get("state").json()["configured"] and docker("exec", n, "sha256sum", "/data/master-key") == key and "Setup code" not in docker("logs", n)
        assert y.post("enter", json=me).status_code == 200 and person("localhost").get("state").status_code == 200
        r = person("panel.test").get("state")
        assert r.status_code == 421 and "IP address" in r.json()["error"]
        # PostgreSQL said by a file that disappears: an empty panel is not opened
        docker("exec", n, "sh", "-c", """echo '{"type": "postgresql", "where": "db", "installation": "x"}' > /data/database-in-use.json""")
        docker("restart", n)
        time.sleep(4)
        assert "Put /etc/allvisor/database.yaml back" in docker("logs", n)
    finally:
        docker("rm", "-f", n, rc=None)
        docker("volume", "rm", n, rc=None)
    r = docker("run", "-d", IMAGE).strip()
    time.sleep(5)
    assert "no volume with a name" in docker("logs", r)
    docker("rm", "-f", "-v", r)


def test_the_name_of_the_first_person_and_the_certificate_of_an_address():
    n = "avt" + secrets.token_hex(3)
    try:
        docker("run", "-d", "--name", n, "-p", "127.0.0.1::8701", IMAGE)
        time.sleep(5)
        port = docker("port", n, "8701").split()[0].rsplit(":", 1)[1]
        x = lambda host: httpx.Client(base_url=f"https://127.0.0.1:{port}/api/", headers={"X-Panel": "1", "Host": f"{host}:{port}"}, verify=False, trust_env=False)
        assert x("panel.test").post("initial", json=dict(name="boss", password=cf.PASSWORD, initial=code_of(docker("logs", n)))).status_code == 200
        assert [x(h).get("state").status_code for h in ("panel.test", "192.0.2.7", "other.test", "192.0.2.7.other.test")] == [200, 200, 421, 421]
        docker("rm", "-f", "-v", n)
        for name, other in (("192.0.2.7", "192.0.2.8"), ("panel.test", "other.test")):
            docker("run", "-d", "--name", n, "-p", "127.0.0.1::8701", "-e", f"ALLVISOR_ORIGIN=https://{name}", IMAGE)
            time.sleep(5)
            port = int(docker("port", n, "8701").split()[0].rsplit(":", 1)[1])
            c = ssl.create_default_context(cadata=docker("exec", n, "cat", "/data/tls/ca.pem"))
            for h, good in ((name, True), (other, False)):
                try:
                    c.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname=h).close()
                    assert good
                except ssl.SSLCertVerificationError:
                    assert not good
            assert x(name).get("state").status_code == 421      # with the port, which is not what was said
            docker("rm", "-f", "-v", n)
    finally:
        docker("rm", "-f", "-v", n, rc=None)


@pytest.mark.parametrize("postgres", [False, True])
def test_start_sh(postgres):
    """The folder as it is downloaded, and one command. What is there is never changed."""
    i, d = "avt" + secrets.token_hex(3), tempfile.mkdtemp(prefix="docker-", dir="/tmp")
    env = dict(os.environ, COMPOSE_PROJECT_NAME=i, ALLVISOR_IMAGE=IMAGE, ALLVISOR_VOLUME=i + "-data", ALLVISOR_POSTGRES_VOLUME=i + "-pg", ALLVISOR_PUBLISH="127.0.0.1:0")

    def start(*a):
        r = subprocess.run([d + "/start.sh", *a], text=True, capture_output=True, env=env, cwd="/")
        assert r.returncode == 0, r.stdout + r.stderr
        return r.stdout

    def files():
        return {f: open(f"{d}/{f}").read() for f in (".env", "secrets/database_password", *(["config/database.yaml"] if postgres else []))}
    try:
        shutil.copytree(cf.ROOT_DIR + "/deploy/docker", d, dirs_exist_ok=True)
        r = start(*(["--postgres"] if postgres else []))
        assert "Setup code" in r, r
        with open(d + "/.env", "a") as h:
            h.write("# mine\n")
        before = files()
        code = code_of(r)
        docker("compose", "down", "-v", cwd=d, env=env)
        assert code_of(start(*(["--postgres"] if postgres else []))) == code and code_of(start()) == code
        assert files() == before and os.path.exists(d + "/config/database.yaml") == postgres
        r = docker("compose", "exec", "-T", "allvisor", "python", "-m", "app", "database", cwd=d, env=env)
        assert ("PostgreSQL at postgres" if postgres else "SQLite") in r, r
    finally:
        docker("compose", "down", "-v", cwd=d, env=env, rc=None)
        docker("volume", "rm", "-f", i + "-data", i + "-pg", rc=None)
        shutil.rmtree(d)
