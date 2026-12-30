"""Two real copies of the panel on a real PostgreSQL, behind a real Apache with deploy/apache.conf. Linux, root, Apache and ALLVISOR_TEST_PG."""
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

import httpx
import pytest

import conftest as cf

PUBLIC, BEAT = "allvisor.test", 1.0
APACHE = shutil.which("apache2")
needed = pytest.mark.skipif(not cf.PG or sys.platform != "linux" or os.geteuid() != 0 or not APACHE, reason="needs ALLVISOR_TEST_PG, Linux, root and Apache")
MODULES = "mpm_event authn_core authz_core socache_shmcb ssl headers proxy proxy_http proxy_balancer proxy_hcheck lbmethod_byrequests slotmem_shm watchdog alias setenvif".split()
_real = socket.getaddrinfo
for _v in ("NO_PROXY", "no_proxy"):      # this computer may go out to the Internet through a proxy
    os.environ[_v] = ",".join(filter(None, [os.environ.get(_v), ".test"]))


def _names(host, *a, **k):
    return _real("127.0.0.1" if str(host).endswith(".test") else host, *a, **k)


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class One:
    """A copy, with its own data folder: as if it were another computer."""
    def __init__(self, many, n):
        self.many, self.n, self.name, self.port = many, n, f"allvisor-{n}.test", free()
        self.data = tempfile.mkdtemp(prefix="panel-", dir="/tmp")
        self.p = None

    def order(self, *a, input=""):
        r = subprocess.run([sys.executable, "-B", "-m", "app", *a], cwd=cf.ROOT_DIR, input=input, text=True, capture_output=True, env={**os.environ, "ALLVISOR_DATA": self.data})
        assert r.returncode == 0, r.stdout + r.stderr
        return r.stdout

    def start(self, wait=True, **env):
        self.log = open(self.data + ".log", "a")
        self.p = subprocess.Popen([sys.executable, "-B", "-m", "app"], cwd=cf.ROOT_DIR, stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log, start_new_session=True,
                                  env={**os.environ, "ALLVISOR_DATA": self.data, "ALLVISOR_PORT": str(self.port), "ALLVISOR_NAME": self.name, "ALLVISOR_ORIGIN": self.many.url,
                                       "ALLVISOR_PROXIES": "127.0.0.1", "ALLVISOR_BEAT": str(BEAT), "ALLVISOR_HA_CYCLE": "2", **env})
        if wait:
            until(self.health, 30, lambda: open(self.data + ".log").read())

    def health(self):
        try:
            return httpx.get(f"https://127.0.0.1:{self.port}/api/health", verify=False, timeout=3).status_code == 200
        except httpx.HTTPError:
            return False

    def kill(self):
        """Like a power cut: without saying goodbye. What it had launched stops too."""
        self.children(signal.SIGKILL)
        self.p.kill()
        self.p.wait()

    def children(self, sig):
        for l in subprocess.run(["pgrep", "-f", self.data], capture_output=True, text=True).stdout.split():
            if int(l) != self.p.pid:
                try:
                    os.kill(int(l), sig)
                except ProcessLookupError:
                    pass

    def freeze(self):
        self.p.send_signal(signal.SIGSTOP)

    def wake(self):
        self.p.send_signal(signal.SIGCONT)

    def close(self):
        if self.p and self.p.poll() is None:
            self.wake()
            self.p.terminate()
            try:
                self.p.wait(40)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()


def until(f, t=60, what=None):
    finish = time.time() + t
    while time.time() < finish:
        if x := f():
            return x
        time.sleep(.2)
    raise AssertionError(what and what())


class Several:
    """Behaves like the "panel" of conftest, but people come in through the balancer."""
    def __init__(self, n=2, conf="apache"):
        socket.getaddrinfo = _names
        self.port = free()
        self.url = f"https://{PUBLIC}:{self.port}"
        self.base, self.clients = cf.Base(), []
        self.copies = [One(self, i + 1) for i in range(n)]
        self.dir, self.b = tempfile.mkdtemp(prefix="balancer-", dir="/tmp"), None
        try:
            self.set_up(conf)
        except BaseException:
            self.finish()
            raise

    def set_up(self, conf):
        first = self.copies[0]
        first.order("database", "postgresql", self.base.url, "--ca", cf.PG["ca"], input=cf.PG["password"] + "\n")
        r = first.order("database", "invite", first.data + "/invite")
        phrase = next(l.strip() for l in r.splitlines() if l.count("-") == 4 and " " not in l.strip())
        for c in self.copies[1:]:
            c.order("join", first.data + "/invite", input=phrase + "\n")
        for c in self.copies:
            c.start()
        self.data = first.data
        os.chmod(self.dir, 0o755)
        o = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True)
        o("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30", "-subj", f"/CN={PUBLIC}", "-addext", f"subjectAltName=DNS:{PUBLIC}",
          "-keyout", self.dir + "/key.pem", "-out", self.dir + "/cert.pem")
        open(self.dir + "/copies.pem", "w").write(open(first.data + "/tls/balancer-ca.pem").read())
        open(self.dir + "/hosts", "w").write("127.0.0.1 localhost " + PUBLIC + " " + " ".join(c.name for c in self.copies) + "\n")
        self.tls = ssl.create_default_context(cafile=self.dir + "/cert.pem")
        self.balancer(conf)

    def balancer(self, kind):
        """The example in deploy, with the names and ports of the test and nothing else changed."""
        d, t = self.dir, open(f"{cf.ROOT_DIR}/deploy/" + dict(apache="apache.conf", haproxy="haproxy.cfg", nginx="nginx.conf")[kind]).read()
        for c in self.copies:
            t = t.replace(f"allvisor-{c.n}.example.com:8701", f"{c.name}:{c.port}").replace(f"allvisor-{c.n}.example.com", c.name)
        t = t.replace("allvisor.example.com", PUBLIC)
        t = re.sub(r"/etc/(ssl/allvisor/fullchain|haproxy/allvisor)\.pem", d + "/both.pem", t).replace("/etc/ssl/allvisor/privkey.pem", d + "/key.pem")
        t = re.sub(r"/etc/\w+/allvisor-copies\.pem", d + "/copies.pem", t)
        t = t.replace(":443>", f":{self.port}>").replace("bind :443", f"bind 127.0.0.1:{self.port}").replace("listen 443", f"listen 127.0.0.1:{self.port}")
        plain = free()
        t = t.replace(":80>", f":{plain}>").replace("bind :80", f"bind 127.0.0.1:{plain}").replace("listen 80", f"listen 127.0.0.1:{plain}")
        open(d + "/both.pem", "w").write(open(d + "/cert.pem").read() + open(d + "/key.pem").read())
        if kind == "apache":
            t = f"ServerRoot {d}\nPidFile {d}/pid\nServerName {PUBLIC}\nUser www-data\nGroup www-data\nMutex file:{d}\nDefaultRuntimeDir {d}\nErrorLog {d}/error.log\nListen 127.0.0.1:{self.port}\nListen 127.0.0.1:{plain}\n" \
                + "".join(f"LoadModule {m}_module /usr/lib/apache2/modules/mod_{m}.so\n" for m in MODULES if os.path.exists(f"/usr/lib/apache2/modules/mod_{m}.so")) + t
            order = f"exec apache2 -DFOREGROUND -f {d}/conf"
        elif kind == "haproxy":
            order = f"exec haproxy -db -f {d}/conf"
        else:
            t = f"pid {d}/pid; error_log {d}/error.log; daemon off; events {{}}\nhttp {{ access_log off;\n{t}\n}}"
            order = f"exec nginx -e {d}/error.log -c {d}/conf"
        open(d + "/conf", "w").write(t)
        self.b = subprocess.Popen(["unshare", "-m", "sh", "-c", f"mount --bind {d}/hosts /etc/hosts; {order}"], stdout=open(d + "/out", "a"), stderr=subprocess.STDOUT)
        until(self.answers, 30, lambda: open(d + "/out").read() + (open(d + "/error.log").read() if os.path.exists(d + "/error.log") else ""))

    def answers(self):
        try:
            return httpx.get(self.url + "/api/state", verify=self.tls).status_code == 200
        except httpx.HTTPError:
            return False

    def stop_balancer(self):
        if self.b:
            self.b.terminate()
            self.b.wait()

    def sql(self, q, *values):
        return self.base.sql(q, *values)

    def client(self, source=None):
        c = cf.Client(self)
        if source:
            c.c.close()
            c.c = httpx.Client(base_url=self.url + "/api/", headers={"X-Panel": "1"}, timeout=60, transport=httpx.HTTPTransport(verify=self.tls, local_address=source))
        self.clients.append(c)
        return c

    def direct(self, copy, client):
        """The same person, straight to one of the copies."""
        cookie = "; ".join(f"{k.name}={k.value}" for k in client.c.cookies.jar)
        return httpx.Client(base_url=f"https://{copy.name}:{copy.port}/api/", headers={"X-Panel": "1", "Host": self.url[8:], "Cookie": cookie}, verify=False, timeout=90)

    def initial_code(self):
        return next(open(c.data + "/initial-code").read() for c in self.copies if os.path.exists(c.data + "/initial-code"))

    def serving(self, client):
        """The copy that this person is reaching."""
        v = client("database")["copies"]
        return next(c for c in self.copies if c.name == next(x["name"] for x in v if x["me"]))

    def watching(self):
        r = self.sql("SELECT node FROM leases WHERE name='watch'")
        return next((c for c in self.copies if r and r[0][0].startswith(c.name + ".")), None)

    def other(self, c):
        return next(x for x in self.copies if x is not c)

    def finish(self):
        for x in self.clients:
            x.c.close()
        self.stop_balancer()
        for c in self.copies:
            c.close()
            if c.p:
                c.children(signal.SIGKILL)
        self.base.drop()
        socket.getaddrinfo = _real
        for d in [self.dir] + [c.data for c in self.copies]:
            shutil.rmtree(d, ignore_errors=True)
            os.path.exists(d + ".log") and os.remove(d + ".log")
