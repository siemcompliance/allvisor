"""HTTPS: own certificate, customer's certificate and redirection from http."""
import os
import socket
import subprocess
import sys

import conftest
import httpx
import pytest
from conftest import ROOT_DIR, Panel
from cryptography import x509


def _free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_up(data, **env):
    """Starts expecting it to refuse; returns what it explains."""
    try:
        r = subprocess.run([sys.executable, "-B", "-m", "app"], cwd=ROOT_DIR, capture_output=True, text=True, timeout=6,
                           stdin=subprocess.DEVNULL, env={**os.environ, "ALLVISOR_DATA": str(data), "ALLVISOR_PORT": str(_free()), **env})
        return r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return "STARTED"


def test_generated_certificate(panel):
    d = panel.data + "/tls/"
    assert sorted(os.listdir(d)) == ["ca.pem", "cert.pem", "key.pem"]   # the authority's key is not stored
    assert os.name == "nt" or all(os.stat(d + f).st_mode & 0o77 == 0 for f in os.listdir(d))
    ca = x509.load_pem_x509_certificate(open(d + "ca.pem", "rb").read())
    assert ca.extensions.get_extension_for_class(x509.NameConstraints).critical
    r = httpx.get(panel.url, verify=panel.tls)
    assert "strict-transport-security" not in r.headers       # it would break other programs on localhost
    r = httpx.get(panel.url + "/api/state", verify=panel.tls)
    before = open(d + "cert.pem").read()
    panel.p.terminate()
    panel.p.wait()
    panel.start_up()
    assert open(d + "cert.pem").read() == before               # it does not change on each start


def test_http_redirects():
    http = _free()
    os.environ["ALLVISOR_HTTP_PORT"] = str(http)
    try:
        p = Panel()
    finally:
        del os.environ["ALLVISOR_HTTP_PORT"]
    try:
        r = httpx.get(f"http://localhost:{http}/api/state")
        assert r.status_code == 307 and r.headers["location"] == p.url + "/" and not r.content
    finally:
        p.finish()


def test_own_certificate_file(tmp_path):
    r = lambda *c: subprocess.run(c, check=True, capture_output=True)
    for n in ("good", "other"):
        r("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{tmp_path}/{n}.key", "-out", f"{tmp_path}/{n}.crt",
          "-days", "90", "-subj", "/CN=x", "-addext", f"subjectAltName=DNS:*.{n}.local")
    d = f"{tmp_path}/data"
    b = dict(ALLVISOR_CERT=f"{tmp_path}/good.crt", ALLVISOR_TLS_KEY=f"{tmp_path}/good.key", ALLVISOR_ORIGIN="https://panel.good.local")
    assert "STARTED" in _start_up(d, **b)
    assert "is not valid for" in _start_up(d, **{**b, "ALLVISOR_ORIGIN": "https://a.panel.good.local"})
    assert "cannot be used" in _start_up(d, **{**b, "ALLVISOR_TLS_KEY": f"{tmp_path}/other.key"})
    assert "one is missing" in _start_up(d, ALLVISOR_CERT=b["ALLVISOR_CERT"])
    assert "are needed" in _start_up(d, ALLVISOR_ORIGIN="https://panel.good.local")
    assert "requires" in _start_up(d, ALLVISOR_LISTEN="0.0.0.0")
    assert "https://" in _start_up(d, ALLVISOR_ORIGIN="http://localhost:8700")


def test_port_in_use(tmp_path, panel):
    port = dict(ALLVISOR_PORT=str(panel.port))
    assert "is already open" in _start_up(panel.data, **port)
    d = f"{tmp_path}/data"
    t = _start_up(d, **port)          # other data: it is another panel, and it says so clearly
    assert "THE PANEL DID NOT START" in t and "is not this panel" in t


@pytest.mark.skipif(bool(conftest.PG), reason="only with a file")
def test_error_with_cause(panel):
    os.rename(panel.data + "/panel.db", panel.data + "/x")
    r = httpx.get(panel.url + "/api/state", verify=panel.tls)
    assert r.status_code == 500 and "database" in r.json()["error"]
    os.replace(panel.data + "/x", panel.data + "/panel.db")
