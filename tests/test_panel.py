"""Sign-in, second factor, roles and secrets."""
import json
import os

import httpx
from conftest import PASSWORD


def test_initial_requires_code(panel):
    c = panel.client()
    c("initial", dict(initial="bad", name="x", password=PASSWORD), wait=403)
    c("connections", wait=401)


def test_enroll_and_sign_in(panel, admin):
    assert len(admin.recovery) == 10
    c = panel.client()
    c("initial", dict(initial="x", name="other_one", password=PASSWORD), wait=403)
    assert c("enter", dict(name="BOSS", password=PASSWORD))["stage"] == "second_factor"
    c("connections", wait=401)              # with only the password nothing is visible
    c("security/totp", {}, wait=401)      # nor can another factor be registered
    cod = admin.code()
    c("second_factor", dict(code=cod))
    assert c("connections") == []
    d = panel.client()
    d("enter", dict(name="boss", password=PASSWORD))
    d("second_factor", dict(code=cod), wait=400)          # a code is not valid twice
    d("second_factor", dict(recovery=admin.recovery[0].upper()))
    e = panel.client()
    e("enter", dict(name="boss", password=PASSWORD))
    e("second_factor", dict(recovery=admin.recovery[0]), wait=400)


def test_headers_and_origin(panel, admin):
    ck = {"__Host-panel": admin.c.cookies["__Host-panel"]}
    assert httpx.post(verify=panel.tls, url=panel.url + "/api/demo", json={}, cookies=ck).status_code == 403
    assert httpx.post(verify=panel.tls, url=panel.url + "/api/demo", json={}, cookies=ck, headers={"X-Panel": "1", "Origin": "http://bad"}).status_code == 403
    assert httpx.get(verify=panel.tls, url=panel.url + "/api/state", headers={"Host": "bad.example"}).status_code == 421
    r = httpx.get(verify=panel.tls, url=f"https://127.0.0.1:{panel.port}/")
    assert r.status_code == 307 and r.headers["location"] == panel.url + "/"
    assert "default-src 'none'" in httpx.get(verify=panel.tls, url=panel.url).headers["content-security-policy"]
    assert httpx.get(verify=panel.tls, url=panel.url + "/static/../app/db.py").text.startswith("<!doctype")


def test_roles(panel, admin):
    admin("users", dict(name="careful", password=PASSWORD, role="viewer"))
    admin("users", dict(name="short", password="abc", role="viewer"), wait=400)
    c = panel.client()
    assert c("enter", dict(name="careful", password=PASSWORD))["stage"] == "enroll"
    c("connections", wait=401)
    c.enroll_totp()
    c("connections")
    for r, d in (("users", None), ("audit_log", None), ("ldap", None), ("ssh-key", None), ("demo", {"active": True}),
                 ("prechecks", {}), ("migrations", {}), ("measurements", {})):
        c(r, d, wait=403)
    uid = next(u["id"] for u in admin("users") if u["name"] == "careful")
    admin(f"users/{uid}", dict(action="is_active", is_active=False))
    c("connections", wait=401)
    c("enter", dict(name="careful", password=PASSWORD), wait=401)
    c("security/remove", {}, wait=401)
    admin("security/remove", {}, wait=400)   # one cannot be left without a second factor


def test_step_up(panel, admin):
    panel.sql("UPDATE sessions SET stepped_up=0")
    assert admin("users", dict(name="nobody", password=PASSWORD, role="admin"), wait=403)["code"] == "step_up"
    admin("step_up", dict(code=admin.code()))
    admin("users", dict(name="nobody", password=PASSWORD, role="admin"))


def test_lockout(panel, admin):
    c = panel.client()
    for _ in range(5):
        c("enter", dict(name="nobody", password="bad_one"), wait=401)
    c("enter", dict(name="nobody", password=PASSWORD), wait=429)


def test_nothing_in_clear_text(panel, admin):
    admin("ldap", dict(is_active=False, url="ldaps://dc.example", encrypted="ldaps", base="dc=x", bind_dn="cn=a", bind_password="SecretLDAP99"))
    assert "SecretLDAP99" not in json.dumps(admin("ldap"))
    admin("ldap", dict(url="ldaps://thief.example", encrypted="ldaps", base="dc=x", bind_dn="cn=a"), wait=400)
    admin("ssh-key")
    for root, _, fs in os.walk(panel.data):
        for f in fs:
            if os.path.basename(root) == "tls" and f == "key.pem":
                continue   # the HTTPS certificate's one must be readable by the server; test_tls checks its permissions
            b = open(os.path.join(root, f), "rb").read()
            for s in (b"SecretLDAP99", PASSWORD.encode(), admin.seed.encode(), b"PRIVATE KEY"):
                assert s not in b, (f, s)
    if os.name == "posix":
        assert os.stat(panel.data).st_mode & 0o77 == 0 and os.stat(panel.data + "/master-key").st_mode & 0o77 == 0
    assert "Directory configured" in admin("audit_log.csv")
