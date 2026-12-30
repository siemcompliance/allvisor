"""LDAP against a real OpenLDAP with TLS (needs slapd and openssl)."""
import os
import shutil
import subprocess
import time

import pytest

from test_mcp import AI

if not shutil.which("slapd"):
    pytest.skip("no slapd", allow_module_level=True)
# where the AppArmor profile of Ubuntu lets slapd read and keep a database
D, DB = "/var/tmp/allvisor-ldap", "/var/lib/ldap/allvisor-test"
B = "dc=sample,dc=these"


@pytest.fixture(scope="module")
def ldap():
    for d in (D, DB):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    r = lambda *c, **k: subprocess.run(c, check=True, capture_output=True, **k)
    r("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{D}/k", "-out", f"{D}/c", "-days", "2",
      "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost")
    schemas = "".join(f"include /etc/ldap/schema/{x}.schema\n" for x in ("core", "cosine", "inetorgperson"))
    open(D + "/conf", "w").write(f"""{schemas}
attributetype ( 1.2.840.113556.1.4.8 NAME 'userAccountControl' SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )
attributetype ( 1.2.840.113556.1.4.159 NAME 'accountExpires' SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )
objectclass ( 1.3.6.1.4.1.99999.1 NAME 'likeActiveDirectory' SUP top AUXILIARY MAY ( userAccountControl $ accountExpires ) )
modulepath /usr/lib/ldap
moduleload back_mdb
TLSCertificateFile {D}/c
TLSCertificateKeyFile {D}/k
database mdb
suffix "{B}"
rootdn "cn=admin,{B}"
rootpw query
directory {DB}
""")
    g = lambda i, n, m: f"dn: cn={n},{B}\nobjectClass: groupOfNames\ncn: {n}\nmember: uid={m},{B}\n\n"
    u = lambda n: f"dn: uid={n},{B}\nobjectClass: inetOrgPerson\nuid: {n}\ncn: {n}\nsn: {n}\nuserPassword: password-{n}\n\n"
    open(D + "/l", "w").write(f"dn: {B}\nobjectClass: dcObject\nobjectClass: organization\no: sample\ndc: sample\n\n"
                              + u("ana") + u("luis") + u("eva") + u("boss") + g(1, "adm", "ana") + g(2, "ope", "luis") + g(3, "adm2", "boss"))
    r("slapadd", "-f", D + "/conf", "-l", D + "/l")
    p = subprocess.Popen(["slapd", "-d", "0", "-f", D + "/conf", "-h", "ldap://127.0.0.1:3890 ldaps://127.0.0.1:6360"])
    time.sleep(1)
    yield open(D + "/c").read()
    p.kill()
    p.wait()
    for d in (D, DB):
        shutil.rmtree(d, ignore_errors=True)


def test_ldap(panel, admin, ldap):
    cfg = dict(is_active=True, type="openldap", url="ldaps://localhost:6360", encrypted="ldaps", ca=ldap, base=B,
               bind_dn=f"cn=admin,{B}", bind_password="query", filter="(&(objectClass=person)(uid={user}))", attribute="uid",
               admin_group=f"cn=adm,{B}", operator_group=f"cn=ope,{B}", viewer_group="")
    pr = lambda e=200, **k: admin("ldap/test_it", {**cfg, "test_user": "ana", **k}, wait=e)
    assert pr()["found"]["role"] == "admin"
    assert pr(url="ldap://localhost:3890", encrypted="starttls")["found"]["role"] == "admin"
    assert pr(test_user="luis")["found"]["role"] == "operator"
    assert pr(test_user="eva")["found"]["role"] is None
    assert pr(test_user="*")["found"] is None and pr(test_user="ana)(uid=*")["found"] is None
    for k, v, says in (("admin_group", "always-admins,CN=Users,DC=sample,DC=these", "\"CN=\" is missing at the start: CN=always-admins,"),
                       ("viewer_group", "viewers", "\"Viewers\""), ("base", "sample.these", "DC=sample,DC=these"), ("bind_dn", "CN=x,,", "\"Query account\"")):
        e = admin("ldap/test_it", {**cfg, "test_user": "ana", k: v}, wait=400)
        assert e["field"] == k and says in e["error"], e
        admin("ldap", {**cfg, k: v}, wait=400)
    for b in ("panel@sample.these", "SAMPLE\\panel"):          # AD formats: they reach the server (OpenLDAP rejects them)
        assert "rejected the query account" in pr(502, bind_dn=b)["error"]
    assert "filter" in pr(502, filter="(&(uid={user})")["error"]
    x = pr(viewer_group=f"cn=nothing_there,{B}")["found"]
    assert x["missing_ones"] == ["Viewers"] and not x["clashes"] and pr(test_user="boss")["found"]["clashes"]
    pr(502, ca="")                                    # unknown authority
    pr(502, url="ldaps://127.0.0.1:6360")             # the certificate is not for that address
    pr(502, bind_password="bad_one")
    admin("ldap", cfg)
    c = panel.client()
    c("enter", dict(name="ana", password=""), wait=401)
    c("enter", dict(name="ana", password="bad_one"), wait=401)
    c("enter", dict(name="eva", password="password-eva"), wait=403)
    c("enter", dict(name="boss", password="password-boss"), wait=401)   # there is a local account with that name
    assert c("enter", dict(name="luis", password="password-luis"))["stage"] == "enroll"
    c.enroll_totp()
    e = c("state")
    assert (e["role"], e["source"]) == ("operator", "ldap")
    c("users", wait=403)
    d = panel.client()
    assert d("enter", dict(name="LUIS", password="password-luis"))["stage"] == "second_factor"   # the same account

    # an assistant has no password for the directory to refuse: from time to time it is asked whether its user still has access
    admin("ai/policy", dict(enabled=True, allow=[]))
    c("step_up", dict(code=c.code()))
    assert "error" in c("ai/access", dict(name="too much", role="admin", days=1), wait=400)
    ai = AI(panel, c("ai/access", dict(name="helper", role="operator", days=1))["token"])
    ai("list_servers")

    def later(change, status):
        subprocess.run(["ldapmodify", "-x", "-H", "ldap://127.0.0.1:3890", "-D", f"cn=admin,{B}", "-w", "query"], input=change, text=True, check=True, capture_output=True)
        panel.sql("UPDATE ai_access SET checked=0")
        assert ai.send("tools/list").status_code == status
    me = f"dn: uid=luis,{B}\nchangetype: modify\n"
    later(me + "add: objectClass\nobjectClass: likeActiveDirectory\n-\nadd: userAccountControl\nuserAccountControl: 512\n-\nadd: accountExpires\naccountExpires: 9223372036854775807\n", 200)
    later(me + "replace: userAccountControl\nuserAccountControl: 514\n", 403)
    later(me + "replace: userAccountControl\nuserAccountControl: 512\n-\nreplace: accountExpires\naccountExpires: 133000000000000000\n", 403)
    later(me + "replace: accountExpires\naccountExpires: 0\n", 200)
    later(f"dn: cn=ope,{B}\nchangetype: modify\nreplace: member\nmember: uid=eva,{B}\n", 403)
