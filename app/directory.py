"""Sign-in against OpenLDAP or Active Directory."""
import time
import re
import ssl
from urllib.parse import urlparse

from ldap3 import BASE, NONE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException, LDAPInvalidFilterError
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import parse_dn, safe_dn

CHAINED = "1.2.840.113556.1.4.1941"  # nested groups in Active Directory
DEFAULTS = dict(is_active=False, type="openldap", url="", encrypted="ldaps", ca="", bind_dn="", base="",
               filter="(&(objectClass=person)(uid={user}))", attribute="uid",
               admin_group="", operator_group="", viewer_group="")


class LDAPFailure(Exception):
    """The directory could not be queried (this is not a wrong password)."""


FIELDS = dict(base="Search base", bind_dn="Query account", admin_group="Administrators",
              operator_group="Operators", viewer_group="Viewers")


def dn_failure(field, v):
    """Explains what is wrong with a DN, or None if it is well written."""
    if not v or (field == "bind_dn" and re.fullmatch(r"[^\s@,=]+@[\w.-]+|[^\s\\,=]+\\[^\\,=]+", v)):
        return None   # Active Directory also accepts user@domain and DOMAIN\\user
    try:
        if all(re.fullmatch(r"[A-Za-z][\w-]*|\d+(\.\d+)+", a.strip()) and x.strip() for a, x, _ in parse_dn(v)):
            return None
    except LDAPException:
        pass
    t = f"The field \"{FIELDS[field]}\" is not well written. "
    parts = [p.strip() for p in v.split(",")]
    if field == "base" and re.fullmatch(r"[\w-]+(\.[\w-]+)+", v):
        return t + "Did you mean \"" + ",".join("DC=" + p for p in v.split(".")) + "\"?"
    if len(parts) > 1 and "=" not in parts[0] and all("=" in p for p in parts[1:]):
        return t + f"\"CN=\" is missing at the start: CN={v}"
    example = {"base": "DC=company,DC=local", "bind_dn": "CN=panel,CN=Users,DC=example,DC=com, or panel@example.com"}
    return t + "Each part has its type and an equals sign, separated by commas. For example: " \
        + example.get(field, "CN=my-group,CN=Users,DC=company,DC=local")


def _connect(cfg, dn, password):
    u = urlparse(cfg["url"])
    ldaps = cfg["encrypted"] == "ldaps"
    tls = None
    if cfg["encrypted"] != "none":
        tls = Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT, ca_certs_data=cfg["ca"] or None)
    s = Server(u.hostname, port=u.port or (636 if ldaps else 389), use_ssl=ldaps, tls=tls,
               get_info=NONE, connect_timeout=6)
    c = Connection(s, user=dn or None, password=password or None, receive_timeout=10,
                   auto_referrals=False, raise_exceptions=False)
    try:
        c.open()
        if cfg["encrypted"] == "starttls" and not c.start_tls():
            raise LDAPFailure("The server did not accept StartTLS.")
        return c, c.bind()
    except (LDAPException, OSError, ssl.SSLError) as e:
        raise LDAPFailure(f"Could not connect securely to the directory: {e}")


def _same_dn(a, b):
    try:
        return safe_dn(a).casefold() == safe_dn(b).casefold()
    except LDAPException:
        return a.casefold() == b.casefold()


def _in_group(c, cfg, dn, uid, member_of, group):
    if any(_same_dn(g, group) for g in member_of):
        return True
    e = escape_filter_chars
    c.search(group, f"(|(member={e(dn)})(uniqueMember={e(dn)})(memberUid={e(uid)}))", BASE, attributes=["1.1"])
    if any(r["type"] == "searchResEntry" for r in c.response or []):
        return True
    if cfg["type"] == "ad":
        c.search(dn, f"(memberOf:{CHAINED}:={e(group)})", BASE, attributes=["1.1"])
        return any(r["type"] == "searchResEntry" for r in c.response or [])
    return False


def _missing(c, cfg):
    """Configured groups the directory cannot find."""
    r = []
    for k in ("admin_group", "operator_group", "viewer_group"):
        if cfg[k]:
            c.search(cfg[k], "(objectClass=*)", BASE, attributes=["1.1"])
            if not any(x["type"] == "searchResEntry" for x in c.response or []):
                r.append(FIELDS[k])
    return r


def find(cfg, bind_password, user, review=False):
    """-> dict(dn, name, role), or None if there is no match or more than one. With review, adds "missing_ones"."""
    c, ok = _connect(cfg, cfg["bind_dn"], bind_password)
    try:
        if not ok:
            raise LDAPFailure("The directory rejected the query account (DN or password).")
        filter = cfg["filter"].replace("{user}", escape_filter_chars(user))
        c.search(cfg["base"], filter, SUBTREE, attributes=[cfg["attribute"], "memberOf", "userAccountControl", "accountExpires"], size_limit=2)
        if c.result["result"] not in (0, 4):
            raise LDAPFailure(f"The search failed: {c.result['description']}. Check the base and the filter.")
        r = [x for x in c.response or [] if x["type"] == "searchResEntry"]
        if len(r) != 1:
            return None
        at = {k.lower(): v for k, v in r[0]["attributes"].items()}
        name = at.get(cfg["attribute"].lower())
        name = name[0] if isinstance(name, list) and name else name
        if not name:
            raise LDAPFailure(f"The entry does not have the attribute \"{cfg['attribute']}\".")
        member = at.get("memberof") or []
        member = [member] if isinstance(member, str) else member
        role = next((x for x in ("admin", "operator", "viewer") if cfg[f"{x}_group"]
                    and _in_group(c, cfg, r[0]["dn"], str(name), member, cfg[f"{x}_group"])), None)
        u = dict(dn=r[0]["dn"], name=str(name), role=role, closed=_closed(r[0].get("raw_attributes") or {}))
        return dict(u, missing_ones=_missing(c, cfg)) if review else u
    except LDAPInvalidFilterError:
        raise LDAPFailure("The \"User filter\" is not well written. Check that every open parenthesis is closed.")
    except LDAPException as e:
        raise LDAPFailure(f"Directory error: {e}")
    finally:
        c.unbind()


def _closed(raw):
    """Disabled or expired in Active Directory. With a password the directory itself refuses it; without one, it has to be read."""
    n = {k.lower(): int(v[0]) for k, v in raw.items() if k.lower() in ("useraccountcontrol", "accountexpires") and v and v[0].lstrip(b"-").isdigit()}
    until = n.get("accountexpires", 0)      # hundreds of nanoseconds since 1601; 0 and the maximum are "never"
    return bool(n.get("useraccountcontrol", 0) & 2) or 0 < until < 2 ** 63 - 1 and until / 1e7 - 11644473600 < time.time()


def authenticate(cfg, bind_password, user, password):
    if not password or not user:   # an empty password would be an anonymous "bind" that always succeeds
        return None
    u = find(cfg, bind_password, user)
    if not u:
        return None
    c, ok = _connect(cfg, u["dn"], password)
    c.unbind()
    return u if ok else None
