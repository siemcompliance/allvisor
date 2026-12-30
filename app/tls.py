"""HTTPS: this computer's own certificate, or the one given in ALLVISOR_CERT.

For the own certificate, an authority is created that is only valid for "localhost". Its private
key is used once, in memory, and thrown away: nobody can issue more certificates with it.
"""
import datetime as dt
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import config, copies, system

DIR = config.DATA_DIR / "tls"
CA, CERT, KEY = DIR / "ca.pem", DIR / "cert.pem", DIR / "key.pem"
COPY_CERT, COPY_KEY, BALANCER_CA = DIR / "copy-cert.pem", DIR / "copy-key.pem", DIR / "balancer-ca.pem"
DAYS = 820   # Apple does not accept more than 825


def _read(f):
    return x509.load_pem_x509_certificate(Path(f).read_bytes())


def _days(cert):
    return (cert.not_valid_after_utc - dt.datetime.now(dt.timezone.utc)).days


def _save(f, data):
    t = f.with_suffix(".tmp")
    t.unlink(missing_ok=True)
    system.private_file(t, data)
    os.replace(t, f)


def _names():
    """How a balancer may call this copy: its own name, its addresses and the public name."""
    d, i = [], [ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")]
    for x in ("localhost", config.DOMAIN, copies.NAME.lower(), socket.gethostname().lower(), config.LISTEN):
        try:
            a = ipaddress.ip_address(x)
            if a not in i and not a.is_unspecified:
                i.append(a)
        except ValueError:
            if x not in d:
                d.append(x)
    return d, i


_USAGE = dict(content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False)


def _base(subject, issuer, public, days):
    now = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=days)))


def _named(text):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def _authority(text, days, only=None):
    """-> (key, certificate). only: the names it may vouch for."""
    k, n = ec.generate_private_key(ec.SECP256R1()), _named(text)
    x = (_base(n, n, k.public_key(), days)
         .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=False, key_cert_sign=True, crl_sign=True, **_USAGE), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False))
    if only:
        x = x.add_extension(x509.NameConstraints([x509.DNSName(d) for d in only[0]] + [x509.IPAddress(ipaddress.ip_network(i)) for i in only[1]], None), critical=True)
    return k, x.sign(k, hashes.SHA256())


def _leaf(ka, ca, text, names, cert_file, key_file):
    k = ec.generate_private_key(ec.SECP256R1())
    ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    leaf = (_base(_named(text), ca.subject, k.public_key(), DAYS)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(d) for d in names[0]] + [x509.IPAddress(i) for i in names[1]]), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False, **_USAGE), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
            .sign(ka, hashes.SHA256()))
    _save(key_file, _pem_key(k))
    _save(cert_file, leaf.public_bytes(PEM))


PEM = serialization.Encoding.PEM


def _pem_key(k):
    return k.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _create():
    DIR.mkdir(mode=0o700, exist_ok=True)
    names = ["localhost"], [ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")]
    if not config.LOCAL:
        names[config.is_ip(config.DOMAIN)].append(ipaddress.ip_address(config.DOMAIN) if config.is_ip(config.DOMAIN) else config.DOMAIN)
    ka, ca = _authority(f"{config.APP_NAME} ({'this computer only' if config.LOCAL else config.DOMAIN[:30]}, {dt.date.today():%Y-%m-%d})", DAYS, names)
    _leaf(ka, ca, config.DOMAIN[:60], names, CERT, KEY)
    _save(CA, ca.public_bytes(PEM))


def for_balancer():
    """-> (certificate, key). Between the balancer and the copies. A single authority for all of them, kept encrypted in the database: the balancer is told
    about it once, and it still holds when a copy is added, renewed or renamed. Nobody else has to trust it."""
    from . import db
    DIR.mkdir(mode=0o700, exist_ok=True)
    with db.database(write=True) as c:
        x = json.loads(db.secret_value(c, "balancer-ca") or "null")
        if not x or _days(x509.load_pem_x509_certificate(x["cert"].encode())) < 0:
            k, ca = _authority(f"{config.APP_NAME} copies, {dt.date.today():%Y-%m-%d}", 3650)
            x = dict(key=_pem_key(k).decode(), cert=ca.public_bytes(PEM).decode())
            db.save_secret(c, "balancer-ca", json.dumps(x))
    ca, names = x509.load_pem_x509_certificate(x["cert"].encode()), _names()
    if not BALANCER_CA.exists() or BALANCER_CA.read_text() != x["cert"]:
        _save(BALANCER_CA, x["cert"].encode())
    if _days(ca) < 90:
        print(f"WARNING: the authority of the copies expires on {ca.not_valid_after_utc:%d/%m/%Y}. When it does, a new one is made and the balancer will need the new {BALANCER_CA.name}.")
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(COPY_CERT, COPY_KEY)
        l = _read(COPY_CERT)
        l.verify_directly_issued_by(ca)
        good = _days(l) >= 30 and all(_covers(l, str(n)) for n in names[0] + names[1])
    except (OSError, ValueError, TypeError, InvalidSignature, ssl.SSLError):
        good = False
    if not good:
        _leaf(serialization.load_pem_private_key(x["key"].encode(), None), ca, copies.NAME[:60], names, COPY_CERT, COPY_KEY)
    return COPY_CERT, COPY_KEY


def _valid():
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(CERT, KEY)
        c = _read(CERT)
        return _days(c) >= 30 and c.issuer == _read(CA).subject and _covers(c, config.DOMAIN)
    except (OSError, ValueError, ssl.SSLError):
        return False


def _covers(cert, host):
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    try:
        return ipaddress.ip_address(host) in san.get_values_for_type(x509.IPAddress)
    except ValueError:
        h = host.lower()
        return any(d.lower() == h or (d.startswith("*.") and "." in h and d[2:].lower() == h.split(".", 1)[1])
                   for d in san.get_values_for_type(x509.DNSName))


def prepare():
    """-> (certificate, key), or exits explaining what is wrong."""
    if not config.CERT:
        if config.PROXIES:
            return None, None      # for_balancer(), when the database is open
        if config.DOMAIN != "localhost" and not config.CONTAINER:
            raise SystemExit(f"To use {config.ORIGIN}, ALLVISOR_CERT and ALLVISOR_TLS_KEY are needed.")
        if not _valid():
            _create()
        return CERT, KEY
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(config.CERT, config.TLS_KEY, password="")
        cert = _read(config.CERT)
    except (OSError, ValueError, ssl.SSLError) as e:
        raise SystemExit(f"The certificate {config.CERT} cannot be used with the key {config.TLS_KEY}: {e}\n"
                         "Both must be PEM, match each other, and the key cannot have a password.")
    if not _covers(cert, config.DOMAIN):
        raise SystemExit(f"The certificate is not valid for \"{config.DOMAIN}\". Set ALLVISOR_ORIGIN to the address used to get in.")
    if _days(cert) < 0:
        raise SystemExit(f"The certificate expired on {cert.not_valid_after_utc:%d/%m/%Y}.")
    if _days(cert) < 21:
        print(f"WARNING: the certificate expires on {cert.not_valid_after_utc:%d/%m/%Y}. Renew it and restart the panel.")
    if config.in_synced_folder(config.TLS_KEY):
        print("WARNING: the certificate's key is in a MEGA folder and is uploaded to the cloud. Take it out of there.")
    return config.CERT, config.TLS_KEY


def is_this_panel():
    """Does whatever answers on the port use the certificate of this same data folder?"""
    try:
        with urllib.request.urlopen(f"https://localhost:{config.PORT}/api/state", timeout=4,
                                    context=ssl.create_default_context(cafile=str(CA))) as r:
            return r.status == 200
    except (OSError, ValueError):
        return False


def who_uses():
    return system.who_listens(config.PORT)


def trusted():
    """Does this computer already accept the own certificate? None if it cannot be known here."""
    if system.WINDOWS:
        return subprocess.run(["certutil", "-user", "-store", "Root", _read(CA).fingerprint(hashes.SHA1()).hex()], capture_output=True, **system.HIDDEN).returncode == 0
    if sys.platform != "darwin":
        return None
    return subprocess.run(["security", "verify-cert", "-c", str(CERT), "-p", "ssl", "-n", "localhost", "-L", "-q"],
                          capture_output=True).returncode == 0


def trust():
    """Asks the system to accept the authority. macOS and Windows show their own dialog."""
    if system.WINDOWS:
        print("\nWindows is going to ask whether you want to install the panel's certificate. It is only valid for \"localhost\" on this computer.", flush=True)
        r = subprocess.run(["certutil", "-user", "-addstore", "Root", str(CA)], capture_output=True)
        print("Certificate accepted. Close the browser completely if it was already open." if r.returncode == 0 else
              "It was not accepted. The browser will show a warning; to repeat it, close the panel and open it again.", flush=True)
        return
    if sys.platform != "darwin":
        print(f"\nTo open the panel without warnings, add this authority to your browser's trusted ones:\n  {CA}")
        return
    print("\nmacOS is going to ask for your password or fingerprint to accept the panel's certificate.\n"
          "It is only valid for \"localhost\" on this Mac. Without it, the browser warns and the fingerprint may not work.", flush=True)
    r = subprocess.run(["security", "add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k",
                        str(Path.home() / "Library/Keychains/login.keychain-db"), str(CA)])
    print("Certificate accepted. If the browser was already open and says \"Not secure\", quit it completely (Cmd+Q) and open it again." if r.returncode == 0 and trusted() else
          "It was not accepted. The browser will show a warning; to repeat it, close the panel and open it again.", flush=True)


def redirect():
    """Whoever comes in through http:// ends up on https://. It serves nothing else and does not reflect what it receives."""
    class R(BaseHTTPRequestHandler):
        timeout = 5

        def do_GET(self):
            self.send_response(307)
            self.send_header("Location", config.ORIGIN + "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        do_HEAD = do_GET

        def log_message(self, *a):
            pass
    try:
        s = ThreadingHTTPServer((config.LISTEN, config.HTTP_PORT), R)
    except OSError:
        print(f"WARNING: port {config.HTTP_PORT} is in use; http:// will not lead to the panel.")
        return
    threading.Thread(target=s.serve_forever, daemon=True).start()
