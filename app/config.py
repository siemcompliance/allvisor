"""Paths and address of the panel. Data lives outside the program folder,
because that folder may be synced to a cloud drive."""
import ipaddress
import os
import re
from contextvars import ContextVar
from pathlib import Path
from urllib.parse import urlparse

ROOT_DIR = Path(__file__).resolve().parent.parent
WEB = ROOT_DIR / "web"
DATA_DIR = Path(os.environ.get("ALLVISOR_DATA") or Path.home() / ".allvisor").expanduser().absolute()


def _settings_file():
    """allvisor.env, in the data folder: NAME=value lines, for when nobody types the variables (a service, for example)."""
    try:
        lines = (DATA_DIR / "allvisor.env").read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for l in lines:
        m = re.fullmatch(r"\s*(ALLVISOR_[A-Z_]+)\s*=\s*(.*?)\s*", l)
        if m:
            os.environ.setdefault(m[1], m[2])


_settings_file()
CERT = os.environ.get("ALLVISOR_CERT")
TLS_KEY = os.environ.get("ALLVISOR_TLS_KEY")
LISTEN = os.environ.get("ALLVISOR_LISTEN", "127.0.0.1")
PORT = int(os.environ.get("ALLVISOR_PORT", "8701"))
# http:// only redirects to https://. With another ALLVISOR_PORT it stays off unless requested.
HTTP_PORT = int(os.environ.get("ALLVISOR_HTTP_PORT") or (8700 if PORT == 8701 and not os.environ.get("ALLVISOR_PROXIES") else 0))
ORIGIN = (os.environ.get("ALLVISOR_ORIGIN")
          or f"https://localhost:{PORT}").rstrip("/").lower().removesuffix(":443")
DOMAIN = urlparse(ORIGIN).hostname
LOCAL = DOMAIN in ("localhost", "127.0.0.1", "::1")
CONTAINER = bool(os.environ.get("ALLVISOR_CONTAINER"))      # set in the Docker image
# A container does not know by which address people reach it. If nobody says it, it answers at any IP address, at "localhost" and at the name
# used to create the first account. An IP address cannot be aimed at this panel by somebody else's website, as a name can.
ANY = CONTAINER and not os.environ.get("ALLVISOR_ORIGIN") and not os.environ.get("ALLVISOR_PROXIES")
_NAME_FILE = DATA_DIR / "address"
_here = ContextVar("here", default=None)      # the address used in the request being answered
# Balancers in front of the panel: their addresses or networks, separated by commas
try:
    PROXIES = [ipaddress.ip_network(x.strip(), strict=False) for x in os.environ.get("ALLVISOR_PROXIES", "").split(",") if x.strip()]
except ValueError as _e:
    raise SystemExit(f"ALLVISOR_PROXIES must have addresses or networks separated by commas: {_e}")
APP_NAME = "AllVisor"      # the only place where the name is written for the program and its web page
VERSION = "1.3.1"

SESSION_MAX = 8 * 3600       # total length of a session
SESSION_IDLE = 30 * 60   # without using it
STEP_UP_TTL = 10 * 60          # how long the second factor is valid for sensitive actions
CHECK_VALID_FOR = 15 * 60


def is_ip(host):
    try:
        return bool(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return False


def _split(netloc):
    """"Name:8701" -> ("name", "https://name:8701"), or (None, None) if it is not an address."""
    m = re.fullmatch(r"(\[[0-9a-f:.]+\]|[a-z0-9]([a-z0-9._-]{0,250}[a-z0-9])?)(:\d{1,5})?", (netloc or "").lower())
    return (m[1].strip("[]"), "https://" + m[0].removesuffix(":443")) if m else (None, None)


def answers(netloc, first=lambda: False):
    """The origin (https://…) if the panel answers at that address, or None. first(): is there still no account?"""
    host, here = _split(netloc)
    if not host:
        return None
    if here == ORIGIN:
        return here
    if ANY and (is_ip(host) or host == "localhost" or host == _name() or first()):
        return here
    return None


def _name():
    try:
        return _NAME_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def keep_name():
    """The name by which the first person came in is the one of the panel from then on."""
    host = urlparse(origin()).hostname
    if ANY and not is_ip(host) and host != "localhost":
        _NAME_FILE.write_text(host, encoding="utf-8")


def at(here):
    _here.set(here)


def origin():
    return _here.get() or ORIGIN


def domain():
    return urlparse(origin()).hostname


def local():
    return domain() in ("localhost", "127.0.0.1", "::1")


def trusted_proxy(address):
    try:
        a = ipaddress.ip_address(address)
    except ValueError:
        return False
    a = getattr(a, "ipv4_mapped", None) or a
    return any(a in n for n in PROXIES if n.version == a.version)


def in_synced_folder(path):
    return any(p.lower().startswith("megasync") or p.lower() == "mega" for p in Path(path).resolve().parts)


def prepare():
    if not ORIGIN.startswith("https://") or not DOMAIN or urlparse(ORIGIN).path:
        raise SystemExit("ALLVISOR_ORIGIN must be https://name or https://name:port, with nothing after it.")
    if bool(CERT) != bool(TLS_KEY):
        raise SystemExit("ALLVISOR_CERT and ALLVISOR_TLS_KEY go together: one is missing.")
    if not re.fullmatch(r"[\w./@+-]+" if os.name != "nt" else r'[^"%$]+', str(DATA_DIR)):
        raise SystemExit(f"The data folder path cannot contain spaces or symbols: {DATA_DIR}\n"
                         "Choose another one with the ALLVISOR_DATA variable.")
    if in_synced_folder(DATA_DIR):
        raise SystemExit(f"The data folder {DATA_DIR} seems to be synced to a cloud drive. "
                         "It contains keys: choose another one with ALLVISOR_DATA.")
    if PROXIES and LOCAL:
        raise SystemExit("With ALLVISOR_PROXIES, ALLVISOR_ORIGIN must be the public address of the balancer: https://name.")
    # In a container it always listens inside; who can reach it is decided when publishing the port. Without a certificate it makes its own
    if LISTEN not in ("127.0.0.1", "localhost", "::1") and not CONTAINER and (LOCAL or not (CERT or PROXIES)):
        raise SystemExit("Opening the panel to the network requires ALLVISOR_ORIGIN and either ALLVISOR_CERT with ALLVISOR_TLS_KEY, or ALLVISOR_PROXIES if there is a balancer in front.")
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(DATA_DIR, 0o700)
        (DATA_DIR / "jobs").mkdir(exist_ok=True, mode=0o700)
    except PermissionError:
        who = f"user {os.getuid()}" if hasattr(os, "getuid") else "this user"
        raise SystemExit(f"The data folder {DATA_DIR} does not belong to {who}, who runs {APP_NAME}. Change its owner."
                         + (f" With Docker, on a folder of your computer: chown -R {os.getuid()}:{os.getgid()} FOLDER" if CONTAINER else ""))
    if not os.environ.get("ALLVISOR_DATA"):
        from . import upgrade
        upgrade.run(Path.home() / ".panel-migracion", DATA_DIR)
    for d in ("jobs", "journal", "journal-demo"):
        (DATA_DIR / d).mkdir(exist_ok=True, mode=0o700)
