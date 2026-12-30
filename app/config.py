"""Paths and address of the panel. Data lives outside the program folder,
because that folder may be synced to a cloud drive."""
import ipaddress
import os
import re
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
# Balancers in front of the panel: their addresses or networks, separated by commas
try:
    PROXIES = [ipaddress.ip_network(x.strip(), strict=False) for x in os.environ.get("ALLVISOR_PROXIES", "").split(",") if x.strip()]
except ValueError as _e:
    raise SystemExit(f"ALLVISOR_PROXIES must have addresses or networks separated by commas: {_e}")
APP_NAME = "AllVisor"      # the only place where the name is written for the program and its web page
VERSION = "1.3.0"
CONTAINER = bool(os.environ.get("ALLVISOR_CONTAINER"))      # set in the Docker image

SESSION_MAX = 8 * 3600       # total length of a session
SESSION_IDLE = 30 * 60   # without using it
STEP_UP_TTL = 10 * 60          # how long the second factor is valid for sensitive actions
CHECK_VALID_FOR = 15 * 60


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
    # In a container it always listens inside; who can reach it is decided when publishing the port, and only "localhost" is answered
    if LISTEN not in ("127.0.0.1", "localhost", "::1") and not (CONTAINER and LOCAL) and (LOCAL or not (CERT or PROXIES)):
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
