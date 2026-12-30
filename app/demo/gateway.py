"""The VM of a fake S3 gateway. The real one is in app/image; here only its replies are imitated."""
import json
import threading
import time

from ..esxi_config import NotPossible
from ..ssh import ConnectionFailure
from . import DIR

F = DIR / "gateways.json"
_c = threading.RLock()


def _read():
    return json.loads(F.read_text()) if F.exists() else {}


def _save(e):
    F.write_text(json.dumps(e))


def is_born(p, seed):
    with _c:
        e = _read()
        e[p["ip"]] = dict(hosts=[], bucket=None, since=time.time())
        _save(e)


def _powered_on(p):
    from . import pve
    if p["type"] == "proxmox":
        return pve._read()["vm"].get(p["path"].split("/")[1], {}).get("status") == "running"
    r = p["path"].removeprefix("/vmfs/volumes/")
    return any(v["path"] == r and v["state"] == "Powered on" for f in DIR.glob("esxi-demo-*/inventory.json") for v in json.loads(f.read_text())["vms"].values())


def _power_off(p):
    from . import pve
    if p["type"] == "proxmox":
        with pve._c:
            e = pve._read()
            e["vm"][p["path"].split("/")[1]]["status"] = "stopped"
            pve._save(e)
        return
    r = p["path"].removeprefix("/vmfs/volumes/")
    for f in DIR.glob("esxi-demo-*/inventory.json"):
        d = json.loads(f.read_text())
        for v in d["vms"].values():
            if v["path"] == r:
                v["state"] = "Powered off"
        f.write_text(json.dumps(d))


def asks(p, path, data=None):
    with _c:
        e = _read()
        y = e.get(p["ip"])
        if not y or not _powered_on(p):
            raise ConnectionFailure(f"The gateway does not respond at {p['ip']} (simulated)")
        if path == "/test":
            time.sleep(.6)
            password = data["password"] or (y["bucket"] or {}).get("password")
            if password.startswith("bad_one"):
                raise NotPossible("Listing the bucket: The secret key does not match that access key.")
            return dict(ok=True, warnings=["The address is http: data travels unencrypted."] if data["address"].startswith("http:") else [])
        if path == "/configure":
            y["hosts"] = data["hosts"]
            if data.get("bucket"):
                y["bucket"] = dict(data["bucket"], password="x")
            _save(e)
        if path == "/power_off":
            _power_off(p)
            return dict(ok=True)
        t = p["disk_gb"] * 10**9
        # "breakdown" and "pending" are set by whoever wants to see the warnings
        pend = y.get("pending", 0)
        return dict(version=p["version"], configured=bool(y["bucket"]), published=bool(y["bucket"]), hosts=y["hosts"], total=t, free_space=t - pend, pending_count=y.get("files", 1 if pend else 0), pending_bytes=pend, retries=0,
                    queue=[dict(name="copy-demo.vma.zst", bytes=pend, uploading=True, attempts=0)] if pend else [], failure=y.get("breakdown", ""), failing_since=y.get("since"), seen_ones={h: int(time.time()) for h in y["hosts"]})
