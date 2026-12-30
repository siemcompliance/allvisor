"""Really powering a server off through its management controller (iDRAC, iLO, XCC, Supermicro) with Redfish."""
import base64
import http.client
import json
import time

from .proxmox import _open
from .ssh import ConnectionFailure


def _ask(b, method, path, body=None):
    """b: address, port, user, password, fingerprint. The password only goes out if the certificate is the confirmed one."""
    for _ in range(3):
        k, h = _open(b["address"], b["port"])
        try:
            if h != b["fingerprint"]:
                raise ConnectionFailure("The controller's certificate is not the one you confirmed. The password was not sent.")
            k.request(method, path, json.dumps(body) if body is not None else None, {
                "Authorization": "Basic " + base64.b64encode(f"{b['user']}:{b['password']}".encode()).decode(),
                "Accept": "application/json", "OData-Version": "4.0",
                **({"Content-Type": "application/json"} if body is not None else {})})
            r = k.getresponse()
            t = r.read()
        except (OSError, http.client.HTTPException) as e:
            raise ConnectionFailure(f"The controller did not answer properly: {e}")
        finally:
            k.close()
        if r.status in (301, 302, 307, 308) and (r.getheader("Location") or "").startswith("/redfish/"):
            path = r.getheader("Location")
            continue
        if r.status in (401, 403):
            raise ConnectionFailure("The controller rejected the user or the password, or the user lacks permission.")
        if r.status >= 300:
            raise ConnectionFailure(f"The controller answered {r.status} to {method} {path}.")
        try:
            return json.loads(t) if t.strip() else {}
        except ValueError:
            raise ConnectionFailure("The controller gave a reply that is not Redfish.")
    raise ConnectionFailure("The controller redirects endlessly.")


def system(b):
    """Data of the machine this controller governs. Read-only."""
    if not b.get("system"):
        m = _ask(b, "GET", "/redfish/v1/Systems").get("Members") or []
        if len(m) != 1:
            raise ConnectionFailure(f"The controller governs {len(m)} machines; one that governs only this one is needed.")
        b = dict(b, system=m[0]["@odata.id"])
    s = _ask(b, "GET", b["system"])
    return dict(system=b["system"], state=s.get("PowerState"), model=" ".join(filter(None, (s.get("Manufacturer"), s.get("Model")))),
                series=[str(s[k]).strip() for k in ("SerialNumber", "SKU") if s.get(k)],
                target=((s.get("Actions") or {}).get("#ComputerSystem.Reset") or {}).get("target"))


def power_off(b, wait=90, before=lambda: None):
    """Cuts the power and checks twice that it is off. If that is not certain, it fails."""
    s = system(b)
    if s["state"] != "Off":
        if not s["target"]:
            raise ConnectionFailure("The controller does not offer power-off through Redfish.")
        before()
        _ask(b, "POST", s["target"], {"ResetType": "ForceOff"})
    finish, in_a_row = time.time() + wait, 0
    while time.time() < finish:
        in_a_row = in_a_row + 1 if system(b)["state"] == "Off" else 0
        if in_a_row == 2:
            return
        time.sleep(3)
    raise ConnectionFailure("The controller accepted the command, but does not confirm that the server is off.")
