"""The screen of a VM in the browser.

The browser only talks to the panel. The panel opens the screen on the server with a single-use permission
and relays data both ways. Neither the Proxmox token nor the ESXi permission reach the browser.
"""
import asyncio
import json
import secrets
import ssl
import time
from urllib.parse import quote, urlencode

import websockets
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from . import auth, config, db, esxi_vm, platforms, pve_vm
from .auth import LEVEL
from .proxmox import _open
from .ssh import ConnectionFailure

router = APIRouter()
VALID = 25


def _only_this(cert_pem):
    """Accepts that certificate and no other."""
    x = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    x.check_hostname = False
    x.verify_flags = ssl.VERIFY_X509_PARTIAL_CHAIN
    x.load_verify_locations(cadata=cert_pem)
    return x


def _proxmox_cert(conn):
    k, h = _open(conn["address"], conn["port"], 10)
    try:
        if h != conn["fingerprint"]:
            raise ConnectionFailure("The Proxmox certificate has changed since you added it.")
        return ssl.DER_cert_to_PEM_cert(k.sock.getpeercert(True))
    finally:
        k.close()


def _host(d):
    return f"[{d}]" if ":" in d else d


def prepare(conn, token, path, s):
    platforms.not_yet(conn, "The screen of a VM")
    r = dict(user=s["user_id"])
    out_path = dict(password="", web="")
    if conn["demo"]:
        e = pve_vm.view(conn, token, path) if conn["type"] == "proxmox" else esxi_vm.view(conn, path)
        if e["state"] != "powered_on":
            raise esxi_vm.NotPossible("The VM is not powered on: there is no screen to see.")
        r["demo"] = e["name"]
    elif conn["type"] == "esxi":
        t = esxi_vm.ticket(conn, path)
        r.update(url=f"wss://{_host(conn['address'])}:{t['port']}/ticket/{quote(t['ticket'], safe='')}", cert=t["cert"], head={})
        out_path["web"] = f"https://{_host(conn['address'])}/ui/#/console/{t['id']}"
    else:
        cert = _proxmox_cert(conn)
        t = pve_vm.ticket(conn, token, path)
        r.update(url=f"wss://{_host(conn['address'])}:{conn['port']}/api2/json{t['path']}?" + urlencode(dict(port=t["port"], vncticket=t["ticket"])),
                 cert=cert, head={"Authorization": f"PVEAPIToken={conn['user']}={token}"})
        out_path["password"] = t["password"]
    k = secrets.token_urlsafe(24)
    with db.database(write=True) as c:      # the browser may reach another copy when it opens the screen
        db.leave(c, f"screen:{k}", json.dumps(r), VALID)
    return dict(out_path, ticket_id=k)


@router.websocket("/api/screen/{ticket_id}")
async def screen(ws: WebSocket, ticket_id: str):
    # Another website cannot open it: it requires the panel's origin, the session and a single-use pass of that same person
    s = await asyncio.to_thread(auth.read, ws) if ws.headers.get("origin", "-") == config.answers(ws.headers.get("host")) else None
    p = await asyncio.to_thread(_pass, ticket_id) if s else None
    if not s or s["stage"] != "complete" or LEVEL[s["role"]] < LEVEL["operator"] or not p or p["user"] != s["user_id"]:
        await ws.close(4403)
        return
    await ws.accept("binary" if "binary" in ws.scope.get("subprotocols", []) else None)
    try:
        if "demo" in p:
            from .demo import screen as fake
            await _until_exit(ws, fake.serve(ws, p["demo"]))
        else:
            async with websockets.connect(p["url"], ssl=_only_this(p["cert"]), additional_headers=p["head"], subprotocols=["binary"], max_size=None, compression=None, open_timeout=9, proxy=None, ping_interval=None) as other:
                await _until_exit(ws, _join(ws, other))
        await ws.close(1000)
    except (WebSocketDisconnect, websockets.ConnectionClosed, RuntimeError):
        pass
    except (OSError, websockets.WebSocketException, asyncio.TimeoutError) as e:
        try:
            await ws.close(4502, _reason(e))
        except RuntimeError:
            pass


def _pass(k):
    with db.database(write=True) as c:
        t = db.pick_up(c, f"screen:{k}")
    return t and json.loads(t)


def _reason(e):
    if isinstance(e, ssl.SSLError):
        return "The server's web certificate is not the expected one or has expired."
    if isinstance(e, websockets.InvalidStatus):
        return f"The server did not allow opening the screen (response {e.response.status_code})."
    return "The panel cannot reach the server's screen."


async def _until_exit(ws, task):
    """The screen also closes when the panel session ends or loses the permission."""
    async def live_session():
        while True:
            await asyncio.sleep(20)
            s = await asyncio.to_thread(_goes_on, ws)
            if not s:
                return
    ts = [asyncio.ensure_future(task), asyncio.ensure_future(live_session())]
    try:
        done_ones, _ = await asyncio.wait(ts, return_when=asyncio.FIRST_COMPLETED)
        for t in done_ones:
            t.result()
    finally:
        for t in ts:
            t.cancel()
        await asyncio.gather(*ts, return_exceptions=True)


class _Look:
    """An open screen that nobody touches does not count as activity: the session expires all the same."""
    def __init__(self, ws):
        self.cookies = ws.cookies
        self.headers = {} if time.time() - getattr(ws.state, "touched", 0) < 30 else {"x-panel-polling": "1"}


def _goes_on(ws):
    s = auth.read(_Look(ws))
    return s and s["stage"] == "complete" and LEVEL[s["role"]] >= LEVEL["operator"]


async def _join(ws, other):
    async def goes_up():
        while True:
            m = await ws.receive_bytes()
            if m[:1] in (b"\x04", b"\x05"):      # keyboard or mouse
                ws.state.touched = time.time()
            await other.send(m)

    async def goes_down():
        async for m in other:
            await ws.send_bytes(m if isinstance(m, bytes) else m.encode("latin-1"))
    ts = [asyncio.ensure_future(goes_up()), asyncio.ensure_future(goes_down())]
    try:
        done_ones, _ = await asyncio.wait(ts, return_when=asyncio.FIRST_COMPLETED)
        for t in done_ones:
            t.result()
    finally:
        for t in ts:
            t.cancel()
        await asyncio.gather(*ts, return_exceptions=True)
