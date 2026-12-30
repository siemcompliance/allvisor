"""A VM's screen: end to end against a fake Proxmox with TLS, and the ESXi path with its pinned certificate."""
import asyncio
import ssl
import threading
import time
from urllib.parse import parse_qs, urlsplit

import pytest
import websockets
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes

import test_config as tc
import test_config_pve as tp
import test_prepare as pr
from test_prepare import watcher  # noqa: F401


def des(password, challenge):
    k = bytes(int(f"{b:08b}"[::-1], 2) for b in password.encode()[:8].ljust(8, b"\0"))
    e = Cipher(TripleDES(k * 3), modes.ECB()).encryptor()
    return e.update(challenge) + e.finalize()


class Viewer:
    """The part of the screen server, on a port without TLS to which PXW passes the bytes."""
    password, ticket, asked_all, open_ones = "PVEVNC:1", "PVEVNC:1:signature+/=", [], 0

    def __init__(self, fake, name="demo-dns", requires=None):
        self.fake, self.name, self.requires, self.ready = fake, name, requires, threading.Event()
        threading.Thread(target=lambda: asyncio.run(self._runs()), daemon=True).start()
        assert self.ready.wait(5)

    async def _runs(self, **k):
        async with websockets.serve(self._serves, "127.0.0.1", 0, subprotocols=["binary"], compression=None, **k) as s:
            self.port = s.sockets[0].getsockname()[1]
            self.ready.set()
            await asyncio.Future()

    async def _serves(self, w):
        Viewer.asked_all.append((w.request.path, w.request.headers.get("Authorization"), str(dict(w.request.headers))))
        Viewer.open_ones += 1

        class WS:
            receive_bytes, send_bytes = w.recv, w.send
        try:
            await self.fake.serve(WS, self.name, self.requires and (lambda challenge, r: r == des(self.requires, challenge)))
        except websockets.ConnectionClosed:
            pass
        finally:
            Viewer.open_ones -= 1


class PXW(tp.PX):
    def do_GET(self):
        u = urlsplit(self.path)
        if not u.path.endswith("/vncwebsocket"):
            return self.everything()
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if self.headers.get("Authorization") != f"PVEAPIToken={tp.TOK}={tp.SEC}" or q.get("vncticket") != Viewer.ticket or q.get("port") != "5900":
            return self.reply(401, "", "permission denied - invalid PVEVNC ticket")
        import socket
        with socket.create_connection(("127.0.0.1", PXW.viewer_box.port)) as s:
            s.sendall((f"GET {self.path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in self.headers.items()) + "\r\n").encode())

            def lap():
                try:
                    while b := s.recv(65536):
                        self.connection.sendall(b)
                except OSError:
                    pass
            h = threading.Thread(target=lap, daemon=True)
            h.start()
            try:
                while b := self.rfile.read1(65536):
                    s.sendall(b)
            except OSError:
                pass
        self.close_connection = True


def jar(cli):
    return "; ".join(f"{k.name}={k.value}" for k in cli.c.cookies.jar)


def opens(panel, cli, ticket_id, source=None):
    return websockets.connect(f"wss{panel.url[5:]}/api/screen/{ticket_id}", ssl=panel.tls, origin=source or panel.url, subprotocols=["binary"], proxy=None,
                              additional_headers={"Cookie": jar(cli)} if cli else {}, max_size=None)


async def denied(panel, cli, ticket_id, code=(4403,), **k):
    try:
        async with opens(panel, cli, ticket_id, **k) as w:
            await asyncio.wait_for(w.recv(), 5)
    except websockets.InvalidStatus as e:
        assert e.response.status_code == 403
        return ""
    except websockets.ConnectionClosed as e:
        assert e.rcvd.code in code, e
        return e.rcvd.reason
    raise AssertionError("let it in")


async def goes_in(w, password):
    """A minimal VNC viewer: returns the screen name if the password is valid."""
    b = b""

    async def reads(n):
        nonlocal b
        while len(b) < n:
            b += await asyncio.wait_for(w.recv(), 5)
        r, b = b[:n], b[n:]
        return r
    assert await reads(12) == b"RFB 003.008\n"
    await w.send(b"RFB 003.008\n")
    types = await reads((await reads(1))[0])
    await w.send(types[:1])
    if types == b"\x02":
        await w.send(des(password, await reads(16)))
    if await reads(4) != b"\0\0\0\0":
        return None
    await w.send(b"\1")
    return (await reads(int.from_bytes((await reads(24))[-4:], "big"))).decode()


def test_proxmox(panel, admin, watcher, monkeypatch, tmp_path):   # noqa: F811
    monkeypatch.syspath_prepend(tc.__file__.rsplit("/", 2)[0])
    monkeypatch.setenv("ALLVISOR_DATA", str(tmp_path))
    from app.demo import screen, pve
    PXW.prepare(pve)
    PXW.viewer_box = Viewer(screen, requires="PVEVNC:1")
    before = pve._serve

    def serve(e, method, r, d):
        if r.endswith("/vncproxy"):
            assert method == "POST" and d == {"websocket": "1"}, d
            return dict(port="5900", ticket=Viewer.ticket, cert="x", upid="UPID:1", user=tp.TOK)
        return before(e, method, r, d)
    monkeypatch.setattr(pve, "_serve", serve)
    s = pr.serve_up(PXW, "127.0.0.1")
    x = dict(type="proxmox", address="127.0.0.1", port=s.server_address[1])
    x["fingerprint"] = admin("connections/identity", x)["fingerprint"]
    i = admin("connections", dict(x, name="px", user=tp.TOK, secret_value=tp.SEC))["id"]
    vms = {v["name"]: v for v in next(c for c in admin("connections") if c["id"] == i)["inventory"]["vms"]}
    path = next(v["path"] for v in vms.values() if v["state"] == "powered_on")
    admin(f"connections/{i}/console", dict(path=path), wait=502)       # the token only reads
    admin(f"connections/{i}/permissions", dict(root_password=pr.ROOT))
    asks = lambda **k: admin(f"connections/{i}/console", dict(path=path), **k)

    async def everything():
        p = asks()
        assert set(p) == {"ticket_id", "password", "web"} and tp.SEC not in str(p) and Viewer.ticket not in str(p)
        async with opens(panel, admin, p["ticket_id"]) as w:
            assert "demo-dns" in await goes_in(w, p["password"])
        await denied(panel, admin, p["ticket_id"])                               # the pass has already been used
        async with opens(panel, admin, asks()["ticket_id"]) as w:
            assert await goes_in(w, "other_one") is None                           # the password is checked by the server
        await denied(panel, admin, asks()["ticket_id"], source="https://other_one.example")
        await denied(panel, None, asks()["ticket_id"])
        await denied(panel, admin, "invented")
        # another person, with their own session, cannot use the pass
        other_one = panel.client()
        admin("users", dict(name="olga", password="horse-correct-9", role="operator"))
        other_one("enter", dict(name="olga", password="horse-correct-9"))
        await denied(panel, other_one, asks()["ticket_id"])
        # when signing out of the panel, the open screen closes
        other_one.enroll_totp()
        p = other_one(f"connections/{i}/console", dict(path=path))
        async with opens(panel, other_one, p["ticket_id"]) as w:
            assert await goes_in(w, p["password"])
            await asyncio.sleep(22)      # the session has been looked at again meanwhile
            await asyncio.wait_for(await w.ping(), 10)
            other_one("sign_out", {})
            with pytest.raises(websockets.ConnectionClosed):
                for _ in range(40):
                    await asyncio.wait_for(w.recv(), 30)
        # the server stops accepting the permission
        p = asks()
        monkeypatch.setattr(Viewer, "ticket", "other")
        assert "401" in await denied(panel, admin, p["ticket_id"], (4502,))
    asyncio.run(everything())
    assert all(a == f"PVEAPIToken={tp.TOK}={tp.SEC}" for _, a, _ in Viewer.asked_all)
    assert not any("Cookie" in h or "cookie" in h for *_, h in Viewer.asked_all)       # the panel's session does not leave it
    finish = time.time() + 5
    while Viewer.open_ones and time.time() < finish:
        time.sleep(.1)
    assert not Viewer.open_ones
    powered_off = next((v["path"] for v in vms.values() if v["state"] == "powered_off"), None)
    if powered_off:
        assert "powered_on" in admin(f"connections/{i}/console", dict(path=powered_off), wait=400)["error"]
    s.shutdown()
    pr.no_trace(panel, watcher)


def test_esxi(monkeypatch, tmp_path):
    """With the certificate ESXi shows over SSH it gets in; with another one, it is cut before sending the permission."""
    monkeypatch.syspath_prepend(tc.__file__.rsplit("/", 2)[0])
    monkeypatch.setenv("ALLVISOR_DATA", str(tmp_path))
    from app import console, db, esxi_vm
    from app.demo import screen
    db.init()
    v = Viewer(screen, "vm")
    s = pr.serve_up(tp.PX, "127.0.0.1")
    tls = s.socket.context
    s.shutdown()
    ready = threading.Event()

    async def usable():
        async with websockets.serve(v._serves, "127.0.0.1", 0, ssl=tls, subprotocols=["binary"], compression=None) as z:
            v.tls = z.sockets[0].getsockname()[1]
            ready.set()
            await asyncio.Future()
    threading.Thread(target=lambda: asyncio.run(usable()), daemon=True).start()
    assert ready.wait(5)
    good = ssl.get_server_certificate(("127.0.0.1", v.tls))
    other = open(_other_cert(tmp_path)).read()
    conn = dict(demo=0, type="esxi", address="127.0.0.1", user="root")
    n = len(Viewer.asked_all)
    for cert, valid in ((good, True), (other, False)):
        monkeypatch.setattr(esxi_vm, "ticket", lambda c, r: dict(id="7", ticket="52 a/b", port=v.tls, cert=cert))
        r = console.prepare(conn, None, "/vmfs/volumes/a/a.vmx", dict(user_id=1))
        assert r["web"] == "https://127.0.0.1/ui/#/console/7" and "52" not in r["password"]
        p = console._pass(r["ticket_id"])
        assert console._pass(r["ticket_id"]) is None      # only once
        assert "a%2Fb" in p["url"]

        async def trial():
            async with websockets.connect(p["url"], ssl=console._only_this(p["cert"]), subprotocols=["binary"], proxy=None) as w:
                return await goes_in(w, "")
        if valid:
            assert "vm" in asyncio.run(trial())
        else:
            with pytest.raises(ssl.SSLError) as e:
                asyncio.run(trial())
            assert "certificate" in console._reason(e.value)
    assert len(Viewer.asked_all) == n + 1


def _other_cert(d):
    import subprocess
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", d / "k", "-out", d / "c", "-days", "2", "-subj", "/CN=other"], check=True, capture_output=True)
    return d / "c"
