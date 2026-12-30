"""The screen of a fake VM: a minimal RFB (VNC) server that draws a terminal and echoes what is typed."""
import asyncio
import base64
import struct
import zlib

A, B, COL, FIL = 720, 400, 90, 25
# Font: DejaVu Sans Mono, 8x16, one bit per dot, from " " to "~"
_LETTER = zlib.decompress(base64.b64decode(
    "eNptVN2K2kAUNjG4YxEJEkooQeJsLryUFopdssPMJO6ai0L3whspRQ3kpjd5AIm4T7BP1ceynf8Z136Yn5Mz853v/Iy93i1CAfZQ9pzBcU8mH09Zdpmv1+oDQNV6OR5WCABh797eDkkz"
    "HA6UP0nTRfV9dXh0+C3dCAAZEICA2wv+xhGGqeKvUPIbXAu8XHEIxLHewLG8SSuO1YsfBADEjD7FUh8kpCIEJnqrjA+QslHhef4oTk/aJl4/6XuF9g8+fJpAevJ9ZXcYH/ueV+TKns7w"
    "r5qQ+6my2UqmwKpFhBBUk73myw+E1I8eza+lG/3GNgzeuG3HnpPrSfwM8PLubolNacoAuP2dfpk9V1X1nC6kQhBFEYRMkc6H6ROXzYdjpvM5UsJBjzo4c4rrnY2d/QUhZj/ffOI3zSfn"
    "IdR8SSBQ6pbScv2jXZcl1dkp6Hh1vdlsKsu337+8VKtVUWg+KPSafndMTNFZfcp/Px34xt+xHLUf7fEOOf2/KL2hkw+H9pMaQshqqkf4fD5vt9umabReGCUg+gq13tdyPnf5Tv0Ba9hi"
    "J/NLQgOVAE7TMIzZ8Ql8Z3oZVMHCefmn93/85W5w8zmBPqJPD6a6x4ZS2hwdP/uo6uczIOFHxp83tMMHOb8j3smr+rAKivUPPqfg/D8PlEOqZVfr9B+4ObVyvRwAub415Rjb8a8EjO3y"
    "K30svj1fKj8zAlqfPtL555TD7qc49835DMPuXXwRTdVP2E2W5c75FQOQZcZusjiOs8auh1kWsY6GCzWhfhCnuLP934mAI/tvbSdQ1GMkrJ3t6Lcn+fwHMQKW3w=="))
_DOTS = {n: b"".join(b"\xd0\xe0\xd8\x00" if n >> (7 - i) & 1 else b"\x16\x12\x10\x00" for i in range(8)) for n in range(256)}


def _draws(lines):
    r = []
    for t in (lines + [""] * FIL)[:FIL]:
        c = [ord(x) - 32 if 32 <= ord(x) < 127 else 0 for x in t.ljust(COL)[:COL]]
        r += [b"".join(_DOTS[_LETTER[k * 16 + y]] for k in c) for y in range(16)]
    return b"".join(r)


class _Reader:
    def __init__(self, read):
        self.read, self.b = read, b""

    async def __call__(self, n):
        while len(self.b) < n:
            self.b += await self.read()
        r, self.b = self.b[:n], self.b[n:]
        return r


async def serve(ws, name, password=None):
    """password: function that validates the reply to the VNC challenge (challenge, reply) -> bool. Without it no password is requested."""
    reads, sends = _Reader(ws.receive_bytes), ws.send_bytes
    await sends(b"RFB 003.008\n")
    await reads(12)
    await sends(b"\x01\x02" if password else b"\x01\x01")
    await reads(1)
    if password:
        challenge = bytes(range(16))
        await sends(challenge)
        if not password(challenge, await reads(16)):
            await sends(struct.pack(">II", 1, 5) + b"password")
            return
    await sends(b"\0\0\0\0")
    await reads(1)
    n = f"{name} (simulated)".encode()
    await sends(struct.pack(">HHBBBBHHHBBB3xI", A, B, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0, len(n)) + n)
    l, changes, asks = ["SIMULATED SCREEN: this machine does not exist.", "Type something and press Enter.", "", f"{name} login: "], True, asyncio.Event()

    async def draw():
        nonlocal changes
        while True:
            await asks.wait()
            if changes:
                changes = False
                asks.clear()
                await sends(struct.pack(">BxHHHHHi", 0, 1, 0, 0, A, B, 0) + _draws(l[-FIL:]))
            await asyncio.sleep(.04)
    t = asyncio.ensure_future(draw())
    try:
        while True:
            k = (await reads(1))[0]
            if k == 0:
                await reads(19)
            elif k == 2:
                await reads(1)
                await reads(4 * struct.unpack(">H", await reads(2))[0])
            elif k == 3:
                if (await reads(9))[0] == 0:
                    changes = True
                asks.set()
            elif k == 4:
                down, s = struct.unpack(">BxxI", await reads(7))
                if down:
                    if s == 0xFF0D:
                        l += ["(simulated: nothing runs here)", f"{name} login: "]
                    elif s == 0xFF08:
                        l[-1] = l[-1][:-1] if not l[-1].endswith("login: ") else l[-1]
                    elif 32 <= s < 127:
                        l[-1] += chr(s)
                    changes = True
            elif k == 5:
                await reads(5)
            elif k == 6:
                await reads(abs(struct.unpack(">3xi", await reads(7))[0]))
            else:
                return
    finally:
        t.cancel()
