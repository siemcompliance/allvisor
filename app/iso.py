"""Small CD images (ISO 9660 with Joliet names), to hand a new VM its configuration. Only files in the root folder."""
import struct
import time

S = 2048


def _both(n, size=4):
    f = "I" if size == 4 else "H"
    return struct.pack("<" + f, n) + struct.pack(">" + f, n)


def _pad(b):
    return b + bytes(-len(b) % S)


def _record(name, where, size, folder=False):
    t = time.gmtime()
    b = bytes([0, 0]) + _both(where) + _both(size) + bytes([t.tm_year - 1900, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, 0, 2 if folder else 0, 0, 0]) + _both(1, 2) + bytes([len(name)]) + name
    b += bytes(len(b) % 2)
    return bytes([len(b)]) + b[1:]


def _folder(names, places, here):
    r = _record(b"\0", here, S, True) + _record(b"\1", here, S, True) + b"".join(_record(n, w, s) for n, (w, s) in sorted(zip(names, places)))
    if len(r) > S:
        raise ValueError("too many files")
    return _pad(r)


def _volume(kind, label, total, table, root, joliet):
    text = (lambda s, n: (s.encode("utf-16-be") + b"\0 " * n)[:n]) if joliet else (lambda s, n: s.encode("ascii")[:n].ljust(n))
    never = b"0" * 16 + b"\0"
    now = time.strftime("%Y%m%d%H%M%S00", time.gmtime()).encode() + b"\0"
    b = bytes([kind]) + b"CD001\1\0" + text("", 32) + text(label, 32) + bytes(8) + _both(total) + (b"%/E" if joliet else b"").ljust(32, b"\0") + _both(1, 2) + _both(1, 2) + _both(S, 2) + _both(10)
    b += struct.pack("<II", table, 0) + struct.pack(">II", table + 1, 0) + _record(b"\0", root, S, True)
    return _pad(b + text("", 128) * 4 + text("", 37)[:37] * 3 + now + now + never + never + b"\1\0")


def build(label, files):
    """files: {name: bytes}. The plain names are for systems that do not read Joliet: the first 8 letters and the extension."""
    data, places, where = b"", [], 25
    for c in files.values():
        places.append((where, len(c)))
        data += _pad(c)
        where += (len(c) + S - 1) // S
    plain = []
    for n in files:
        a, _, e = n.upper().partition(".")
        plain.append(f"{a[:30 - len(e)]}.{e};1".encode())
    long = [n.encode("utf-16-be") for n in files]
    table = lambda o, root: _pad(b"\1\0" + struct.pack(o + "IH", root, 1) + b"\0\0")
    return (bytes(16 * S) + _volume(1, label.upper(), where, 19, 23, False) + _volume(2, label, where, 21, 24, True) + _pad(b"\xffCD001\1")
            + table("<", 23) + table(">", 23) + table("<", 24) + table(">", 24) + _folder(plain, places, 23) + _folder(long, places, 24) + data)
