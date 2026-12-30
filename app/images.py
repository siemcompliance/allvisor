"""Official Linux images, ready to start: where they are, downloading them with their checksum verified, and turning them into a VMware disk.

Nothing is accepted without the checksum its maker publishes, read over HTTPS from the maker's own site.
"""
import hashlib
import os
import re
import secrets
import shutil
import ssl
import struct
import time
import urllib.error
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor

import truststore

from . import config
from .db import database, save_setting, setting
from .esxi_config import NotPossible

DIR = config.DATA_DIR / "images"
FRESH = 3600      # seconds the published checksum is taken as current
MAX = 6 * 2**30


def _u(code, version):
    return dict(name=f"Ubuntu {version} LTS", url=f"https://cloud-images.ubuntu.com/releases/{code}/release/", file=f"ubuntu-{version}-server-cloudimg-amd64.img", sums="SHA256SUMS", esxi="ubuntu-64", group="sudo", agent=("open-vm-tools",))


def _d(code, version):
    return dict(name=f"Debian {version}", url=f"https://cloud.debian.org/images/cloud/{code}/latest/", file=f"debian-{version}-generic-amd64.qcow2", sums="SHA512SUMS", esxi="debian11-64", group="sudo", agent=())


def _r(version):
    f = f"Rocky-{version}-GenericCloud.latest.x86_64.qcow2"
    return dict(name=f"Rocky Linux {version}", url=f"https://dl.rockylinux.org/pub/rocky/{version}/images/x86_64/", file=f, sums=f + ".CHECKSUM", esxi="rhel9-64", group="wheel", agent=("qemu-guest-agent",))


def _a(version):
    return dict(name=f"AlmaLinux {version}", url=f"https://repo.almalinux.org/almalinux/{version}/cloud/x86_64/images/", file=f"AlmaLinux-{version}-GenericCloud-latest.x86_64.qcow2", sums="CHECKSUM", esxi="rhel9-64", group="wheel", agent=("qemu-guest-agent",))


def _c(version):
    f = f"CentOS-Stream-GenericCloud-{version}-latest.x86_64.qcow2"
    return dict(name=f"CentOS Stream {version}", url=f"https://cloud.centos.org/centos/{version}-stream/x86_64/images/", file=f, sums=f + ".SHA256SUM", esxi="rhel9-64", group="wheel", agent=("qemu-guest-agent",))


def _f(version, build):
    return dict(name=f"Fedora {version}", url=f"https://dl.fedoraproject.org/pub/fedora/linux/releases/{version}/Cloud/x86_64/images/", file=f"Fedora-Cloud-Base-Generic-{version}-{build}.x86_64.qcow2", sums=f"Fedora-Cloud-{version}-{build}-x86_64-CHECKSUM", esxi="other5xlinux-64", group="wheel", agent=())


def _s(version):
    f = f"Leap-{version}-Minimal-VM.x86_64-Cloud.qcow2"
    return dict(name=f"openSUSE Leap {version}", url=f"https://download.opensuse.org/distribution/leap/{version}/appliances/", file=f, sums=f + ".sha256", esxi="other5xlinux-64", group="wheel", agent=())


# agent: the tools of the hypervisor that the image already brings
CATALOG = {"ubuntu-26.04": _u("resolute", "26.04"), "ubuntu-24.04": _u("noble", "24.04"), "ubuntu-22.04": _u("jammy", "22.04"), "debian-13": _d("trixie", "13"), "debian-12": _d("bookworm", "12"),
           "rocky-10": _r("10"), "rocky-9": _r("9"), "almalinux-10": _a("10"), "almalinux-9": _a("9"),
           "centos-10": _c("10"), "centos-9": _c("9"), "fedora-45": _f("45", "1.4"), "opensuse-16.1": _s("16.1")}


def one(i):
    if i not in CATALOG:
        raise NotPossible("Choose a system from the list: " + ", ".join(CATALOG) + ".")
    return dict(CATALOG[i], id=i)


def _get(url, timeout=30):
    r = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": config.APP_NAME}), timeout=timeout,
                               context=truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT))      # the authorities of the system: Python for macOS comes without any
    if not r.geturl().startswith("https://"):
        r.close()
        raise NotPossible(f"{url} leads to an address without encryption. Nothing was downloaded.")
    return r


def find_sum(text, file):
    """Both ways in which they are published: "sum *file" and "SHA256 (file) = sum"."""
    f = re.escape(file)
    m = re.search(rf"^([0-9a-fA-F]{{64}}|[0-9a-fA-F]{{128}})\s+[* ]?(?:\./)?{f}\s*$", text, re.M) or re.search(rf"^SHA(?:256|512) \({f}\) = ([0-9a-fA-F]{{64}}|[0-9a-fA-F]{{128}})\s*$", text, re.M)
    return m and m[1].lower()


def published(x):
    """The checksum its maker publishes now. Kept for a while, the same for every copy of the panel."""
    k = f"image:{x['id']}"
    with database() as c:
        v = setting(c, k)
    if v and v["file"] == x["file"] and 0 <= time.time() - v["at"] < FRESH:
        return v["sum"]
    try:
        with _get(x["url"] + x["sums"]) as r:
            s = find_sum(r.read(2**20).decode("utf-8", "replace"), x["file"])
    except (OSError, urllib.error.URLError) as e:
        if v and have(dict(x, file=v["file"]), v["sum"]):      # without internet, the one that is already here still serves
            return v["sum"]
        raise NotPossible(f"The computer of the panel cannot reach {x['url'].split('/')[2]}, where {x['name']} is published: {getattr(e, 'reason', e)}")
    if not s:
        raise NotPossible(f"{x['name']}: its maker's checksum list does not mention {x['file']}. Nothing is downloaded without being able to check it.")
    with database(write=True) as c:
        save_setting(c, k, dict(file=x["file"], sum=s, at=time.time()))
    return s


def path_of(x, s):
    return DIR / f"{x['id']}-{s[:24]}.qcow2"


def have(x, s):
    return path_of(x, s).exists()


def download(x, s, say=lambda t: None):
    """-> the file, whole and checked. What does not match is deleted."""
    f = path_of(x, s)
    DIR.mkdir(exist_ok=True, mode=0o700)
    if f.exists():
        say("Checking the image that was already here")
        if _digest(f, s) == s:
            return f
        f.unlink()
    t, h, n = f.with_name(f"{f.name}.{secrets.token_hex(4)}.part"), hashlib.sha256() if len(s) == 64 else hashlib.sha512(), 0
    for old in DIR.glob("*.part"):       # of a panel that was closed halfway
        if time.time() - old.stat().st_mtime > 3600:
            old.unlink(missing_ok=True)
    try:
        with _get(x["url"] + x["file"], 60) as r, open(t, "wb") as o:
            total = int(r.headers.get("Content-Length") or 0)
            if total > MAX or shutil.disk_usage(DIR).free < total + 2**30:
                raise NotPossible(f"There is no room in {DIR} for the image, {total / 2**30:.1f} GB.")
            while b := r.read(2**20):
                n += len(b)
                if n > MAX:
                    raise NotPossible("The image is larger than expected. It was not used.")
                h.update(b)
                o.write(b)
                say(f"Downloading {x['name']}: {n * 100 // total} %" if total else f"Downloading {x['name']}: {n >> 20} MB")
        if h.hexdigest() != s:
            raise NotPossible(f"What was downloaded does not match the checksum published by the maker of {x['name']}. It was deleted. If the maker has just published a new one, try again in an hour.")
        os.replace(t, f)
    except (OSError, urllib.error.URLError) as e:
        raise NotPossible(f"The download of {x['name']} was cut: {getattr(e, 'reason', e)}")
    finally:
        t.unlink(missing_ok=True)
    for old in DIR.glob(f"{x['id']}-*.qcow2"):      # the previous build of the same system
        if old != f and time.time() - old.stat().st_mtime > 6 * 3600:
            old.unlink(missing_ok=True)
    return f


def _digest(f, s):
    h = hashlib.sha256() if len(s) == 64 else hashlib.sha512()
    with open(f, "rb") as o:
        while b := o.read(2**22):
            h.update(b)
    return h.hexdigest()


# ---------- the disk inside ----------
class Qcow2:
    """Just what is needed to read an image from beginning to end."""
    def __init__(self, f):
        self.f = f
        b = f.read(112)
        magic, version, backing, _, bits, self.size, crypt, l1n, l1 = struct.unpack(">4sIQIIQIIQ", b[:48])
        extra = struct.unpack(">Q", b[72:80])[0] if version == 3 else 0
        if magic != b"QFI\xfb" or version not in (2, 3) or backing or crypt or not 9 <= bits <= 21 or l1n > 2**20 or extra & ~0b1001 or extra & 8 and b[104]:
            raise NotPossible("The image has a format this version of the panel cannot turn into a VMware disk.")
        self.bits, self.cluster = bits, 1 << bits
        f.seek(l1)
        self.l1 = struct.unpack(f">{l1n}Q", f.read(8 * l1n))

    def pieces(self):
        """(position, function that gives its bytes) of each piece that is not empty."""
        n, high = self.cluster // 8, 62 - (self.bits - 8)
        for i, a in enumerate(self.l1):
            a &= 0x00FFFFFFFFFFFE00
            if not a:
                continue
            self.f.seek(a)
            for j, e in enumerate(struct.unpack(f">{n}Q", self.f.read(self.cluster))):
                at = (i * n + j) * self.cluster
                if at >= self.size:
                    return
                if e >> 62 & 1:
                    o = e & (1 << high) - 1
                    self.f.seek(o)
                    raw = self.f.read(((e >> high & (1 << self.bits - 8) - 1) + 1) * 512 - (o & 511))
                    yield at, lambda raw=raw: zlib.decompressobj(-15).decompress(raw, self.cluster)
                elif e & 0x00FFFFFFFFFFFE00 and not e & 1:
                    self.f.seek(e & 0x00FFFFFFFFFFFE00)
                    raw = self.f.read(self.cluster)
                    yield at, lambda raw=raw: raw


GRAIN = 65536


def to_vmdk(source, target, say=lambda t: None):
    """qcow2 -> compressed VMDK (streamOptimized), the kind that travels inside an OVA and that vmkfstools turns into a disk of the datastore. -> bytes inside"""
    with open(source, "rb") as i, open(target, "wb") as o:
        q = Qcow2(i)
        if q.cluster < GRAIN:
            raise NotPossible("The image has a format this version of the panel cannot turn into a VMware disk.")
        size = -(-q.size // GRAIN) * GRAIN
        sectors, per = size // 512, 512
        desc = "\n".join(["# Disk DescriptorFile", "version=1", f"CID={secrets.randbelow(2**32 - 2):08x}", "parentCID=ffffffff", 'createType="streamOptimized"', "", "# Extent description", f'RW {sectors} SPARSE "{target.name}"', "",
                          "# The Disk Data Base", "#DDB", "", 'ddb.virtualHWVersion = "13"', f'ddb.geometry.cylinders = "{min(sectors // (255 * 63), 65535)}"', 'ddb.geometry.heads = "255"', 'ddb.geometry.sectors = "63"', 'ddb.adapterType = "lsilogic"', ""]).encode()

        def head(gd):
            return struct.pack("<4sIIQQQQIQQQB4sH", b"KDMV", 3, 0x30001, sectors, 128, 1, 20, per, 0, gd, 128, 0, b"\n \r\n", 1).ljust(512, b"\0")
        o.write((head(2**64 - 1) + desc.ljust(20 * 512, b"\0")).ljust(128 * 512, b"\0"))
        tables, table, cur = {}, None, None

        def marker(n, kind):
            o.write(struct.pack("<QII", n, 0, kind).ljust(512, b"\0"))

        def close():
            if table is not None:
                marker(4, 1)
                tables[cur] = o.tell() // 512
                o.write(struct.pack(f"<{per}I", *table))

        def squeeze(p):
            at, f = p
            b, r = f(), []
            for k in range(0, min(len(b), size - at), GRAIN):
                g = b[k:k + GRAIN].ljust(GRAIN, b"\0")
                if g.strip(b"\0"):
                    r.append(((at + k) // GRAIN, zlib.compress(g, 1)))
            return r
        with ThreadPoolExecutor(min(8, os.cpu_count() or 2)) as pool:
            batch, source_ = [], q.pieces()
            while True:
                batch = [p for _, p in zip(range(256), source_)]
                if not batch:
                    break
                for l in pool.map(squeeze, batch):
                    for g, z in l:
                        if g // per != cur:
                            close()
                            table, cur = [0] * per, g // per
                        table[g % per] = o.tell() // 512
                        b = struct.pack("<QI", g * 128, len(z)) + z
                        o.write(b + bytes(-len(b) % 512))
                say(f"Preparing the disk: {batch[-1][0] * 100 // size} %")
        close()
        n = -(-sectors // (128 * per))
        gd = struct.pack(f"<{n}I", *(tables.get(k, 0) for k in range(n)))
        gd += bytes(-len(gd) % 512)
        marker(len(gd) // 512, 2)
        at = o.tell() // 512
        o.write(gd)
        marker(1, 3)
        o.write(head(at))
        marker(0, 0)
    return size
