"""The whole path with a real gateway: the panel uploads and creates it on a simulated Proxmox, and when "powered on" the same image boots in QEMU.

Needs Linux, root, QEMU with OVMF and GATEWAY_RCLONE with the path to rclone, which acts as the S3.
"""
import fcntl
import json
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time

import pytest

import test_config as tc
import test_config_pve as tv
import test_gateway as ts
import test_prepare as tp
from test_prepare import watcher  # noqa: F401

RCLONE = os.environ.get("GATEWAY_RCLONE", "")
pytestmark = pytest.mark.skipif(not os.path.exists(RCLONE), reason="no gateway lab")
IP, OVMF = "192.0.2.60", "/usr/share/OVMF/OVMF_"


def address(ip):
    """Puts the gateway's IP on this computer, or removes it."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for order, value in ((0x8916, ip), (0x891C, "255.255.255.255"))[:1 if ip == "0.0.0.0" else 2]:     # SIOCSIFADDR, SIOCSIFNETMASK
            try:
                fcntl.ioctl(s, order, struct.pack("16sHH4s8x", b"lo:9", socket.AF_INET, 0, socket.inet_aton(value)))
            except OSError:
                assert ip == "0.0.0.0"


class Relay(socketserver.BaseRequestHandler):
    """From the gateway's IP to the port QEMU publishes: its network does not accept a caller with the same IP."""
    daemon_threads = True

    def handle(self):
        try:
            with socket.create_connection(("127.0.0.1", 9078), 5) as o:
                o.settimeout(None)

                def passes(a, b):
                    try:
                        while x := a.recv(65536):
                            b.sendall(x)
                        b.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                h = threading.Thread(target=passes, args=(o, self.request), daemon=True)
                h.start()
                passes(self.request, o)
                h.join()
        except OSError:
            pass


@pytest.fixture
def lab():
    d = tempfile.mkdtemp(prefix="gwm-", dir="/tmp")
    os.makedirs(d + "/s3/backups")
    s3 = subprocess.Popen([RCLONE, "serve", "s3", "--auth-key", f"AKIADEMO,{ts.PASSWORD}", "--addr", "127.0.0.1:9077", d + "/s3"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    vm = {}

    def boots(iso):
        if "step" not in vm:
            address(IP)
            vm["step"] = socketserver.ThreadingTCPServer((IP, 8443), Relay)
            threading.Thread(target=vm["step"].serve_forever, daemon=True).start()
        open(d + "/a.iso", "wb").write(iso)
        shutil.copy(OVMF + "VARS_4M.fd", d + "/vars")
        if not os.path.exists(d + "/disk"):
            open(d + "/disk", "wb").truncate(8 * 2**30)
        vm["p"] = subprocess.Popen(["qemu-system-x86_64", "-machine", "q35", "-m", "1024", "-smp", "2", "-display", "none", "-monitor", "none", "-no-reboot", "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF}CODE_4M.fd", "-drive", f"if=pflash,format=raw,file={d}/vars",
                                    "-cdrom", d + "/a.iso", "-drive", f"if=none,id=d,format=raw,file={d}/disk", "-device", "virtio-scsi-pci,id=s0", "-device", "scsi-hd,bus=s0.0,drive=d", "-device", "virtio-net-pci,netdev=n",
                                    "-netdev", f"user,id=n,net=192.0.2.0/24,host=192.0.2.1,dns=192.0.2.3,hostfwd=tcp:127.0.0.1:9078-{IP}:8443"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    vm["boots"], vm["d"] = boots, d
    yield vm
    for p in (vm.get("p"), s3):
        if p and p.poll() is None:
            p.kill()
            p.wait()
    if "step" in vm:
        vm["step"].shutdown()
        vm["step"].server_close()
    address("0.0.0.0")
    shutil.rmtree(d, ignore_errors=True)


def test_whole_path(panel, admin, lab, watcher, monkeypatch, tmp_path):     # noqa: F811
    monkeypatch.syspath_prepend(tc.__file__.rsplit("/", 2)[0])
    monkeypatch.setenv("ALLVISOR_DATA", str(tmp_path))
    from app.demo import pve
    tv.PX.prepare(pve)
    normal = pve._serve

    def with_vm(e, method, path, d):     # the simulated VM follows the QEMU one, and the other way round
        p = lab.get("p")
        for v in e["vm"].values():
            if v["config"].get("name") == "s3-real" and v["status"] == "running" and p and p.poll() is not None:
                v["status"] = "stopped"
        if method == "POST" and path == "/storage":     # Proxmox checks whether the NFS answers before adding it
            assert d["server"] == IP and p.poll() is None
            pve.DIR.mkdir(parents=True, exist_ok=True)
            json.dump({IP: dict(hosts=["10.0.10.21"])}, open(pve.DIR / "gateways.json", "w"))
        r = normal(e, method, path, d)
        if method == "POST" and path.endswith("/status/start"):
            lab["boots"](tv.PX.isos["s3-real.iso"])
        return r
    monkeypatch.setattr(pve, "_serve", with_vm)
    s = tp.serve_up(tv.PX, "127.0.0.1")
    x = dict(type="proxmox", address="127.0.0.1", port=s.server_address[1])
    x["fingerprint"] = admin("connections/identity", x)["fingerprint"]
    i = admin("connections", dict(x, name="px", user=tv.TOK, secret_value=tv.SEC))["id"]
    admin(f"connections/{i}/permissions", dict(root_user="root@pam", root_password=tp.ROOT))
    sto = admin(f"gateways/options?connection={i}")["storages"][0]["name"]
    d = dict(ts.B, address="http://192.0.2.1:9077", prefix="", connection=i, name="s3-real", node="pve-demo", storage_name=sto, network="vmbr0", ip=IP + "/24", gateway_ip="192.0.2.1", dns="", disk_gb=8, hosts=[i])
    n = admin("gateways", dict(d, password="other_one-password-bad_one"))["id"]
    p = ts.finish(admin, n, "incomplete", 240)
    assert "secret key does not match" in p["output"] and tv.PX.checksums
    assert not any(ts.PASSWORD.encode() in b or b"AKIADEMO" in b for b in tv.PX.isos.values())
    admin(f"gateways/{n}/bucket", d)
    p = ts.finish(admin, n, "ready", 90)
    assert "http" in p["output"] and p["hosts"][0]["ok"]
    p = ts.until(lambda: (q := admin(f"gateways/{n}"))["last"] and q["last"].get("published") and q, 60)
    assert p["last"]["pending_count"] == 0 and p["last"]["hosts"] == p["hosts"][0]["ips"] and not p["warnings"]
    ha = next(a for a in tc.cfg(admin, i)["storages"] if a["name"] == "s3-real")
    assert ha["type"] == "nfs" and "images" not in ha["content"]
    # another image, the same disk: it is still the same gateway
    pid, before = lab["p"].pid, tv.PX.isos["s3-real.iso"]
    admin(f"gateways/{n}/image", {})
    ts.finish(admin, n, "ready", 240)
    assert lab["p"].pid != pid and tv.PX.isos["s3-real.iso"] != before
    admin(f"gateways/{n}/remove", dict(confirmation="s3-real"))
    ts.until(lambda: not admin("gateways"), 120)
    assert lab["p"].poll() is not None and not any(v["config"].get("name") == "s3-real" for v in tv.PX.e["vm"].values()) and "local:iso/s3-real.iso" not in tv.PX.e.get("isos", {})
    s.shutdown()
    everything = b"".join(open(os.path.join(a, f), "rb").read() for a, _, fs in os.walk(panel.data) for f in fs if not f.endswith(".sock"))
    assert ts.PASSWORD.encode() not in everything and b"other_one-password-bad_one" not in everything
    time.sleep(.1)
