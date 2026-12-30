"""Demo environment: the REAL migrator against fake ESXi hosts in a local folder.

There are no VMs behind it. Timings come from fixed waits in fake_esxi.py.
"""
import json
import os
import shlex
import shutil
import sys
from pathlib import Path

from .. import config
from ..ssh import ConnectionFailure
from . import machine

DIR = config.DATA_DIR / "demo"
BIN = DIR / "bin"
ESXI = {"esxi-demo-1": ("Intel Xeon Gold 6248 (simulated)", "6,85,7"),
        "esxi-demo-2": ("Intel Xeon Gold 6248 (simulated)", "6,85,7"),
        "esxi-demo-3": ("Intel Xeon E5-2680 v4 (simulated)", "6,79,1")}
VMS = [  # host, name, datastore, RAM MB, vCPU, OS, powered on, extra
    ("esxi-demo-1", "demo-web-01", "demo-shared", 4096, 2, "ubuntu-64", True, ""),
    ("esxi-demo-1", "demo-erp", "demo-local", 8192, 4, "windows2019srvnext-64", True, ""),
    ("esxi-demo-1", "demo-fails-on-resume", "demo-shared", 2048, 2, "debian12-64", True, 'demo.fails = "TRUE"\n'),
    ("esxi-demo-1", "demo-with-snapshot", "demo-local", 2048, 1, "debian12-64", True, 'demo.snapshot = "TRUE"\n'),
    ("esxi-demo-2", "demo-mail", "demo-shared", 6144, 4, "rhel9-64", True, ""),
    ("esxi-demo-2", "demo-testing", "demo-local", 2048, 2, "ubuntu-64", False, ""),
    ("esxi-demo-3", "demo-files", "demo-shared", 2048, 2, "debian11-64", True, ""),
]

FAILURES = {"": "", "fall": "Lost power", "isolated": "On, but without management network",
          "panel": "Only the panel lost sight of it", "ssh": "On, with SSH hung"}


def failure(h):
    f = DIR / h / "failure"
    return f.read_text() if f.exists() else ""


def _powered_off_all(h):
    f = DIR / h / "inventory.json"
    d = json.loads(f.read_text())
    for v in d["vms"].values():
        if v["state"] == "Powered on":
            v["state"] = "Powered off"
    f.write_text(json.dumps(d))


def set_failure(h, which, no_bmc=False):
    if h not in ESXI or which not in FAILURES:
        raise ValueError
    (DIR / h / "failure").write_text(which)      # first: a server that still answers with its VMs off would leave nothing to start elsewhere
    if which == "fall":
        _powered_off_all(h)
    (DIR / h / "no_bmc").write_text("1" if no_bmc else "")


def bmc(h):
    f = DIR / h / "no_bmc"
    if f.exists() and f.read_text():
        raise ConnectionFailure("The management controller does not respond (simulated).")
    return dict(state="Off" if failure(h) == "fall" else "On", series=[])


def bmc_power_off(h):
    bmc(h)
    set_failure(h, "fall")


def erase():
    shutil.rmtree(DIR, ignore_errors=True)


def create():
    erase()
    BIN.mkdir(parents=True)
    fake_esxi = Path(__file__).with_name("fake_esxi.py")
    for n in ("ssh", "vim-cmd", "esxcli", "vmware", "stat", "sha256sum", "readlink", "dd", "partedUtil", "vmkfstools"):
        f = BIN / n
        f.write_text(f"#!/bin/sh\nALLVISOR_DEMO={shlex.quote(str(DIR))} exec {shlex.quote(sys.executable)} "
                     f"-I -S {shlex.quote(str(fake_esxi))} {n} \"$@\"\n")
        os.chmod(f, 0o700)
    (DIR / "ds" / "uuid-common" / "iso").mkdir(parents=True)
    for n in ("demo-linux.iso", "demo-windows.iso"):
        (DIR / "ds" / "uuid-common" / "iso" / n).write_text("simulated")
    for h, (brand, signature) in ESXI.items():
        (DIR / "ds" / f"uuid-{h}").mkdir()
        v = DIR / h / "volumes"
        v.mkdir(parents=True)
        (v / "demo-shared").symlink_to(DIR / "ds" / "uuid-common")
        (v / "demo-local").symlink_to(DIR / "ds" / f"uuid-{h}")
        inv = {"n": 0, "brand": brand, "signature": signature, "vms": {}}
        for host, name, ds, ram, cpus, so, on, extra in VMS:
            if host != h:
                continue
            d = v / ds / name
            d.mkdir()
            (d / "disk.vmdk").write_text(f'# simulated descriptor\nRW {40 * 2**21} VMFS "disk-flat.vmdk"\n')
            with open(d / "disk-flat.vmdk", "wb") as f:
                f.truncate(48 * 2**20)
            (d / "vm.vmsd").write_text('snapshot0.uid = "1"\nsnapshot.current = "1"\n' if "snapshot" in extra else "")
            (d / "vm.vmx").write_text(
                f'displayName = "{name}"\nmemSize = "{ram}"\nnumvcpus = "{cpus}"\nguestOS = "{so}"\n'
                'scsi0:0.present = "TRUE"\nscsi0:0.fileName = "disk.vmdk"\n'
                f'ethernet0.present = "TRUE"\nethernet0.networkName = "VM Network"\ndemo.source = "{h}"\n{extra}')
            inv["n"] += 1
            inv["vms"][str(inv["n"])] = {"path": f"{ds}/{name}/vm.vmx",
                                         "state": "Powered on" if on else "Powered off"}
            if "snapshot" in extra:
                inv["vms"][str(inv["n"])].update(nsnap=1, current=1, base="disk.vmdk", snaps=[dict(id=1, name="before updating", desc="", when_text="12/20/2026 09:30:00", mem=False, parent=None)])
        (DIR / h / "inventory.json").write_text(json.dumps(inv))
    machine.create(str(DIR), ESXI)


def catch_up():
    """A demo created by an earlier version has no simulated network or disks: it is rebuilt."""
    if DIR.exists() and not (DIR / "ds" / "uuid-common" / "iso").exists():
        create()
