"""Inventory of an ESXi host, read-only and with the same Host class the migrator uses."""
import os
import re
import shutil
import subprocess

from . import demo, ssh
from .migrator import Failure, Host, vmx_disks, read_vmx


def _num(v, d=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return d


def _optional(f, default=None):
    """Data that enriches the view, but whose absence does not prevent reading the rest."""
    try:
        return f()
    except (Failure, LookupError, ValueError, TypeError):
        return default


def _field(text, name):
    m = re.search(rf"^\s*{name}:\s*(.+?)\s*$", text, re.M)
    return m[1] if m else ""


def inventory(conn):
    if conn["demo"]:
        return _read(conn, None)
    with ssh.agent(ssh.private_key()) as s:
        return _read(conn, s)


def _read(conn, sock):
    h = Host(ssh.target(conn), () if conn["demo"] else ssh.options(sock))
    if conn["demo"]:
        h.base[0] = str(demo.BIN / "ssh")
    try:
        cpu = h.csv("hardware cpu list")
        ds = [dict(name=f["VolumeName"], uuid=f.get("UUID", ""), type=f.get("Type", ""),
                   free_space=_num(f.get("Free")), total=_num(f.get("Size")))
              for f in h.csv("storage filesystem list") if f.get("VolumeName")
              and not re.match(r"(BOOTBANK|OSDATA)", f["VolumeName"])]
        networks = _optional(lambda: [dict(name=r["Name"], vlan=_num(r.get("VLAN ID", r.get("VLANID"))), switch=r.get("Virtual Switch", r.get("VirtualSwitch", "")))
                                   for r in h.csv("network vswitch standard portgroup list")], [])
        ram = _optional(lambda: _num(re.search(r"Physical Memory:\s*(\d+)", h.run("esxcli hardware memory get"))[1]) // 2**20, 0)
        plate = _optional(lambda: h.run("esxcli hardware platform get"), "")
        vms = []
        for v in h.vms():
            m = {}
            try:
                m = read_vmx(h.read(v["path"]))
            except Failure:
                pass  # inaccessible VM: shown all the same
            d = re.sub(r"^.*/", "", os.path.dirname(v["path"]))
            job = m.get("workingdir", "").rstrip("/")
            vms.append(dict(id=v["id"], name=v["name"], ds=v["ds"], folder=d,
                            state={"Powered on": "powered_on", "Powered off": "powered_off",
                                    "Suspended": "suspended"}[h.state(v["id"])],
                            ram_mb=_num(m.get("memsize"), 4 if m else 0), cpus=_num(m.get("numvcpus"), 1),
                            path=v["path"], networks=sorted({m[k] for k in m if re.fullmatch(r"ethernet\d+\.networkname", k)}),
                            disks=len(vmx_disks(m)), so=m.get("guestos", ""), separate_memory=job not in ("", ".")))
        return dict(version=h.run("vmware -v").strip(), machines=[dict(
            name=conn["name"], cpu=(cpu[0].get("Brand") or "").strip(), cores_per_socket=len(cpu), ram_mb=ram,
            vendor=_field(plate, "Vendor Name"), model=_field(plate, "Product Name"), serial=_field(plate, "Serial Number"),
            signature=[cpu[0].get(k) for k in ("Family", "Model", "Stepping")])], datastores=ds, networks=networks, vms=vms)
    except Failure as e:
        t = str(e)
        if "Permission denied" in t:
            t = f"{conn['address']} does not accept the panel's key. Press \"Prepare access\" to authorize it with the root password."
        elif "Host key verification" in t or "IDENTIFICATION HAS CHANGED" in t:
            t = (f"The identity of {conn['address']} has changed since you added it. "
                 "If you did not reinstall ESXi, someone may be impersonating it.")
        raise ssh.ConnectionFailure(t)
    finally:
        if not conn["demo"]:
            subprocess.run(h.base + ["-O", "exit", h.name], capture_output=True)
        shutil.rmtree(h._dir, ignore_errors=True)
