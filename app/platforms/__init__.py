"""The platforms added after ESXi and Proxmox. One module each, all with the same shape.

ESXi and Proxmox came first and have their own files: every place that treats them on their own asks for them by name,
and the rest goes through here. A platform module has:

NAME, PORT              how it is called and where it listens
TRANSPORT               "tls" (certificate pinned by its fingerprint) or "ssh" (pinned host key and the panel's key)
NODES                   True if one connection shows several machines
OPS                     what can be done with its VMs, in the order of the panel
SNAPSHOT_MEMORY         "choice", "always" (when running), "vm" (a setting of the VM decides) or "never"
SNAPSHOT_DESCRIPTION    False if its snapshots only have a name
SECRET, LONGEST         what it gets in with, if it is not a password of up to 256 characters
guide(key)              what the person has to do on the server, for the form that adds it
inventory(conn, secret) the same shape as the other platforms. Each VM has a "uid": what identifies it wherever it is
read(conn, secret, path)           a VM, now
order(e, op, d)         -> (what is going to be done in a few words, order for perform, equivalent command)
perform(conn, secret, order, limit)  does it and returns when it has finished
remarks(e, op)          warnings of its own for an operation

The ones that also create and change VMs have what machines.py says, and the ones that
create networks what lans.py says. Moving VMs and their high availability, in places.py.
"""
import json
import re

from .. import copies, prepare, proxmox, ssh
from ..db import database, secret_value
from ..esxi_config import NotPossible, _p, _plan
from ..proxmox import NoAnswer
from ..ssh import ConnectionFailure
from . import hyperv, kubevirt, kvm, lans, machines, nutanix, ovirt, places, vcenter, xen

ALL = {"vcenter": vcenter, "hyperv": hyperv, "xen": xen, "kvm": kvm, "nutanix": nutanix, "ovirt": ovirt, "kubevirt": kubevirt}
OLD = {"esxi": "ESXi", "proxmox": "Proxmox VE"}
TYPES = (*OLD, *ALL)
POWER = {"vm_power_on", "vm_shutdown", "vm_reboot", "vm_power_off", "vm_reset", "vm_suspend"}


def of(type):
    """The module of that platform. None for ESXi and Proxmox."""
    return ALL.get(type)


def name(type):
    return OLD.get(type) or ALL[type].NAME


def uses_ssh(type):
    return type == "esxi" or type in ALL and ALL[type].TRANSPORT == "ssh"


def not_yet(conn, what):
    """The parts of the panel that only know ESXi and Proxmox."""
    if conn["type"] in ALL:
        raise NotPossible(f"{what} is not available on {name(conn['type'])} yet.")


def about(type):
    """What the browser has to know of a server's platform. ops: None if it can do everything."""
    m = ALL.get(type)
    return dict(platform=name(type), ops=list(m.OPS) if m else None, nodes=type == "proxmox" or bool(m and m.NODES), snapshot_memory=m.SNAPSHOT_MEMORY if m else "choice", snapshot_description=getattr(m, "SNAPSHOT_DESCRIPTION", True), credential=getattr(m, "SECRET", "password"), has_password=bool(m and m.TRANSPORT == "tls"), live=list(getattr(m, "LIVE", ())), vlan=getattr(m, "VLAN", type == "proxmox"))


def options(conn, secret, node):
    m = ALL[conn["type"]]
    if "vm_create" not in m.OPS:
        raise NotPossible(f"Creating VMs is not available on {m.NAME} yet.")
    return machines.options(m, conn, secret, node)


def networks(conn, secret):
    m = ALL.get(conn["type"])
    if not m or "net_create" not in m.OPS:
        raise NotPossible(f"The networks of {name(conn['type'])} are not here.")
    return lans.view(lans.options(m, conn, secret))


def _others(conn):
    """The other servers of the panel of the same platform, with what they are entered with."""
    with database() as c:
        return [(dict(x), secret_value(c, f"connection:{x['id']}")) for x in c.execute("SELECT * FROM connections WHERE type=? AND id<>? AND demo=? ORDER BY lower(name)", (conn["type"], conn["id"], conn["demo"]))]


def where(conn, secret, path):
    """Where a VM can be moved, and what happens to it if its server fails."""
    m = ALL.get(conn["type"])
    if not m or not set(places.OPS) & set(m.OPS):
        raise NotPossible(f"This is not here for {name(conn['type'])}.")
    return places.view(m, conn, secret, path, _others(conn))


def guides():
    k = ssh.public_key()
    return {t: dict(name=m.NAME, port=m.PORT, transport=m.TRANSPORT, **m.guide(k)) for t, m in ALL.items()}


# ---------- connecting ----------
def identity(type, address, port):
    """-> (fingerprint, host key or None)"""
    if uses_ssh(type):
        k = ssh.read_host_key(address, port, name(type))
        return ssh.fingerprint(k), k
    return proxmox.read_fingerprint(address, port), None


def credentials(type, d):
    """-> (user, password or None)"""
    m, u = ALL[type], str(d.get("user") or "").strip()
    if not re.fullmatch(m.USER, u):
        raise NotPossible(m.USER_HELP)
    if m.TRANSPORT == "ssh":
        return u, None
    s = d.get("secret_value")
    s = s.strip() if hasattr(m, "SECRET") and isinstance(s, str) else s
    if not isinstance(s, str) or not 0 < len(s) <= getattr(m, "LONGEST", 256) or any(ord(x) < 32 for x in s):
        raise NotPossible(f"Enter the {getattr(m, 'SECRET', 'password of that user')}.")
    return u, s


def check(conn, secret):
    """Before saving it: does it get in, and does it see its VMs?"""
    m = ALL[conn["type"]]
    if m.TRANSPORT == "ssh" and not prepare.accepts_key(conn)[0]:
        raise ConnectionFailure(f"{conn['address']} does not accept the panel's key for the user {conn['user']} yet. Run the command shown there and try again.")
    if m.TRANSPORT == "tls":
        m.inventory(conn, secret)


def _elsewhere(conn, uid):
    """The same VM, known by another server of the panel. A copy, a replica or a shared disk: two of them running at once ruin it."""
    if not uid:
        return
    for x, secret in _others(conn):
        v = next((v for v in json.loads(x["inventory"] or "{}").get("vms", []) if v.get("uid") == uid), None)
        if not v:
            continue
        try:
            state = ALL[x["type"]].read(x, secret, v["path"])["state"]
        except NotPossible:       # it is no longer there
            continue
        except ConnectionFailure as e:
            raise NotPossible(f"This same VM is also on {x['name']}, which does not respond, so it is not known whether it is running there. Running it twice would ruin its disks. If you are sure that it is not, remove {x['name']} from the panel first. ({e})")
        if state != "powered_off":
            raise NotPossible(f"This same VM is already in use on {x['name']}. Running it twice at once would ruin its disks. Shut it down there first.")


# ---------- a VM ----------
def view(conn, secret, path):
    m = ALL[conn["type"]]
    e = m.read(conn, secret, path)
    e["cd"] = {k: v for k, v in e["cd"].items() if not k.startswith("_")} if e.get("cd") else None
    for l in ("snapshots", "disks", "nics"):
        e[l] = [{k: v for k, v in x.items() if not k.startswith("_")} for x in e[l]]
    return dict(dict(type=conn["type"], kind="vm", node=None, cores_per_socket=1, ip=[], cd=None, question="", protected=False, locked="", template=False, pending=False, permissions=dict(vm=True)), **{k: v for k, v in e.items() if not k.startswith("_")})


CUT = "It is like {}: whatever is not saved to disk is lost."
STATES = {"vm_power_on": ("powered_off", "suspended"), "vm_shutdown": ("powered_on",), "vm_reboot": ("powered_on",), "vm_reset": ("powered_on",), "vm_suspend": ("powered_on",)}


def _snapshot(e, d):
    x = next((y for y in e["snapshots"] if y["id"] == str(d.get("snapshot"))), None)
    if not x:
        raise NotPossible("That snapshot no longer exists.")
    return x


def _configure(m, conn, secret, op, d):
    e = None if op == "vm_create" else m.read(conn, secret, str(d.get("path")))
    if e and e.get("locked"):
        raise NotPossible(f"The server has the VM locked ({e['locked']}). Wait for it to finish.")
    title, x, warnings, k, o = machines.plan(m, conn, secret, op, e, d)
    if op == "vm_delete" and hasattr(m, "deleting"):
        warnings += m.deleting(conn, secret, e)
    text, order, show = m.order(e, op, x, o)
    return dict(_plan(title, [_p(text, order, "", show)], warnings + list(m.remarks(e, op, x)), **k), no_undo=True, limit=6 * 3600 if op in ("disk_add", "disk_expand") else 3600)


def plan_op(conn, secret, op, d):
    m = ALL[conn["type"]]
    if op in machines.OPS:
        return _configure(m, conn, secret, op, d)
    if op in lans.OPS:
        title, x, warnings, k = lans.plan(m, conn, secret, op, d)
        text, order, show, more = m.network_order(op, x)
        return dict(_plan(title, [_p(text, dict(order, lan=op), "", show)], warnings + more, **k), no_undo=True, limit=900)
    if op in places.OPS:
        title, text, order, show, warnings, limit = places.plan(m, conn, secret, op, d, _others(conn))
        return dict(_plan(title, [_p(text, dict(order, place=op), "", show)], warnings), no_undo=True, limit=limit)
    e = m.read(conn, secret, str(d.get("path")))
    n, state, d = e["name"], e["state"], dict(d)
    if op in STATES and state not in STATES[op]:
        raise NotPossible("The VM is already powered on." if op == "vm_power_on" and state == "powered_on" else "The VM is not powered on." if state in ("powered_off", "suspended") else "The VM is changing state right now. Try again in a moment.")
    if op == "vm_power_off" and state == "powered_off":
        raise NotPossible("The VM is already powered off.")
    if op == "vm_power_on":
        _elsewhere(conn, e.get("uid"))
    warnings, k = [], {}
    if op == "vm_shutdown" and not e["tools"]:
        warnings.append("The system inside does not say that it is listening. If it does not react, the VM stays on.")
    if op == "vm_reboot":
        warnings.append("The system is asked to shut down and it starts again.")
    if op == "vm_power_off":
        warnings.append(CUT.format("pulling the plug") if state != "suspended" else "The memory it kept when it was suspended is thrown away: whatever was not saved to disk is lost.")
        k["erases"] = True
    if op == "vm_reset":
        warnings.append(CUT.format("pressing the reset button"))
        k["erases"] = True
    if op == "snap_create":
        d["name"], d["description"] = str(d.get("name") or "").strip(), str(d.get("description") or "").strip()
        if not re.fullmatch(m.SNAPSHOT_NAME, d["name"]):
            raise NotPossible(m.SNAPSHOT_HELP)
        if len(d["description"]) > 200 or any(ord(x) < 32 for x in d["description"]):
            raise NotPossible("The description has at most 200 characters, on one line.")
        if d["name"] in [s["name"] for s in e["snapshots"]]:
            raise NotPossible("There is already a snapshot with that name.")
        if d["description"] and not getattr(m, "SNAPSHOT_DESCRIPTION", True):
            warnings.append(f"The snapshots of {m.NAME} do not have a description: only the name is saved.")
        d["memory"] = state == "powered_on" and (m.SNAPSHOT_MEMORY == "always" or m.SNAPSHOT_MEMORY == "choice" and bool(d.get("memory")))
        warnings.append("It is not a backup: delete it when you no longer need it.")
    if op in ("snap_revert", "snap_delete"):
        d["snapshot"] = s = _snapshot(e, d)
        k["erases"] = True
        if op == "snap_revert":
            warnings.append("Everything done in the VM since that snapshot is lost. If you want to keep it, take another one first.")
            if state == "powered_on":
                warnings.append("The VM is running: it is cut off first, like pulling the plug.")
            if s["memory"]:       # it may come back running
                _elsewhere(conn, e.get("uid"))
            k["confirm"] = dict(text=n, asks=f"To confirm, type the name of the VM: {n}")
        else:
            warnings.append("The VM stays as it is: you only lose the option of going back to that moment.")
    title = {"vm_power_on": ("Resume" if state == "suspended" else "Power on") + f" {n}", "vm_shutdown": f"Shut down {n}", "vm_reboot": f"Restart {n}", "vm_power_off": f"Cut the power of {n}", "vm_reset": f"Reset {n}", "vm_suspend": f"Suspend {n}",
             "snap_create": f"Take a snapshot of {n}"}.get(op) or f"{'Revert' if op == 'snap_revert' else 'Delete a snapshot of'} {n}{' to the snapshot ' if op == 'snap_revert' else ': '}{d['snapshot']['name']}"
    text, order, show = m.order(e, op, d)
    return dict(_plan(title, [_p(text, order, "", show)], warnings + list(m.remarks(e, op, d)), **k), no_undo=True, limit=3600 * (12 if op == "snap_delete" else 6 if op == "snap_create" else 1) if op.startswith("snap") else 900)


def execute(conn, secret, steps, progress, limit=900):
    """-> (state, text)"""
    for i, p in enumerate(steps, 1):
        copies.start()
        try:
            m, o = ALL[conn["type"]], p["perform"]
            text = m.place_perform(conn, secret, o, limit, _others(conn)) if "place" in o else (m.network_perform if "lan" in o else m.perform)(conn, secret, o, limit)
        except NoAnswer as e:
            return "uncertain", str(e)
        except (ConnectionFailure, NotPossible) as e:
            return "failed", str(e)
        progress(i, text or "")
    return "done", ""
