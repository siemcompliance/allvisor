"""Moving a VM to another machine while it runs, and saying what happens to it if its machine fails, on the platforms of this folder.

It is always the platform that moves the VM and that starts it again: only it can guarantee that the VM never runs twice.
The panel asks for it, follows it to the end, and when it does not know how it ended it says so and touches nothing.

A module that can move VMs has "vm_migrate" in its OPS, and:

MOVES                                     the states of a VM in which it can be moved
moves(conn, secret, e, others)            -> dict(hosts [id, name, why (it cannot go there, or ""), storages (None if its disks are already seen from there; if not, where they can be copied to: id, name, free_space)], ways [(id, label)], note)
move_order(conn, e, to, storage, way)     -> (text, order, equivalent command, warnings)

One that can change what happens if its machine fails has "vm_ha", and:

ha(conn, secret, e)                       -> dict(value, choices [(id, label)], on (whether it is working there), note)
ha_order(e, value, h)                     -> (text, order, equivalent command, warnings)

And both, place_perform(conn, secret, order, limit, others). others: the other servers of the panel of the same platform, [(connection, secret)].
"""
from ..esxi_config import NotPossible

OPS = ("vm_migrate", "vm_ha")


def _movable(m, e):
    if e.get("locked"):
        return f"The server is doing something else with this VM ({e['locked']}). Wait for it to finish."
    if e["state"] not in m.MOVES:
        return "It can only be moved while it is running. Power it on first." if e["state"] != "unknown" else "The VM is changing state right now. Try again in a moment."
    return ""


def view(m, conn, secret, path, others):
    """What the person can choose."""
    e, r = m.read(conn, secret, path), dict(move=None, ha=None)
    if "vm_migrate" in m.OPS:
        why = _movable(m, e)
        try:
            o = {} if why else m.moves(conn, secret, e, others)
        except NotPossible as x:
            why, o = str(x), {}
        r["move"] = dict(why=why, node=e.get("node"), note=o.get("note", ""), ways=[list(w) for w in o.get("ways", [])], hosts=[{k: v for k, v in h.items() if not k.startswith("_")} | dict(storages=None if h["storages"] is None else [{k: s[k] for k in ("id", "name", "free_space")} for s in h["storages"]]) for h in o.get("hosts", [])])
    if "vm_ha" in m.OPS:
        try:
            h = m.ha(conn, secret, e)
            r["ha"] = dict(why="", value=h["value"], choices=[list(c) for c in h["choices"]], on=h["on"], note=h["note"])
        except NotPossible as x:
            r["ha"] = dict(why=str(x), value="", choices=[], on=False, note="")
    return r


def plan(m, conn, secret, op, d, others):
    """-> (title, text, order, equivalent command, warnings, seconds it may take)"""
    e = m.read(conn, secret, str(d.get("path")))
    if op == "vm_ha":
        h = m.ha(conn, secret, e)
        c = next((c for c in h["choices"] if c[0] == str(d.get("value", ""))), None)
        if not c:
            raise NotPossible("Choose from the list what happens if its server fails.")
        if c[0] == h["value"]:
            raise NotPossible("It is already like that.")
        text, order, show, w = m.ha_order(e, c[0], h)
        return f"If the server of {e['name']} fails: {c[1].lower()}", text, order, show, w + ([] if h["on"] else [h["note"]]), 900
    why = _movable(m, e)
    if why:
        raise NotPossible(why)
    o = m.moves(conn, secret, e, others)
    to = next((h for h in o["hosts"] if h["id"] == str(d.get("to", ""))), None)
    if not to:
        raise NotPossible("Choose from the list where the VM goes.")
    if to["why"]:
        raise NotPossible(f"It cannot go to {to['name']}. {to['why']}")
    storage = None
    if to["storages"] is not None:
        storage = next((s for s in to["storages"] if s["id"] == str(d.get("storage", ""))), None)
        if not storage:
            raise NotPossible(f"The disks of the VM are not seen from {to['name']}, so they have to be copied: choose the storage where they go.")
        need = sum(x["bytes"] for x in e["disks"] if not x["rdm"])
        if storage["free_space"] and need > storage["free_space"]:
            raise NotPossible(f"There is not enough free space on {storage['name']} for its disks.")
    ways = o.get("ways") or [("", "")]
    way = next((w[0] for w in ways if w[0] == str(d.get("way") or ways[0][0])), None)
    if way is None:
        raise NotPossible("Choose from the list how the data travels.")
    text, order, show, w = m.move_order(conn, e, to, storage, way)
    if e["state"] == "powered_on":
        w = ["The VM keeps running while it moves. At the end it stops for a moment, usually less than a second or two."] + w
    if storage:
        w.append("Its disks are copied whole, which can take hours if they are large. Until it ends, the VM stays where it is.")
    return f"Move {e['name']} to {to['name']}", text, order, show, w, 24 * 3600
