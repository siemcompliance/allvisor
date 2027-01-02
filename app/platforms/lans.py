"""The networks of the platforms of this folder: seeing where they are, creating one and deleting it.

A module that knows how adds OPS to its own ones, and has:

networks(conn, secret)       -> dict(on [id, name, vlan (whether it takes one), least (the lowest VLAN)], networks [id, name, vlan, on, keep (why it cannot be deleted, or "")], name (what a name looks like, and how to say it), extra (one more thing to ask: name, label, help, like, known))
network_order(op, d)         -> (text, order for network_perform, equivalent command, warnings)
network_perform(conn, secret, order, limit)
"""
import re

from ..esxi_config import NotPossible, _integer

OPS = ("net_create", "net_delete")


def options(m, conn, secret):
    r = m.networks(conn, secret)
    used = {}
    for v in conn["inv"].get("vms", []):
        for n in v.get("networks") or []:
            used.setdefault(n, []).append(v["name"])
    for n in r["networks"]:
        n["vms"] = sorted(used.get(n["name"], []))
    return r


def view(r):
    return dict(on=[dict(id=x["id"], name=x["name"], vlan=x.get("vlan", False), least=x.get("least", 0)) for x in r["on"]], networks=[{k: v for k, v in x.items() if not k.startswith("_")} for x in sorted(r["networks"], key=lambda x: x["name"].lower())],
                name_help=r["name"][1], extra={k: v for k, v in r["extra"].items() if k != "like"} if r.get("extra") else None, note=r.get("note", ""))


def plan(m, conn, secret, op, d):
    """-> (title, what network_order() needs, warnings, more for the plan)"""
    r = options(m, conn, secret)
    if op == "net_create":
        n, x = str(d.get("name") or "").strip(), next((y for y in r["on"] if y["id"] == d.get("on")), None)
        if not re.fullmatch(r["name"][0], n):
            raise NotPossible(r["name"][1])
        if any(y["name"].lower() == n.lower() for y in r["networks"]):
            raise NotPossible(f"There is already a network called {n}.")
        if not x:
            raise NotPossible("Choose from the list where the network goes.")
        v = _integer(d.get("vlan") or 0, 0, 4094, "The VLAN")
        if v and not x.get("vlan"):
            raise NotPossible("That kind of network does not take a VLAN.")
        if x.get("vlan") and v < x.get("least", 0):
            raise NotPossible("There it needs a VLAN, between 1 and 4094.")
        k = dict(name=n, on=x, vlan=v)
        if e := r.get("extra"):
            k["extra"] = t = str(d.get("extra") or "").strip()
            if not re.fullmatch(e["like"], t):
                raise NotPossible(e["help"])
        return f"Create the network {n}", k, ["The ports of the physical switch must carry that VLAN."] if v else [], {}
    x = next((y for y in r["networks"] if y["id"] == d.get("id")), None)
    if not x:
        raise NotPossible("That network no longer exists.")
    if x["keep"]:
        raise NotPossible(f"It is not deleted from here: {x['keep']}.")
    if x["vms"]:
        l = x["vms"]
        raise NotPossible(f"These VMs use it: {', '.join(l[:8])}{f' and {len(l) - 8} more' if len(l) > 8 else ''}. Move them to another network first.")
    return f"Delete the network {x['name']}", dict(network=x), [], dict(erases=True)
