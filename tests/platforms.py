"""What the tests of the newest platforms share: to add a server like a person does, and to apply a change to the end."""
import time


def add(admin, type, name, address, port, wait=200, **more):
    f = admin("connections/identity", dict(type=type, address=address, port=port))["fingerprint"]
    r = admin("connections", dict(type=type, name=name, address=address, port=port, fingerprint=f, **more), wait=wait)
    return r["id"] if wait == 200 else r["error"] if "error" in r else str(r)


def server(admin, cid):
    return next(x for x in admin("connections") if x["id"] == cid)


def vm(admin, cid, name):
    return next(v for v in server(admin, cid)["inventory"]["vms"] if v["name"] == name)


def look(admin, cid, path):
    return admin(f"connections/{cid}/vm?path={path}")


def plan(admin, cid, op, wait=200, **data):
    return admin(f"connections/{cid}/changes", dict(op=op, data=data), wait=wait)


def change(admin, cid, op, limit=120, **data):
    """-> the change once it has finished"""
    p = plan(admin, cid, op, **data)
    admin(f"changes/{p['id']}/apply", dict(confirmation=p["confirm"]["text"]) if p["confirm"] else {})
    end = time.time() + limit
    while time.time() < end:
        r = admin(f"changes/{p['id']}")
        if r["state"] != "applying":
            return r
        time.sleep(.2)
    raise AssertionError(r)


def done(*a, **k):
    r = change(*a, **k)
    assert r["state"] == "done", r["output"]
    return r


def refused(admin, cid, op, **data):
    r = plan(admin, cid, op, wait=400, **data)
    return str(r)


def networks(admin, cid):
    return {n["name"]: n for n in admin(f"connections/{cid}/networks")["networks"]}


def lan(admin, cid, on, name="made", vlan=0, kept=None, busy=None, **more):
    """Creates a network and deletes it. on: how the name of the place where it goes begins. kept, busy: networks that cannot be deleted, and why."""
    o = admin(f"connections/{cid}/networks")
    place = next(x for x in o["on"] if x["name"].startswith(on))
    for bad, text in ((dict(name="bad\n/%"), o["name_help"]), (dict(on="nope"), "where the network goes"), (dict(name=next((n["name"] for n in o["networks"]), "bad\n/%")), ""), (dict(vlan=4095), "VLAN")):
        t = refused(admin, cid, "net_create", **{**dict(name=name, on=place["id"], vlan=vlan), **more, **bad})
        assert repr(text)[1:-1] in t, (bad, t)
    done(admin, cid, "net_create", name=name, on=place["id"], vlan=vlan, **more)
    n = next(v for k, v in networks(admin, cid).items() if k.rpartition("/")[2] == name)
    assert n["vlan"] == vlan and not n["keep"] and not n["vms"] and n["name"] in [x["name"] for x in server(admin, cid)["inventory"]["networks"]]
    for k, text in [(k, "not deleted from here") for k in [kept] if k] + [(k, "Move them to another network") for k in [busy] if k]:
        assert text in refused(admin, cid, "net_delete", id=networks(admin, cid)[k]["id"])
    done(admin, cid, "net_delete", id=n["id"])
    assert n["name"] not in networks(admin, cid) and "no longer exists" in refused(admin, cid, "net_delete", id=n["id"])


def places(admin, cid, path):
    return admin(f"connections/{cid}/vm-places?path={path}")
