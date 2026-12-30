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
