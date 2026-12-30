"""High availability for a cluster of ESXi hosts that share a datastore.

The rule above all others: a VM is only started on another server when it is KNOWN that the
original is powered off. The panel losing sight of a server does not prove that it has failed. It is known if:
  - its management controller (Redfish) confirms it after cutting the power, or
  - a person declares having checked it and nothing contradicts it (neither the network nor the heartbeat on the datastore).
In automatic mode only the first one counts. When in doubt, it warns and powers nothing on.
"""
import csv
import io
import json
import os
import re
import shlex
import shutil
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import copies, db, demo, gateway, redfish, ssh, system
from .db import audit, database, secret_value
from .migrator import VOL, Failure, Host

q = shlex.quote
CYCLE = float(os.environ.get("ALLVISOR_HA_CYCLE") or 10)      # seconds between checks
CALIBRATE = CYCLE * 12                                      # how often the alerts themselves are checked
MODES = ("off", "confirm", "auto")
PRIORITY = ("high", "medium", "low", "never")
OPEN_ONES = ("waiting", "isolating", "starting", "done", "partial", "duplicated")
RAM_MARGIN = 0.90
RETRY_FOR = CYCLE * 60      # after this long without anyone acting on an alert, a person decides
_links, _down, _calibrated, _busy_ones, _reviewing, _acting, _lockout = {}, {}, {}, set(), set(), set(), threading.Lock()


# ---------- access to each ESXi ----------
class Link:
    """SSH connection kept open between checks."""
    def __init__(self, conn):
        self.conn, self.h, self.identity, self.latch = conn, None, None, threading.Lock()

    def run(self, cmd, timeout=20, ok=True):
        with self.latch:
            try:
                if not self.h:
                    if self.conn["demo"]:
                        self.h = Host(ssh.target(self.conn))
                        self.h.base[0] = str(demo.BIN / "ssh")
                    else:
                        self.identity = ssh.agent(ssh.private_key())
                        self.h = Host(ssh.target(self.conn), ssh.options(self.identity.__enter__()))
                        self.h.run("true", timeout=20)
                        if not system.PLAIN_SSH:
                            self.identity.__exit__(None, None, None)
                            self.identity = None
                return self.h.run(cmd, ok=ok, timeout=timeout)
            except Failure as e:
                if "SSH failure" in str(e) or "no reply" in str(e):
                    self._close()
                raise

    def _close(self):
        if self.h:
            if not self.conn["demo"]:
                self.h.close()
            else:
                shutil.rmtree(self.h._dir, ignore_errors=True)
            self.h = None
        if self.identity:      # without a shared connection, the key is needed for each command
            self.identity.__exit__(None, None, None)
            self.identity = None

    def close(self):
        with self.latch:
            self._close()


def link(conn, channel=""):
    """Each channel is a separate connection: the slow review must not delay the monitoring."""
    with _lockout:
        e = _links.get((conn["id"], channel))
        if not e or any(e.conn[k] != conn[k] for k in ("address", "port", "user", "host_key")):
            e = _links[conn["id"], channel] = Link(dict(conn))
        return e


def _release(cid):
    with _lockout:
        these = [_links.pop(k) for k in list(_links) if k[0] == cid]
    for e in these:
        e.close()


# ---------- data ----------
def load(c, clu):
    """Servers of the cluster with their inventory and HA state."""
    r = []
    for x in c.execute("SELECT * FROM connections WHERE cluster_id=? ORDER BY lower(name)", (clu,)):
        x = dict(x)
        x["inv"] = json.loads(x["inventory"]) if x["inventory"] else {}
        f = c.execute("SELECT * FROM ha_hosts WHERE connection_id=?", (x["id"],)).fetchone()
        x["ha"] = dict(f) if f else {}
        s3 = gateway.on_host(c, x["id"])      # an S3 bucket is no good for the heartbeat or for starting VMs
        x["ds"] = {d["uuid"]: d["name"] for d in x["inv"].get("datastores", []) if d.get("uuid") and d["name"] not in s3}
        r.append(x)
    return r


def config_of(row):
    return {"mode": "off", "wait": 60, **(json.loads(row["ha"]) if row["ha"] else {})}


def vm_key(x, path):
    """Identity of a VM that does not depend on the server: real datastore + folder and file."""
    m = re.match(rf"{VOL}/([^/]+)/(.+)$", path)
    if not m:
        return None
    return f"{ {n: u for u, n in x['ds'].items()}.get(m[1], m[1]) }/{m[2]}"


def vms_of(x):
    """VMs in the inventory, by key. The powered-on ones come from the last watch if it is newer."""
    return {k: dict(v, key=k) for v in x["inv"].get("vms", []) if v.get("path") and (k := vm_key(x, v["path"]))}


def all_on(x):
    h = x["ha"]
    if h.get("vms") and (h.get("vms_time") or 0) >= (x["updated"] or 0) - 60:
        return json.loads(h["vms"])
    return [k for k, v in vms_of(x).items() if v["state"] == "powered_on"]


def priorities(c, clu):
    return {r["vm"]: r["priority"] for r in c.execute("SELECT * FROM ha_vms WHERE cluster_id=?", (clu,))}


def plan_op(falls, hosts, prio, skip=(), busy_one=None):
    """Spread of a server's VMs among the others. Changes nothing: also used for the "what would happen if"."""
    others = [x for x in hosts if x["id"] != falls["id"] and not x["maintenance"] and not x["error"] and x["inv"].get("machines")]
    free_space = {}
    for x in others:
        v = vms_of(x)
        used = sum(v[k]["ram_mb"] for k in all_on(x) if k in v) if busy_one is None else busy_one[x["id"]]
        free_space[x["id"]] = x["inv"]["machines"][0].get("ram_mb", 0) * RAM_MARGIN - used
    v = vms_of(falls)
    pend = [v.get(k) or dict(key=k, name=k.rsplit("/", 1)[1][:-4], ram_mb=0, networks=[], cpus=1) for k in all_on(falls)]
    pend.sort(key=lambda m: (PRIORITY.index(prio.get(m["key"], "medium")), -m["ram_mb"]))
    plan = []
    for m in pend:
        p = dict(vm=m["key"], name=m["name"], ram_mb=m["ram_mb"], priority=prio.get(m["key"], "medium"), a=None, a_id=None, state="pending", reason="")
        plan.append(p)
        see = [x for x in others if m["key"].split("/", 1)[0] in x["ds"]]
        network = [x for x in see if set(m.get("networks") or []) <= {r["name"] for r in x["inv"].get("networks", [])}]
        fits = [x for x in network if free_space[x["id"]] >= m["ram_mb"] and m["cpus"] <= (x["inv"]["machines"][0].get("cores_per_socket") or 0)]
        if p["priority"] == "never":
            p.update(state="excluded", reason="It is marked not to be started.")
        elif m["name"] in skip:
            p.update(state="excluded", reason="It has a migration in progress or not reviewed.")
        elif not see:
            p.update(state="no_space", reason="No other server sees its storage.")
        elif not network:
            p.update(state="no_space", reason="One of its networks is missing on the other servers.")
        elif not fits:
            p.update(state="no_space", reason="It does not fit: not enough RAM or CPU on the other servers.")
        else:
            x = max(fits, key=lambda x: free_space[x["id"]])
            free_space[x["id"]] -= m["ram_mb"]
            p.update(a=x["name"], a_id=x["id"])
    return plan


def commons(hosts):
    """Datastores seen by every server of the cluster."""
    s = [set(x["ds"]) for x in hosts]
    return sorted(set.intersection(*s)) if len(s) > 1 else []


def database_inside(hosts):
    """Name of the VM of this cluster where the panel's own database runs, if any. The IPs are told by the VMware Tools of each VM."""
    d = db.describe()
    if d["type"] != "postgresql":
        return None
    from . import postgres
    its = set()
    for n, _ in postgres.hosts(d):
        try:
            its |= {x[4][0] for x in socket.getaddrinfo(n, None)}
        except OSError:
            pass
    its = {x for x in its if not x.startswith("127.") and x != "::1"}
    look = """vim-cmd vmsvc/getallvms | while read i rest; do case $i in ''|*[!0-9]*) continue;; esac
vim-cmd vmsvc/get.guest $i </dev/null 2>/dev/null | grep -o 'ipAddress = "[^"]*"' | sort -u | sed "s/^/$i /"; done; true"""

    def one(x):
        try:
            for l in link(x, "database").run(look, timeout=90).splitlines():
                i, _, ip = l.partition(" ")
                if ip.split('"')[1] in its:
                    return next((v["name"] for v in _vms(link(x)) if v["id"] == i), i)
        except (Failure, IndexError):
            pass
    real = [x for x in hosts if not x["demo"]]
    if not its or not real:
        return None
    with ThreadPoolExecutor(8) as ex:
        return next(filter(None, ex.map(one, real)), None)


# ---------- is it alive? ----------
def _ports(conn):
    """A port that answers, even to refuse, proves that the machine is still on and on the network."""
    if conn["demo"]:
        return demo.failure(conn["address"]) in ("", "ssh")
    def one(p):
        try:
            socket.create_connection((conn["address"], p), timeout=3).close()
            return True
        except ConnectionRefusedError:
            return True
        except OSError:
            return False
    with ThreadPoolExecutor(3) as ex:
        return any(list(ex.map(one, {conn["port"], 443, 902})))


def probe_all(x):
    """-> ('alive'|'no_ssh'|'silent', powered-on VMs or None)"""
    if x["id"] in _down and not _ports(x):      # it was not responding already: no time is wasted on SSH
        return "silent", None
    try:
        t = link(x).run("esxcli --formatter=csv vm process list")
        if not t.strip():
            return "alive", []
        l = list(csv.DictReader(io.StringIO(t)))
        if l and "ConfigFile" not in l[0]:
            return "alive", None
        return "alive", sorted({k for r in l if (k := vm_key(x, r["ConfigFile"]))})
    except Failure:
        return ("no_ssh" if _ports(x) else "silent"), None


def _sees_by_network(pair, x, channel=""):
    """Does this other server see the suspect over the network? None if it could not be determined."""
    if pair["demo"]:
        return demo.failure(x["address"]) in ("", "panel", "ssh")
    d = q(x["address"])
    try:
        t = link(pair, channel).run(f"for p in {x['port']} 443 902; do nc -z -w 2 {d} $p >/dev/null 2>&1 && {{ echo ALIVE; exit 0; }}; done; "
                            f"ping -c 2 {d} >/dev/null 2>&1 && echo ALIVE; echo READY", timeout=40)
    except Failure:
        return None
    return True if "ALIVE" in t else False if "READY" in t else None


def _heartbeat_file(pair, uuid, cid):
    return f"{VOL}/{pair['ds'][uuid]}/.panel-ha/{cid}"


def set_heartbeat(x, dss, channel=""):
    """A minimal loop on the ESXi host that writes a counter to the shared datastore. It disappears on reboot or when HA is turned off."""
    if x["demo"] or not dss:
        return
    m = f"/tmp/panel-ha-{x['id']}"
    fs = [_heartbeat_file(x, u, x["id"]) for u in dss]
    loop = f"echo $$ > {m}.pid; n=0; while [ -e {m}.on ]; do n=$((n+1)); " + " ".join(
        f"echo $$-$n > {q(f)};" for f in fs) + " sleep 3; done"
    link(x, channel).run(" ".join(f"mkdir -p {q(os.path.dirname(f))};" for f in fs)
                  + f" if ! {{ [ -e {m}.on ] && kill -0 $(cat {m}.pid) 2>/dev/null; }}; then touch {m}.on; "
                  f"(setsid sh -c {q(loop)} </dev/null >/dev/null 2>&1 &); fi")


def remove_heartbeat(x, dss):
    if x["demo"]:
        return
    m = f"/tmp/panel-ha-{x['id']}"
    link(x).run(f"rm -f {m}.on; sleep 4; rm -f {m}.pid " + " ".join(q(_heartbeat_file(x, u, x["id"])) for u in dss)
                  + "".join(f"; rmdir {q(os.path.dirname(_heartbeat_file(x, u, x['id'])))} 2>/dev/null" for u in dss) + "; true")


def _late(pair, x, dss, channel=""):
    """Does the suspect's heartbeat advance, seen from another server? None if it could not be read."""
    if pair["demo"]:
        return demo.failure(x["address"]) != "fall"
    fs = [q(_heartbeat_file(pair, u, x["id"])) for u in dss if u in pair["ds"]]
    if not fs:
        return None
    read = "; ".join(f"x=$(cat {f} 2>/dev/null); echo ${{x:-UNREADABLE}}" for f in fs)
    try:
        a, b = link(pair, channel).run(f"{read}; echo ==; sleep 8; {read}", timeout=40).split("==")
    except (Failure, ValueError):
        return None
    a, b = a.split(), b.split()
    if any(i != j and "UNREADABLE" not in (i, j) for i, j in zip(a, b)):
        return True
    return False if any(i == j != "UNREADABLE" for i, j in zip(a, b)) else None


def evaluate(x, hosts, alive_ones, dss):
    """-> (verdict, evidence). 'down' requires someone in the cluster to check it over the network and through the datastore."""
    pairs = [y for y in hosts if y["id"] in alive_ones and y["id"] != x["id"]]
    if not pairs:
        return "uncertain", ["The panel does not see any other server of the cluster either: the panel itself may be the one without network."]
    with ThreadPoolExecutor(8) as ex:
        network = dict(zip([y["name"] for y in pairs], ex.map(lambda y: _sees_by_network(y, x), pairs)))
        lat = dict(zip([y["name"] for y in pairs], ex.map(lambda y: _late(y, x, dss), pairs)))
    see = [n for n, r in network.items() if r]
    if see:
        return "panel", [f"{', '.join(see)} does see it over the network. The problem is between the panel and that server."]
    if any(lat.values()):
        return "isolated", ["No other server sees it over the network, but it keeps writing its heartbeat to the datastore: it is on."]
    pr = []
    if all(r is None for r in network.values()):
        return "uncertain", ["The other servers could not check the network."]
    pr.append(f"{', '.join(n for n, r in network.items() if r is False)} cannot see it over the network.")
    if all(l is None for l in lat.values()):
        return "uncertain", pr + ["Its heartbeat on the datastore could not be read."]
    return "down", pr + ["Its heartbeat on the datastore has stopped."]


# ---------- management controller ----------
def bmc(c, x):
    h = x["ha"]
    if x["demo"]:
        return dict(demo=x["address"])
    if not h.get("bmc_address"):
        return None
    return dict(address=h["bmc_address"], port=h["bmc_port"], user=h["bmc_user"], fingerprint=h["bmc_fingerprint"],
                system=h["bmc_system"], password=secret_value(c, f"bmc:{x['id']}"))


def read_bmc(b):
    return demo.bmc(b["demo"]) if "demo" in b else redfish.system(b)


def power_off_bmc(b):
    demo.bmc_power_off(b["demo"]) if "demo" in b else redfish.power_off(b, before=copies.start)


def same_machine(series, x):
    """The controller must be the one of THIS server: otherwise another one would be powered off."""
    mine = ((x["inv"].get("machines") or [{}])[0].get("serial") or "").strip().lower()
    return bool(mine) and mine in [s.lower() for s in series]


# ---------- starting ----------
def _start_up(e, path, insist):
    """Registers and powers on a VM. -> nothing, or Failure with the cause."""
    ids = [v["id"] for v in _vms(e) if v["path"] == path]
    copies.start()
    i = ids[0] if ids else e.run(f"vim-cmd solo/registervm {q(path)}", timeout=60).split()[-1]
    if not i.isdigit():
        raise Failure("The server did not register the VM.")
    finish = time.time() + (180 if insist else 0)
    while True:
        s = f"/tmp/panel-ha-{i}-{int(time.time() * 1000)}"
        limit = ""
        if db.shared() and not e.conn["demo"]:      # if this copy freezes right here and wakes up later, the server itself discards the order
            limit = f"[ $(date +%s) -le {int(e.run('date +%s')) + max(1, int(copies.START))} ] || {{ echo EXPIRED; exit 0; }}; "
        copies.start()
        if e.conn["demo"]:
            rc, out = e.run(f"vim-cmd vmsvc/power.on {i}", timeout=60, ok=False)
        else:
            if "EXPIRED" in e.run(f"{limit}(vim-cmd vmsvc/power.on {i} > {s}.out 2>&1; echo $? > {s}.rc) </dev/null >/dev/null 2>&1 &"):
                raise copies.NotSigned
            rc, out, t = None, "", time.time() + 180
            while rc is None and time.time() < t:
                r = e.run(f"cat {s}.rc 2>/dev/null; true").strip()
                if r:
                    rc, out = int(r), e.run(f"cat {s}.out; rm -f {s}.out {s}.rc")
                    break
                m = e.run(f"vim-cmd vmsvc/message {i}", ok=False)[1]
                n = re.search(r"message (\d+)", m)
                if n:   # after changing servers, ESXi asks whether the VM was moved or copied
                    ops = re.findall(r"^\s*(\d+)\.\s*(.+)$", m, re.M)
                    mov = [a for a, b in ops if "movedTheVM" in b] or [a for a, b in ops if "ancel" in b]
                    if not mov:
                        raise Failure("The server asks a question the panel cannot answer. Answer it in the ESXi web interface.")
                    e.run(f"vim-cmd vmsvc/message {i} {n[1]} {mov[0]}", ok=False)
                time.sleep(.5)
        if "Powered on" in e.run(f"vim-cmd vmsvc/power.getstate {i}"):
            return
        if rc is None:
            raise Failure("It did not finish powering on in time.")
        if re.search(r"lock|locked|busy", out, re.I) and time.time() < finish:
            time.sleep(10)      # the lock of the powered-off server takes a while to expire
            continue
        if not ids:
            e.run(f"vim-cmd vmsvc/unregister {i}", ok=False)
        if re.search(r"lock|locked|busy", out, re.I):
            raise Failure("Its files are still locked: another server is using it. It has not been powered on.")
        raise Failure(f"It did not power on: {out.strip()[-200:] or 'no detail'}")


def _vms(e):
    r = []
    for l in e.run("vim-cmd vmsvc/getallvms").splitlines():
        m = re.match(r"(\d+)\s+(.+?)\s+\[(.+?)\]\s+(.+?\.vmx)(\s|$)", l)
        if m:
            r.append(dict(id=m[1], name=m[2], path=f"{VOL}/{m[3]}/{m[4]}"))
    return r


def _save(iid, first=False, **k):
    """first: it announces something that is about to be done. If it cannot be noted down, or another copy has taken over, it is not done."""
    k = {a: json.dumps(b) if a in ("plan", "evidence") else b for a, b in k.items()}
    mark = copies.mark()
    def put(c):
        return c.execute(f"UPDATE incidents SET {','.join(a + '=?' for a in k)} WHERE id=?" + (" AND node=?" if mark else ""), (*k.values(), iid, *([mark] if mark else []))).rowcount
    if first:
        with copies.note() as c:
            if not put(c):
                raise copies.NotSigned
    elif mark:
        db.persist(put)
    else:
        with database(write=True) as c:
            put(c)


def _note_down(who, action, detail, ok=True):
    db.persist(lambda c: audit(c, who, None, action, detail, ok))


def _in_doubt(c):
    return {r[0] for r in c.execute("SELECT vm FROM jobs WHERE type='migrate' AND (state='running' OR (state='halted' AND reviewed IS NULL))")}


def bring_up(iid, who, via_bmc, auto=False):
    """Powers on, on other servers, the VMs of the one that failed. The caller has already established that it is off."""
    with database() as c:
        inc = dict(c.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone())
        hosts, prio, doubt = load(c, inc["cluster_id"]), priorities(c, inc["cluster_id"]), _in_doubt(c)
        bad_list = {r[0] for r in c.execute(f"SELECT connection_id FROM incidents WHERE state IN {OPEN_ONES}")}
    x = next(h for h in hosts if h["id"] == inc["connection_id"])
    # Checked now, not in the last inventory: what is powered on at each live server
    now = {}
    for y in hosts:
        if y["id"] != x["id"] and y["id"] not in bad_list:
            cur, vms = probe_all(y)
            if cur == "alive" and vms is not None:
                now[y["id"]] = vms
                y["ha"].update(vms=json.dumps(vms), vms_time=time.time())
                y["error"] = None
    alive_ones = [y for y in hosts if y["id"] in now]
    done_ones = {p["vm"]: p for p in json.loads(inc["plan"] or "[]") if p["state"] == "powered_on"}
    in_doubt = {p["vm"] for p in json.loads(inc["plan"] or "[]") if p["state"] == "doubt"}
    plan = plan_op(x, alive_ones + [x], prio, doubt)
    for i, p in enumerate(plan):
        if p["vm"] in done_ones:
            plan[i] = done_ones[p["vm"]]
        elif auto and p["vm"] in in_doubt and p["state"] == "pending" and not any(p["vm"] in v for v in now.values()):
            p.update(state="failure", a=None, a_id=None, reason="Another copy of the panel stopped just as it was powering it on. Check that it is not running anywhere and start it from here.")
    _save(iid, first=True, state="starting", plan=plan)
    for p in plan:
        if p["state"] != "pending":
            continue
        already = next((y for y in alive_ones if p["vm"] in now[y["id"]]), None)
        if already:
            p.update(state="powered_on", a=already["name"], a_id=already["id"], reason="It was already powered on there.")
            continue
        y = next(h for h in alive_ones if h["id"] == p["a_id"])
        u, rest = p["vm"].split("/", 1)
        p["state"] = "starting"
        _save(iid, first=True, plan=plan)
        try:
            _start_up(link(y), f"{VOL}/{y['ds'][u]}/{rest}", via_bmc)
            p.update(state="powered_on", reason="")
        except Failure as e:
            p.update(state="failure", reason=str(e))
        _save(iid, plan=plan)
    n, bad = sum(p["state"] == "powered_on" for p in plan), sum(p["state"] in ("failure", "no_space") for p in plan)
    _save(iid, state="partial" if bad else "done", plan=plan)
    _note_down(who, "HA: VMs started on other servers", f"{x['name']}: {n} of {len(plan)}. " + "; ".join(
        f"{p['name']}: {p['a'] or p['reason']}" for p in plan), not bad)
    from .jobs import refresh
    for y in alive_ones:
        refresh(y["id"])


def isolate(iid, x, who):
    """Powers the server off through its controller. True if it is known to be off."""
    if probe_all(x)[0] == "alive":
        _save(iid, state="waiting", reason="It responded again just before being powered off. Nothing was done.")
        return False
    with database() as c:
        b = bmc(c, x)
    if not b:
        _save(iid, state="waiting", reason="This server has no management controller configured, so the panel cannot confirm that it is off.")
        return False
    _save(iid, first=True, state="isolating", reason="Powering the server off through its controller.")
    _note_down(who, "HA: powered off by the controller", x["name"])
    try:
        if "demo" not in b and not same_machine(redfish.system(b)["series"], x):
            raise ssh.ConnectionFailure("The controller's serial number is not this server's.")
        power_off_bmc(b)
    except ssh.ConnectionFailure as e:
        _save(iid, state="waiting", reason=f"It is not known to be off: {e}")
        _note_down(who, "HA: power-off could not be confirmed", f"{x['name']}: {e}", False)
        return False
    _save(iid, reason="Its controller confirms that it is off.", off_state="controller")
    return True


# ---------- return of a server ----------
def _is_back(inc, x, vms):
    """Cleans the inventory of the returning server, so that nobody powers on there a VM that already runs on another."""
    plan = json.loads(inc["plan"] or "[]")
    out = {p["vm"]: p for p in plan if p["state"] == "powered_on"}
    doubles = [p["name"] for k, p in out.items() if k in vms and p["a_id"] != x["id"]]
    if doubles:
        if inc["state"] != "duplicated":
            _note_down(None, "HA: VM powered on at two servers", f"{x['name']}: {', '.join(doubles)}", False)
        return _save(inc["id"], state="duplicated", reason=f"{', '.join(doubles)}: powered on at the same time on {x['name']} and on another server. "
                        f"Power it off on {x['name']} as soon as possible. The panel touches neither of them.")
    e = link(x)
    for v in _vms(e):
        if vm_key(x, v["path"]) in out:
            e.run(f"vim-cmd vmsvc/unregister {v['id']}")
    txt = f"{x['name']} is back. " + (f"Its VMs stay where they were started ({len(out)})." if out else "Nothing had to be moved.")
    _save(inc["id"], state="closed", finish=time.time(), reason=txt)
    _note_down(None, "HA: server recovered", txt)
    from .jobs import refresh
    refresh(x["id"])


# ---------- monitoring ----------
def _host(c, cid, **k):
    c.execute("INSERT INTO ha_hosts(connection_id) VALUES(?) ON CONFLICT DO NOTHING", (cid,))
    c.execute(f"UPDATE ha_hosts SET {','.join(a + '=?' for a in k)} WHERE connection_id=?", (*k.values(), cid))


def _calibrate(clu, hosts, alive_ones, dss):
    """With everything healthy, it checks that the alerts work: that the others see the server and that its heartbeat advances."""
    for x in hosts:
        if x["id"] not in alive_ones:
            continue
        try:
            set_heartbeat(x, dss, "revision")
        except Failure:
            pass
    for x in hosts:
        pairs = [y for y in hosts if y["id"] in alive_ones and y["id"] != x["id"]]
        if x["id"] not in alive_ones or not pairs:
            continue
        if any(y["id"] in _down for y in hosts):
            return      # one went down halfway: this only counts with everything healthy
        network = any(_sees_by_network(y, x, "revision") for y in pairs)
        lat = bool(dss) and any(_late(y, x, dss, "revision") for y in pairs)
        with database() as c:
            b = bmc(c, x)
        cur = None
        if b:
            try:
                s = read_bmc(b)
                cur = "ok" if "demo" in b or same_machine(s["series"], x) else "It is another server's controller."
                if cur == "ok" and s["state"] != "On":
                    cur = f"It says the server is \"{s['state']}\", and it is powered on."
            except ssh.ConnectionFailure as e:
                cur = str(e)
        if x["id"] in _down:
            return
        with database(write=True) as c:
            _host(c, x["id"], sees_network=int(network), sees_heartbeat=int(lat), bmc_state=cur, calibrated=time.time())


def claim(iid, states=("waiting",), auto=False):
    """Only one acts on an incident: either the automatic mode or a person, and from a single copy. -> the identity it acts with, or None"""
    _acting.add(iid)
    ok = False
    try:
        with copies.note() as c:
            me = copies.me.id
            if auto and c.execute("SELECT node FROM leases WHERE name='watch'").fetchone()["node"] != me:
                return None
            ok = c.execute(f"UPDATE incidents SET state='isolating', node=?, attempts=attempts+?, attempted=? WHERE id=? AND state IN ({','.join('?' * len(states))})",
                           (me, int(auto), time.time(), iid, *states)).rowcount == 1
        return me if ok else None
    except BaseException:
        ok = False
        raise
    finally:
        if not ok:
            _acting.discard(iid)


def act_now(iid, x, who, mark, isolated=False, auto=False):
    with copies.working(mark):
        _act(iid, x, who, isolated, auto)


def _act(iid, x, who, isolated, auto):
    try:
        if isolated or isolate(iid, x, who):
            bring_up(iid, who, True, auto)
    except copies.NotSigned as e:
        _save(iid, state="waiting", reason=f"It was interrupted: {e} Whatever is already powered on is not touched when repeating it.")
        print("HA:", e, file=sys.stderr, flush=True)
    except Exception as e:
        _save(iid, state="waiting", reason=f"It was interrupted: {e}. Whatever is already powered on is not touched when repeating it.")
        print("HA:", repr(e), file=sys.stderr, flush=True)
    finally:
        _acting.discard(iid)


_opened = False


@copies.on_orphans
def _halfway(c, live, homes):
    """Alerts that someone was acting on and no longer is."""
    global _opened
    for i in c.execute("SELECT * FROM incidents WHERE state IN ('isolating','starting')").fetchall():
        if i["id"] in _acting and i["node"] == copies.me.id or i["node"] in live and i["node"] != copies.me.id:
            continue
        plan = json.loads(i["plan"] or "[]")
        for p in plan:
            if p["state"] == "starting":
                p.update(state="doubt", reason="It was being powered on when the panel stopped.")
        c.execute("UPDATE incidents SET state='waiting', node=NULL, plan=?, reason=? WHERE id=?",
                  (json.dumps(plan), (f"The copy {copies.name_of(i['node'])} stopped while it was acting." if db.shared() else "The panel was closed while it was acting.")
                   + " Check it and try again: whatever is already powered on is not touched.", i["id"]))
    if not _opened and not db.shared():      # nobody was watching in the meantime: the open alerts are for a person
        c.execute(f"UPDATE incidents SET attempts=99 WHERE state IN {OPEN_ONES}")
    _opened = True


@copies.on_lead
def _begin():
    """Another copy was watching: what this one remembered no longer counts."""
    _down.clear()
    _calibrated.clear()


def _retry(i, x):
    """The controller may have failed for a moment, or the copy that was acting: it is tried again every minute, up to 5 times, if it answers by then."""
    if i["attempts"] >= 5 or not i["attempts"] and not db.shared():
        return False
    ago = time.time() - (i["attempted"] or i["created"])
    if ago > RETRY_FOR or i["attempts"] and ago < CYCLE * 6:
        return False
    try:
        with database() as c:
            b = bmc(c, x)
        return bool(b) and bool(read_bmc(b))
    except ssh.ConnectionFailure:
        return False


def cycle(clu):
    with database() as c:
        row = c.execute("SELECT * FROM clusters WHERE id=?", (clu,)).fetchone()
        if not row or config_of(row)["mode"] == "off":
            return
        cfg, hosts = config_of(row), load(c, clu)
        inc = {r["connection_id"]: dict(r) for r in c.execute(f"SELECT * FROM incidents WHERE cluster_id=? AND state IN {OPEN_ONES}", (clu,))}
    with ThreadPoolExecutor(16) as ex:
        res = dict(zip([x["id"] for x in hosts], ex.map(probe_all, hosts)))
    alive_ones, dss, now = {i for i, r in res.items() if r[0] == "alive"}, commons(hosts)[:2], time.time()
    for x in hosts:
        cur, vms = res[x["id"]]
        i = inc.get(x["id"])
        if cur == "alive":
            _down.pop(x["id"], None)
            with database(write=True) as c:
                k = dict(state="maintenance" if x["maintenance"] else "alive", detail="", seen=now)
                if vms is not None and not i:      # with an open incident, its list no longer counts
                    k.update(vms=json.dumps(vms), vms_time=now)
                _host(c, x["id"], **k)
            if i and vms is not None and i["state"] not in ("isolating", "starting"):
                try:
                    _is_back(i, x, vms)
                except Failure as e:
                    _save(i["id"], reason=f"{x['name']} is back, but its inventory could not be cleaned: {e}")
            continue
        if cur == "no_ssh":
            _down.pop(x["id"], None)
            with database(write=True) as c:
                _host(c, x["id"], state="no_ssh", detail="It answers over the network, but not over SSH. It is on: nothing is done.")
            continue
        since = _down.setdefault(x["id"], now)
        if x["maintenance"]:
            with database(write=True) as c:
                _host(c, x["id"], state="maintenance", detail="It does not respond. It is in maintenance: nothing is done.")
            continue
        if now - since < cfg["wait"] * CYCLE / 10 - CYCLE / 2:      # with the normal 10 s cycle, "wait" is seconds
            with database(write=True) as c:
                _host(c, x["id"], state="suspicion", detail=f"No response for {int(now - since)} s.")
            continue
        if i and i["state"] != "waiting":
            with database(write=True) as c:
                _host(c, x["id"], state="down", detail="Its VMs were handled in this cluster's alert.")
            continue
        view, pr = evaluate(x, hosts, alive_ones, dss)
        with database(write=True) as c:
            _host(c, x["id"], state=view, detail=" ".join(pr))
        if view == "panel":
            if i:
                _save(i["id"], state="closed", finish=time.time(), reason=pr[0])
            continue
        if not i:
            with database(write=True) as c:
                iid = c.execute("INSERT INTO incidents(cluster_id,connection_id,server_name,state,verdict,created,evidence,plan) VALUES(?,?,?,'waiting',?,?,?,'[]')",
                                (clu, x["id"], x["name"], view, now, json.dumps(pr))).lastrowid
                audit(c, None, None, "HA: server not responding", f"{x['name']}: {' '.join(pr)}", False)
            new = True
        else:
            iid, new = i["id"], i["verdict"] != view
            _save(iid, verdict=view, evidence=pr)
        if cfg["mode"] == "auto" and view == "down" and (new or _retry(i, x)):
            mark = claim(iid, auto=True)
            if mark:      # in its own thread: meanwhile the others are still monitored
                threading.Thread(target=act_now, args=(iid, x, "Automatic HA", mark), kwargs=dict(auto=True), daemon=True).start()
    if hosts and not alive_ones and copies.me.others:      # it may be this copy that has no network: another one looks
        copies.step_aside(CYCLE * 12)
    if len(alive_ones) == len(hosts) and now - _calibrated.get(clu, 0) > CALIBRATE:
        _calibrated[clu] = now
        def review():
            try:
                _calibrate(clu, hosts, alive_ones, dss)
            except Exception as e:
                print("HA review:", repr(e), file=sys.stderr, flush=True)
            finally:
                _reviewing.discard(clu)
        if clu not in _reviewing:
            _reviewing.add(clu)
            threading.Thread(target=review, daemon=True).start()


def watch():
    ex, last = ThreadPoolExecutor(8), time.time()

    def one(k):
        try:
            cycle(k)
        except Exception as e:
            if isinstance(e, db.ERRORS):      # what it saw before an outage of the database does not count afterwards
                _down.clear()
            print("HA watcher:", repr(e), file=sys.stderr, flush=True)
        finally:
            _busy_ones.discard(k)
    while True:
        if time.time() - last > CYCLE * 3 + 20:      # the panel's computer has been asleep: counting starts from zero
            _down.clear()
        last = time.time()
        if not copies.leads():      # another copy watches, or the database does not answer
            _down.clear()
            time.sleep(min(CYCLE, copies.BEAT))
            continue
        try:
            with database() as c:
                rows = c.execute("SELECT * FROM clusters WHERE ha IS NOT NULL").fetchall()
                off = [(r["id"], load(c, r["id"])) for r in rows if config_of(r).get("to_clean")]
            for k, hosts in off:      # it was turned off from another copy
                stop(k, hosts)
            for k in [r["id"] for r in rows if config_of(r)["mode"] != "off"]:
                if k not in _busy_ones:
                    _busy_ones.add(k)
                    ex.submit(one, k)
        except Exception as e:
            _down.clear()
            print("HA watcher:", repr(e), file=sys.stderr, flush=True)
        time.sleep(CYCLE)


def stop(clu, hosts):
    """When HA is turned off, the heartbeat is removed from each server and the connections are closed."""
    finish = time.time() + 60
    while (clu in _reviewing or clu in _busy_ones) and time.time() < finish:      # a review halfway through would put the heartbeat back
        time.sleep(.2)
    dss = commons(hosts)[:2]
    for x in hosts:
        _down.pop(x["id"], None)
        try:
            remove_heartbeat(x, dss)
        except Failure:
            pass
        _release(x["id"])
    with database(write=True) as c:
        r = c.execute("SELECT * FROM clusters WHERE id=?", (clu,)).fetchone()
        if r and config_of(r).pop("to_clean", None):
            c.execute("UPDATE clusters SET ha=? WHERE id=?", (json.dumps(dict(mode="off", wait=config_of(r)["wait"])), clu))
