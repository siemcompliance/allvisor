"""The API of a pool of XCP-ng: XML-RPC over HTTPS, with its sessions, tasks and the rules of its states."""
import itertools
import socket
import threading
import time
import uuid
import xmlrpc.client

import test_prepare as tp

NULL = "OpaqueRef:NULL"
T = xmlrpc.client.DateTime
KINDS = ("pool", "host", "host_metrics", "VM", "SR", "PBD", "network", "PIF", "VIF", "VBD", "VDI", "VM_guest_metrics")
FROM = {"start": ("Halted",), "resume": ("Suspended",), "unpause": ("Paused",), "clean_shutdown": ("Running",), "clean_reboot": ("Running",), "hard_shutdown": ("Running", "Paused", "Suspended"), "hard_reboot": ("Running", "Paused"), "suspend": ("Running",), "checkpoint": ("Running", "Suspended", "Paused")}
TO = {"start": "Running", "resume": "Running", "unpause": "Running", "clean_shutdown": "Halted", "clean_reboot": "Running", "hard_shutdown": "Halted", "hard_reboot": "Running", "suspend": "Suspended"}


class Failure(Exception):
    pass


class Pool:
    """Its objects. Numbers are texts, like in the real API."""
    def __init__(self, password):
        self.password, self.db, self.sessions, self.tasks, self.n, self.log, self.slow, self.slave, self.fails = password, {k: {} for k in KINDS}, set(), {}, itertools.count(1), [], .3, "", {}
        self.h = [self.host(f"xcp{i}") for i in (1, 2)]
        self.new("pool", master=self.h[0], ha_enabled=False)
        self.nas, self.local = self.sr("Shared NAS", "nfs", self.h), [self.sr("Local storage", "ext", [h]) for h in self.h]
        self.iso = self.sr("ISOs", "iso", self.h, content_type="iso")
        self.net = self.new("network", name_label="Pool-wide ñ", bridge="xenbr0", other_config={})
        self.new("network", name_label="Host internal management network", bridge="xenapi", other_config={"is_host_internal_management_network": "true"})
        for h in self.h:
            self.new("PIF", network=self.net, host=h, VLAN="-1")

    def new(self, kind, **k):
        r = f"OpaqueRef:{uuid.uuid4()}"
        self.db[kind][r] = dict(uuid=str(uuid.uuid4()), **k)
        return r

    def host(self, n):
        return self.new("host", name_label=n, software_version=dict(product_brand="XCP-ng", product_version="8.3.0", product_version_text_short="8.3"), cpu_info=dict(cpu_count="32", modelname="AMD EPYC"), metrics=self.new("host_metrics", memory_total=str(128 * 2**30), live=True))

    def sr(self, n, type, hosts, content_type="user"):
        r = self.new("SR", name_label=n, type=type, content_type=content_type, physical_size=str(1000 * 2**30), physical_utilisation=str(400 * 2**30), shared=len(hosts) > 1)
        for h in hosts:
            self.new("PBD", SR=r, host=h, currently_attached=True)
        return r

    def disk(self, vm, sr, n, snap=False):
        d = self.new("VDI", name_label=f"disk {n}", SR=sr, virtual_size=str(20 * 2**30), is_a_snapshot=snap, VBDs=[])
        b = self.new("VBD", VM=vm, VDI=d, type="Disk", userdevice=str(n), device=f"xvd{'abc'[n]}", bootable=n == 0, other_config={})
        self.db["VDI"][d]["VBDs"].append(b)
        self.db["VM"][vm]["VBDs"].append(b)
        return d

    def vm(self, name, state="Halted", sr=None, **k):
        r = self.new("VM", **dict(dict(name_label=name, name_description="", power_state=state, is_a_template=False, is_a_snapshot=False, is_control_domain=False, resident_on=self.h[1] if state == "Running" else NULL, memory_dynamic_max=str(4 * 2**30), VCPUs_at_startup="2", VBDs=[], VIFs=[], snapshots=[],
                                       parent=NULL, snapshot_of=NULL, snapshot_time=T("19700101T00:00:00Z"), suspend_VDI=NULL, guest_metrics=NULL, current_operations={}, HVM_boot_params={"firmware": "uefi"}, ha_restart_priority=""), **k))
        if not k.get("is_a_template"):
            self.disk(r, sr or self.nas, 0)
            v = self.db["VM"][r]
            v["VBDs"].append(self.new("VBD", VM=r, VDI=NULL, type="CD", userdevice="3", device="", bootable=False, other_config={}))
            v["VIFs"].append(self.new("VIF", VM=r, network=self.net, device="0", MAC="aa:bb:cc:dd:ee:01"))
            v["guest_metrics"] = self.new("VM_guest_metrics", os_version={"name": "Debian 13|x"}, networks={"0/ip": "10.0.0.7", "0/ipv4/0": "10.0.0.7", "0/ipv6/0": "fe80::1"}, PV_drivers_detected=True)
        return r

    # ---------- operations ----------
    def do(self, op, ref, *a):
        v = self.db["VM"].get(ref) if op[0] != "VDI" else None
        name = op[1]
        if name in self.fails:
            raise Failure(self.fails[name])
        if op[0] == "VDI":
            d = self.db["VDI"].pop(ref)
            assert d["is_a_snapshot"], "a disk in use was going to be deleted"
        elif name in ("snapshot", "checkpoint"):
            if name == "checkpoint" and v["power_state"] not in FROM["checkpoint"]:
                raise Failure(["VM_BAD_POWER_STATE", ref, "running", v["power_state"].lower()])
            s = self.vm(a[0], "Suspended" if name == "checkpoint" else "Halted")
            x = self.db["VM"][s]
            x.update(is_a_snapshot=True, snapshot_of=ref, parent=v["parent"], snapshot_time=T(time.strftime("%Y%m%dT%H:%M:%SZ", time.gmtime())))
            self.db["VDI"][self.db["VBD"][x["VBDs"][0]]["VDI"]].update(is_a_snapshot=True)
            if name == "checkpoint":
                x["suspend_VDI"] = self.new("VDI", name_label="Suspend image", SR=self.nas, virtual_size="1", is_a_snapshot=True, VBDs=[])
            v["snapshots"].append(s)
            v["parent"] = s
        elif name == "revert":
            m = self.db["VM"][v["snapshot_of"]]
            m.update(power_state=v["power_state"], parent=ref, resident_on=NULL)
        elif name == "destroy":
            assert v["is_a_snapshot"], "the VM itself was going to be deleted"
            m = self.db["VM"][v["snapshot_of"]]
            m["snapshots"].remove(ref)
            for x in self.db["VM"].values():
                if x["parent"] == ref:
                    x["parent"] = v["parent"]
            del self.db["VM"][ref]
        else:
            if v["power_state"] not in FROM[name]:
                raise Failure(["VM_BAD_POWER_STATE", ref, FROM[name][0].lower(), v["power_state"].lower()])
            v.update(power_state=TO[name], resident_on=self.h[0] if TO[name] == "Running" else NULL)
        self.log.append(f"{'.'.join(op)} {(v or {}).get('name_label', '')}".strip())

    def call(self, m, a):
        if m == "session.login_with_password":
            if self.slave:
                raise Failure(["HOST_IS_SLAVE", self.slave])
            if a[:2] != ("root", self.password):
                raise Failure(["SESSION_AUTHENTICATION_FAILED", a[0], "Authentication failure"])
            s = f"OpaqueRef:{uuid.uuid4()}"
            self.sessions.add(s)
            return s
        if a[0] not in self.sessions:
            raise Failure(["SESSION_INVALID", a[0]])
        a = a[1:]
        if m == "session.logout":
            self.sessions.clear()
            return ""
        p = m.split(".")
        if p[0] == "Async":
            t = f"OpaqueRef:{uuid.uuid4()}"
            self.tasks[t] = dict(status="pending", error_info=[], result="")

            def runs():
                time.sleep(self.slow)
                try:
                    self.do(p[1:], *a)
                    self.tasks[t]["status"] = "success"
                except Failure as e:
                    self.tasks[t].update(status="failure", error_info=e.args[0])
            threading.Thread(target=runs).start()
            return t
        if p[0] == "task":
            return self.tasks[a[0]] if p[1] == "get_record" else self.tasks.pop(a[0]) and ""
        if p[1] == "get_all_records":
            return self.db[p[0]]
        if p[1] == "get_by_uuid":
            r = next((k for k, x in self.db[p[0]].items() if x["uuid"] == a[0]), None)
            if not r:
                raise Failure(["UUID_INVALID", p[0], a[0]])
            return r
        if a[0] not in self.db[p[0]]:
            raise Failure(["HANDLE_INVALID", p[0], a[0]])
        if p[1] == "get_record":
            return self.db[p[0]][a[0]]
        assert m == "VM.set_name_description"
        self.db["VM"][a[0]]["name_description"] = a[1]
        return ""


class XAPI(tp.API):
    disable_nagle_algorithm = True
    pool, cut, closes, seen = None, None, False, []

    def do_GET(self):
        self.reply(200, "<html>XCP-ng</html>")

    def do_POST(self):
        cls = type(self)
        a, m = xmlrpc.client.loads(self.body())
        cls.seen.append(m)
        if cls.cut == m:
            cls.cut = None
            self.close_connection = True
            return self.connection.shutdown(socket.SHUT_RDWR)
        try:
            v = dict(Status="Success", Value=cls.pool.call(m, a))
        except Failure as e:
            v = dict(Status="Failure", ErrorDescription=e.args[0])
        b = xmlrpc.client.dumps((v,), methodresponse=True)
        self.reply(200, b, Content_Type="text/xml", **({"Connection": "close"} if cls.closes else {}))
        self.close_connection = self.close_connection or cls.closes
