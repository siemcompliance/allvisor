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
KINDS = ("VTPM", "pool", "host", "host_metrics", "VM", "SR", "PBD", "network", "PIF", "Bond", "VLAN", "VIF", "VBD", "VDI", "VM_guest_metrics")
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
        self.net = self.new("network", name_label="Pool-wide ñ", bridge="xenbr0", other_config={}, PIFs=[], VIFs=[])
        self.new("network", name_label="Host internal management network", bridge="xenapi", other_config={"is_host_internal_management_network": "true"})
        self.new("network", name_label="Second", bridge="xapi1", other_config={}, PIFs=[], VIFs=[])
        self.new("VDI", name_label="debian.iso", SR=self.iso, virtual_size="1", is_a_snapshot=False, VBDs=[])
        for n in ("Other install media", "Windows 11"):
            self.vm(n, is_a_template=True)
        for h in self.h:
            self.pif(self.net, h)
        for h in self.h:
            self.db["host"][h].update({k + "s": [r for r, x in self.db[k].items() if x["host"] == h] for k in ("PBD", "PIF")})

    def new(self, kind, **k):
        r = f"OpaqueRef:{uuid.uuid4()}"
        self.db[kind][r] = dict(uuid=str(uuid.uuid4()), **k)
        return r

    def pif(self, net, host, vlan="-1", master=NULL, **k):
        p = self.new("PIF", network=net, host=host, VLAN=vlan, device="eth0", physical=master == NULL, bond_master_of=[], management=master == NULL, ip_configuration_mode="DHCP" if master == NULL else "None", VLAN_master_of=master, **k)
        self.db["network"][net]["PIFs"].append(p)
        return p

    def host(self, n):
        return self.new("host", name_label=n, enabled=True, software_version=dict(product_brand="XCP-ng", product_version="8.3.0", product_version_text_short="8.3"), cpu_info=dict(cpu_count="32", modelname="AMD EPYC"), metrics=self.new("host_metrics", memory_total=str(128 * 2**30), live=True))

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
        r = self.new("VM", **dict(dict(name_label=name, name_description="", power_state=state, is_a_template=False, is_a_snapshot=False, is_control_domain=False, resident_on=self.h[1] if state == "Running" else NULL, memory_dynamic_max=str(4 * 2**30), memory_static_max=str(4 * 2**30), memory_static_min=str(2**30), VCPUs_at_startup="2", VCPUs_max="2", platform={"viridian": "true", "cores-per-socket": "2"}, other_config={"disks": "<provision/>"}, blocked_operations={}, VBDs=[], VIFs=[], snapshots=[],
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
        if op == ["VDI", "create"]:
            assert set(ref) >= {"name_label", "SR", "virtual_size", "type", "sharable", "read_only", "other_config"} and ref["SR"] in self.db["SR"]
            self.log.append("VDI.create")
            return self.new("VDI", **ref, is_a_snapshot=False, VBDs=[])
        if op == ["VDI", "resize"]:
            assert int(a[0]) > int(self.db["VDI"][ref]["virtual_size"])
            self.db["VDI"][ref]["virtual_size"] = a[0]
        elif op[0] == "VDI":
            d = self.db["VDI"].pop(ref)
            assert not d["VBDs"], "a disk in use was going to be deleted"
        elif op == ["pool", "create_VLAN_from_PIF"]:
            assert self.db["PIF"][ref]["physical"] and 0 < int(a[1]) < 4095
            for h in self.h:
                p = self.pif(a[0], h, a[1], self.new("VLAN", tag=a[1]))
                self.db["VLAN"][self.db["PIF"][p]["VLAN_master_of"]]["pif"] = p
        elif op == ["VLAN", "destroy"]:
            p = self.db["VLAN"].pop(ref)["pif"]
            self.db["network"][self.db["PIF"].pop(p)["network"]]["PIFs"].remove(p)
        elif op == ["network", "destroy"]:
            assert not self.db["network"].pop(ref)["PIFs"]
        elif op[0] == "VBD":
            b = self.db["VBD"][ref]
            if name == "insert":
                assert b["VDI"] == NULL
            b.update(VDI=a[0] if name == "insert" else b["VDI"] if name == "plug" else NULL)
        elif op[0] == "VIF":
            if name == "move":
                self.db["VIF"][ref]["network"] = a[0]
        elif name == "pool_migrate":
            assert a[1] == {"live": "true"} and a[0] in self.h
            v["resident_on"] = a[0]
        elif name == "migrate_send":
            assert a[1] is True and a[3:] == ({}, {}) and all(self.db["SR"][r] for r in a[2].values())
            for d, r in a[2].items():
                self.db["VDI"][d]["SR"] = r
            v["resident_on"] = a[0]["host"]
        elif name == "clone":
            n = self.vm(a[0], is_a_template=True)
            self.log.append("VM.clone")
            return n
        elif name == "provision":
            assert "disks" not in v["other_config"]
            v["is_a_template"] = False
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
            assert v["power_state"] == "Halted" or v["is_a_snapshot"]
            for b in v["VBDs"]:
                d = self.db["VDI"].get(self.db["VBD"].pop(b)["VDI"])
                if d:
                    d["VBDs"].remove(b)
            if v["is_a_snapshot"]:
                self.db["VM"][v["snapshot_of"]]["snapshots"].remove(ref)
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
                    self.tasks[t]["result"] = f"<value>{self.do(p[1:], *a) or ''}</value>"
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
        if m in self.fails:
            raise Failure(self.fails[m])
        if m == "VM.assert_can_boot_here":
            return ""
        if m == "host.migrate_receive":
            assert self.db["network"][a[1]]["name_label"] == "Pool-wide ñ" and a[2] == {}
            return {"host": a[0]}
        if m == "network.create":
            assert set(a[0]) == {"name_label", "name_description", "MTU", "other_config", "bridge", "managed", "tags"}
            self.log.append(m)
            return self.new("network", **{**a[0], "bridge": "xapi9"}, PIFs=[], VIFs=[])
        if m == "VTPM.create":
            return self.new("VTPM", VM=a[0])
        if m in ("VBD.create", "VIF.create"):
            x = a[0]
            assert set(x) >= ({"VM", "VDI", "userdevice", "bootable", "mode", "type", "empty", "other_config"} if p[0] == "VBD" else {"VM", "network", "device", "MAC", "MTU", "other_config"}) and x["VM"] in self.db["VM"]
            n = self.new(p[0], **{**x, "MAC": f"aa:{len(self.db['VIF'])}"} if p[0] == "VIF" else {**x, "device": "" if x["type"] == "CD" else f"xvd{'abcdefgh'[int(x['userdevice'])]}"})
            self.db["VM"][x["VM"]][p[0] + "s"].append(n)
            if p[0] == "VBD" and x["VDI"] in self.db["VDI"]:
                self.db["VDI"][x["VDI"]]["VBDs"].append(n)
            return n
        if a[0] not in self.db[p[0]]:
            raise Failure(["HANDLE_INVALID", p[0], a[0]])
        if p[1] == "get_record":
            return self.db[p[0]][a[0]]
        v = self.db[p[0]][a[0]]
        if p[1] in ("get_allowed_VBD_devices", "get_allowed_VIF_devices"):
            k, f = ("VBD", "userdevice") if "VBD" in m else ("VIF", "device")
            return [str(i) for i in range(8) if str(i) not in [self.db[k][x][f] for x in v[k + "s"]]]
        if p[1] == "remove_from_other_config" or p[1] == "remove_from_platform":
            v[p[1][12:]].pop(a[1], None)
            return ""
        if p[1] == "add_to_platform":
            v["platform"][a[1]] = a[2]
            return ""
        if m == "VM.set_memory_limits":
            assert int(a[1]) <= int(a[3]) <= int(a[4]) <= int(a[2])
            v.update(memory_static_min=a[1], memory_static_max=a[2], memory_dynamic_max=a[4])
            return ""
        if m in ("VBD.destroy", "VIF.destroy"):
            self.db["VM"][v["VM"]][p[0] + "s"].remove(a[0])
            if p[0] == "VBD" and v["VDI"] in self.db["VDI"]:
                self.db["VDI"][v["VDI"]]["VBDs"].remove(a[0])
            del self.db[p[0]][a[0]]
            return ""
        if p[1].startswith("set_") and p[1][4:] in v or p[1] == "set_HVM_boot_policy":
            v[p[1][4:]] = a[1]
            assert "VCPUs_max" not in v or int(v["VCPUs_at_startup"]) <= int(v["VCPUs_max"])
            return ""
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
