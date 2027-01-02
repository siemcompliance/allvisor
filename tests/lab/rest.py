"""The web APIs of Prism Central, of the engine of oVirt and of a Kubernetes cluster with KubeVirt: what the panel uses of them, with their states, tasks and refusals."""
import base64
import itertools
import json
import re
import socket
import threading
import time
import uuid
from urllib.parse import parse_qs, unquote

import test_prepare as tp

U = lambda: str(uuid.uuid4())
GB = 2**30


class No(Exception):
    def __init__(self, status, body=None):
        self.status, self.body = status, body


class Rest(tp.API):
    """cut: the connection is cut right after doing that order. lose: before."""
    disable_nagle_algorithm = True
    w = None

    def everything(self):
        w, (path, _, q) = type(self).w, self.path.partition("?")
        b = self.body()
        d, q = json.loads(b) if b.strip() else None, {k: v[0] for k, v in parse_qs(q).items()}
        self.tag, m = None, self.command
        w.log.append(f"{m} {unquote(path)}")
        try:
            if self.headers.get("Authorization") != w.auth:
                w.unknown()
            with w.lock:
                w.settle()
                r = w.answer(m, unquote(path), q, d, self)
            s, r = r if isinstance(r, tuple) else (200, r)
        except No as e:
            s, r = e.status, e.body
        if m != "GET" and w.cut:
            w.cut = False
            self.close_connection = True
            return self.connection.shutdown(socket.SHUT_RDWR)
        self.reply(s, "" if r is None else r if isinstance(r, str) else json.dumps(r), Content_Type="application/json", **({"ETag": self.tag} if self.tag else {}))
    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = everything


class World:
    def __init__(self, auth):
        self.auth, self.lock, self.log, self.later, self.cut, self.deaf, self.fails, self.n = auth, threading.RLock(), [], [], False, set(), {}, itertools.count(1)

    def soon(self, seconds, f):
        self.later.append((time.time() + seconds, f))

    def settle(self):
        for x in sorted((x for x in self.later if x[0] <= time.time()), key=lambda x: x[0]):
            self.later.remove(x)
            x[1]()


def basic(u, p):
    return "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()


# ---------- Prism Central ----------
class Prism(World):
    def __init__(self, *a):
        super().__init__(basic(*a))
        self.vms, self.points, self.tasks, self.ids, self.no_filter = {}, {}, {}, set(), False
        self.host, self.box, self.net = [dict(extId=U(), hostName=f"ahv{i}", cpuModel="Intel Xeon", numberOfCpuThreads=64, memorySizeBytes=256 * GB, nodeStatus="NORMAL") for i in (1, 2)], dict(containerExtId=U(), name="default", clusterName="C1"), dict(extId=U(), name="VLAN 20", subnetType="VLAN", networkId=20)
        self.c1, self.net2, self.iso = U(), dict(extId=U(), name="Storage", subnetType="VLAN", networkId=0), dict(extId=U(), name="debian ñ.iso", type="ISO_IMAGE")
        self.nets = [self.net, self.net2]
        self.box["clusterExtId"] = self.net["clusterReference"] = self.net2["clusterReference"] = self.c1
        for h in self.host:
            h["cluster"] = dict(uuid=self.c1, name="C1")

    def unknown(self):
        raise No(401, "")

    def vm(self, name, on=False, **k):
        i = U()
        self.vms[i] = {**dict(extId=i, name=name, cluster=dict(extId=self.c1), powerState="ON" if on else "OFF", numSockets=2, numCoresPerSocket=2, numThreadsPerCore=1, memorySizeBytes=4 * GB, bootConfig={"$objectType": "vmm.v4.ahv.config.UefiBoot"}, guestTools=dict(isReachable=True, guestOsVersion="Debian 13"),
                              disks=[dict(extId=U(), diskAddress=dict(busType="SCSI", index=0), backingInfo=dict(diskExtId=U(), diskSizeBytes=20 * GB, storageContainer=dict(extId=self.box["containerExtId"])))],
                              nics=[dict(backingInfo=dict(model="VIRTIO", macAddress="50:6b:8d:00:00:01"), networkInfo=dict(subnet=dict(extId=self.net["extId"]), ipv4Info=dict(learnedIpAddresses=[dict(value="10.0.0.9", prefixLength=32)])))], tag=0), **k}
        if on:
            self.vms[i]["host"] = dict(extId=self.host[0]["extId"])
        return i

    def task(self, what, f):
        t = "ZXJnb24=:" + U()
        self.tasks[t] = dict(extId=t, status="QUEUED")

        def end():
            e = self.fails.pop(what, None)
            if not e:
                f()
            self.tasks[t].update(status="FAILED" if e else "SUCCEEDED", **({"errorMessages": [dict(message=e)]} if e else {}))
        self.soon(.3, end)
        return 202, dict(data={"extId": t, "$objectType": "prism.v4.config.TaskReference"})

    def page(self, l, q):
        p, n = int(q.get("$page", 0)), int(q.get("$limit", 50))
        assert n <= 100
        return dict(data=l[p * n:(p + 1) * n] or None, metadata=dict(totalAvailableResults=len(l)))

    def answer(self, m, p, q, d, req):
        if m != "GET":
            i = req.headers["NTNX-Request-Id"]
            assert i not in self.ids and uuid.UUID(i)
            self.ids.add(i)
        if x := re.fullmatch("/api/prism/v4.0/config/tasks/(.+)", p):
            return dict(data=self.tasks[x[1]])
        if p == "/api/clustermgmt/v4.0/config/hosts":
            return self.page([h for h in self.host if "$filter" not in q or h["extId"] in q["$filter"]], q)
        if p == "/api/clustermgmt/v4.0/config/clusters":
            return self.page([dict(name="PC", config=dict(clusterFunction=["PRISM_CENTRAL"], clusterSoftwareMap=[dict(softwareType="PRISM_CENTRAL", version="pc.2024.3")])), dict(extId=self.c1, name="C1", config=dict(clusterFunction=["AOS"], hypervisorTypes=["AHV"]))], q)
        if p == "/api/vmm/v4.0/content/images":
            return self.page([self.iso, dict(extId=U(), name="other", type="ISO_IMAGE", clusterLocationExtIds=[U()])], q)
        if p == "/api/clustermgmt/v4.0/config/storage-containers":
            return self.page([self.box, dict(containerExtId=U(), name="NutanixManagementShare", isInternal=True)], q)
        if p.startswith("/api/clustermgmt/v4.0/stats/storage-containers/"):
            assert q["$startTime"].endswith("Z") and q["$endTime"] > q["$startTime"]
            return dict(data=dict(storageFreeBytes=[dict(timestamp="2026-01-01T00:00:00Z", value=1), dict(timestamp="2026-01-01T00:01:00Z", value=600 * GB)], storageCapacityBytes=[dict(timestamp="2026-01-01T00:01:00Z", value=1000 * GB)]))
        if p == "/api/networking/v4.0/config/subnets" and m == "POST":
            assert d["$objectType"] == "networking.v4.config.Subnet" and d["clusterReference"] == self.c1 and d["subnetType"] == "VLAN"
            return self.task("subnet", lambda: self.nets.append(dict(d, extId=U())))
        if p == "/api/networking/v4.0/config/subnets":
            return self.page(self.nets, q)
        if p.startswith("/api/networking/v4.0/config/subnets/") and m == "DELETE":
            assert req.headers["If-Match"] == "tag:n"
            return self.task("subnet", lambda: self.nets.remove(next(n for n in self.nets if p.endswith(n["extId"]))))
        if p.startswith("/api/networking/v4.0/config/subnets/"):
            req.tag = "tag:n"
            return dict(data=next(n for n in self.nets if p.endswith(n["extId"])))
        if p == "/api/vmm/v4.0/ahv/config/vms" and m == "POST":
            return self.task("create", lambda: self.made(d))
        if p == "/api/vmm/v4.0/ahv/config/vms":
            return self.page(list(self.vms.values()), q)
        if x := re.fullmatch(r"/api/vmm/v4.0/ahv/config/vms/([^/]+)(?:/\$actions/(.+))?", p):
            v = self.vms.get(x[1])
            if not v:
                raise No(404, dict(data=dict(error=[dict(message="Not found")])))
            if not x[2] and m == "GET":
                req.tag = f"tag:{v['tag']}"
                return dict(data=v)
            if not req.headers["If-Match"]:
                raise No(428, dict(data=dict(error=[dict(message="If-Match is required")])))
            if req.headers["If-Match"] != f"tag:{v['tag']}":
                raise No(412, dict(data=dict(error=[dict(message="ETag mismatch")])))
            if m == "DELETE":
                return self.task("delete", lambda: self.vms.pop(v["extId"]))
            if m == "PUT":
                assert d["disks"] == v["disks"] and d["nics"] == v["nics"] and v["powerState"] == "OFF"
                return self.task("edit", lambda: v.update(d, tag=v["tag"] + 1))
            return self.task(x[2], lambda: self.act(v, x[2], d))
        if x := re.fullmatch(r"/api/vmm/v4.0/ahv/config/vms/([^/]+)/(nics|disks|cd-roms)(?:/([^/]+))?(?:/\$actions/(.+))?", p):
            return self.part(m, self.vms[x[1]], dict(nics="nics", disks="disks").get(x[2], "cdRoms"), x[3], x[4], d, req)
        base = "/api/dataprotection/v4.0/config/recovery-points"
        if p == base and m == "GET":
            f = q.get("$filter")
            if f and self.no_filter:
                raise No(400, dict(data=dict(error=[dict(message="The filter is not valid")])))
            return self.page([x for x in self.points.values() if not f or any(f"eq '{y['vmExtId']}'" in f for y in x["vmRecoveryPoints"])], q)
        if p == base:
            assert d["recoveryPointType"] == "CRASH_CONSISTENT"
            return self.task("recovery-points", lambda: self.point(d["name"], *(x["vmExtId"] for x in d["vmRecoveryPoints"])))
        i = p.rpartition("/")[2]
        if m == "DELETE":
            assert req.headers["If-Match"] == "tag:p"
            return self.task("delete", lambda: self.points.pop(i))
        req.tag = "tag:p"
        return dict(data=self.points[i])

    def named(self, d):
        """What it adds to a part when it accepts it."""
        t, b = d["$objectType"].rpartition(".")[2], d.setdefault("backingInfo", {})
        d["extId"] = U()
        if t == "Nic":
            assert b["model"] in ("VIRTIO", "E1000")
            b["macAddress"] = "50:6b:8d:00:01:%02x" % next(self.n)
        elif t == "Disk":
            assert b["storageContainer"]["extId"] == self.box["containerExtId"] and b["diskSizeBytes"] % GB == 0
            b["diskExtId"] = U()
        else:
            assert t == "CdRom"
            self.put(d)
        return d

    def put(self, c):
        if b := c.get("backingInfo"):
            assert b["dataSource"]["reference"]["imageExtId"] == self.iso["extId"]
            b.update(diskExtId=U(), diskSizeBytes=GB)

    def made(self, d):
        assert d["cluster"]["extId"] == self.c1 and d["$objectType"] == "vmm.v4.ahv.config.Vm"
        for k in ("disks", "nics", "cdRoms"):
            for y in d[k]:
                self.named(y)
        i = U()
        self.vms[i] = dict(d, extId=i, powerState="OFF", tag=0)

    def part(self, m, v, kind, i, do, d, req):
        l = v.setdefault(kind, [])
        x = next((y for y in l if y["extId"] == i), None)
        if i and not x:
            raise No(404, dict(data=dict(error=[dict(message="Not found")])))
        t = f"part:{v['tag']}"
        if m == "GET":
            req.tag = t
            return dict(data=x)
        assert req.headers["If-Match"] == (t if i else f"tag:{v['tag']}")

        def end():
            v["tag"] += 1
            if do == "migrate":
                x["networkInfo"]["subnet"]["extId"] = d["subnet"]["extId"]
            elif do == "eject":
                x["backingInfo"] = {}
            elif do == "insert":
                x["backingInfo"] = d["backingInfo"]
                self.put(x)
            elif m == "PUT":
                assert d["backingInfo"]["diskSizeBytes"] > x["backingInfo"]["diskSizeBytes"]
                x.update(d)
            elif m == "DELETE":
                l.remove(x)
            else:
                assert all(y["diskAddress"] != d["diskAddress"] for y in l if "diskAddress" in d)
                l.append(self.named(d))
        return self.task(do or m, end)

    def point(self, name, *vms):
        i = U()
        self.points[i] = dict(extId=i, name=name, creationTime=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), status="COMPLETE", vmRecoveryPoints=[dict(extId=U(), vmExtId=v, was=self.vms[v]["name"]) for v in vms])
        return i

    def act(self, v, what, d):
        v["tag"] += 1
        if what == "revert":
            v["name"] = next(y["was"] for x in self.points.values() for y in x["vmRecoveryPoints"] if y["extId"] == d["vmRecoveryPointExtId"])
            return
        if what == "migrate-to-host":
            assert v["powerState"] == "ON" and d["host"]["extId"] in [h["extId"] for h in self.host]
            v["host"] = dict(extId=d["host"]["extId"])
            return
        to = {"power-on": "ON", "power-off": "OFF", "shutdown": "OFF", "reboot": "ON", "reset": "ON"}[what]
        if what == "shutdown":       # the task ends once the request is made
            return self.soon(1, lambda: v.update(powerState=v["powerState"] if v["extId"] in self.deaf else "OFF"))
        v["powerState"] = to


# ---------- the engine of oVirt ----------
class Engine(World):
    def __init__(self, *a):
        super().__init__(basic(*a))
        self.vms, self.snaps = {}, {}
        self.host, self.sd, self.net = dict(id=U(), name="ovirt1", status="up", memory=str(128 * GB), cpu=dict(name="AMD EPYC", topology=dict(sockets="2", cores="8", threads="2"))), dict(id=U(), name="data1", type="data", storage=dict(type="nfs"), available=str(600 * GB), used=str(400 * GB)), dict(id=U(), name="ovirtmgmt ñ", vlan=dict(id="30"))
        self.profile = dict(id=U(), name="p1", network=dict(id=self.net["id"]))
        self.dc, self.cl, self.net2, self.disks, self.iso = U(), U(), dict(id=U(), name="storage"), {}, dict(id=U(), alias="debian ñ.iso", content_type="iso")
        self.profile2 = dict(id=U(), name="p2", network=dict(id=self.net2["id"]))
        self.nets, self.profiles, self.on, self.setup = [self.net, self.net2], [self.profile, self.profile2], {}, set()
        self.host2 = dict(self.host, id=U(), name="ovirt2", cluster=dict(id=self.cl))
        self.on = {h["id"]: {self.net["id"]: "nic-id"} for h in (self.host, self.host2)}
        self.host["cluster"], self.net["data_center"], self.net2["data_center"] = dict(id=self.cl), dict(id=self.dc), dict(id=self.dc)

    def unknown(self):
        raise No(401, "<html>Unauthorized</html>")

    def vm(self, name, status="down", **k):
        i = U()
        self.vms[i] = {**dict(id=i, name=name, cluster=dict(id=self.cl), status=status, memory=str(4 * GB), cpu=dict(topology=dict(sockets="2", cores="2", threads="1")), os=dict(type="debian_12x64"), bios=dict(type="q35_ovmf"), origin="ovirt", next_run_configuration_exists="false", high_availability=dict(enabled="false"),
                              disk_attachments=dict(disk_attachment=[dict(bootable="true", interface="virtio_scsi", disk=dict(id=U(), alias=name + "_Disk1", provisioned_size=str(20 * GB), storage_type="image", storage_domains=dict(storage_domain=[dict(id=self.sd["id"])])))]),
                              nics=dict(nic=[dict(name="nic1", interface="virtio", mac=dict(address="56:6f:00:00:00:01"), vnic_profile=dict(id=self.profile["id"]))]), cdroms=dict(cdrom=[dict(id=U())])), **k}
        if status == "up":
            self.vms[i].update(host=dict(id=self.host["id"]), guest_operating_system=dict(distribution="Debian GNU/Linux", version=dict(full_version="13")))
        self.snaps[i] = [dict(id=U(), description="Active VM", snapshot_type="active", snapshot_status="ok", date=int(time.time() * 1000))]
        return i

    def busy(self, why):
        raise No(409, dict(reason="Operation Failed", detail=f"[{why}]"))

    def answer(self, m, p, q, d, req):
        assert req.headers["Version"] == "4" and req.headers["Accept"] == "application/json"
        p = p.removeprefix("/ovirt-engine/api")
        fixed = {"": dict(product_info=dict(name="oVirt Engine", version=dict(full_version="4.5.6-1.el9"))), "/hosts": dict(host=[self.host, self.host2]), "/storagedomains": dict(storage_domain=[self.sd, dict(id=U(), name="glance", type="image")]), "/networks": dict(network=self.nets), "/vnicprofiles": dict(vnic_profile=self.profiles), "/vms": dict(vm=list(self.vms.values())) if self.vms else {}, f"/hosts/{self.host['id']}": self.host, f"/hosts/{self.host2['id']}": self.host2,
                 "/clusters": dict(cluster=[dict(id=self.cl, name="Default", data_center=dict(id=self.dc))]), f"/datacenters/{self.dc}/storagedomains": dict(storage_domain=[dict(self.sd, status="active"), dict(id=U(), name="old", type="data", status="maintenance")]), f"/storagedomains/{self.sd['id']}/disks": dict(disk=[self.iso, *self.disks.values()])}
        if p == "/vms" and m == "POST":
            return 201, self.made(d)
        if p in fixed and m == "GET":
            return fixed[p]
        if x := re.fullmatch(f"/(?:networks|clusters/{self.cl}/networks|hosts/({self.host['id']}|{self.host2['id']})/([a-z]+))(/.+)?", p) or re.fullmatch("/networks/(.+)", p):
            return self.network(m, p, d)
        if p.startswith("/disks/"):
            return self.disks[p[7:]]
        x = re.fullmatch("/vms/([^/]+)(?:/([a-z]+)(?:/([^/]+))?(/restore)?)?", p)
        v = self.vms.get(x[1])
        if not v:
            raise No(404, dict(reason="Operation Failed", detail="Entity not found"))
        if not x[2] and m == "PUT":
            assert v["status"] == "down" or set(d) == {"high_availability"}
            if int(d.get("memory", v["memory"])) > int(d.get("memory_policy", v).get("max", 2**60)):
                raise No(400, dict(reason="Operation Failed", detail="[Cannot edit VM. The maximum memory is less than the memory.]"))
            v.update({k: str(y) if k == "memory" else y for k, y in d.items()})
            return v
        if not x[2] and m == "DELETE":
            assert v["status"] == "down"
            v["status"] = "image_locked"
            self.soon(.3, lambda: self.vms.pop(v["id"]))
            return {}
        if x[2] in ("diskattachments", "nics", "cdroms"):
            return self.part(m, v, x[2], x[3], d, q)
        if not x[2]:
            return v
        if x[2] == "reporteddevices":
            return dict(reported_device=[dict(name="ens3", ips=dict(ip=[dict(address="10.0.0.8", version="v4"), dict(address="fe80::1", version="v6")]))]) if v["status"] == "up" else {}
        if x[2] == "snapshots":
            return self.snapshot(m, v, x[3], bool(x[4]), d)
        s = v["status"]
        if x[2] == "migrate":
            assert m == "POST" and s == "up" and d["host"]["id"] == self.host2["id"]
            v["status"] = "migrating"
            self.soon(.5, lambda: v.update(status="up", **({} if self.fails.pop("migrate", None) else {"host": d["host"]})))
            return dict(status="complete")
        assert m == "POST" and d == {}
        if x[2] == "start":
            if s not in ("down", "suspended", "paused"):
                self.busy("Cannot run VM. VM is running.")
            if self.fails.pop("start", None):
                return dict(status="complete")
            v["status"] = "wait_for_launch"
            self.soon(.5, lambda: v.update(status="up", host=dict(id=self.host["id"])))
        elif x[2] == "stop":
            self.soon(.3, lambda: v.update(status="down"))
        elif s != "up":
            self.busy(f"Cannot {x[2]} VM. VM is not up.")
        elif x[2] == "suspend":
            v["status"] = "saving_state"
            self.soon(.5, lambda: v.update(status="suspended"))
        elif x[2] == "shutdown":
            v["status"] = "powering_down"
            self.soon(.6, lambda: v.update(status="up" if v["id"] in self.deaf else "down"))
        else:
            assert x[2] in ("reboot", "reset")
        return dict(status="complete")

    def network(self, m, p, d):
        last, h = p.rpartition("/")[2], p.split("/")[2] if p.startswith("/hosts/") else ""
        if m == "GET":
            if last == "networkattachments":
                return dict(network_attachment=[dict(id="a" + n, network=dict(id=n), host_nic=dict(id=i)) for n, i in self.on[h].items()])
            return dict(network=[dict(n, usages=dict(usage=["vm", "management", "display"] if n is self.net else ["vm"])) for n in self.nets])
        if p == "/networks":
            assert d["usages"] == dict(usage=["vm"]) and d["data_center"]["id"] == self.dc
            n = dict(d, id=U(), vlan=dict(id=str(d["vlan"]["id"])))
            self.nets.append(n)
            self.profiles.append(dict(id=U(), name=d["name"], network=dict(id=n["id"])))
            return 201, n
        if last == "networks":
            assert d["required"] is False
        elif last == "setupnetworks":
            assert d["check_connectivity"] is True and h not in self.setup
            if e := self.fails.pop("setup", None):
                self.busy(e)
            for x in (d.get("modified_network_attachments") or {}).get("network_attachment") or []:
                assert x["host_nic"]["id"] == "nic-id"
                self.on[h][x["network"]["id"]] = "nic-id"
            for x in (d.get("removed_network_attachments") or {}).get("network_attachment") or []:
                self.on[h].pop(x["id"][1:])
            self.setup.add(h)
        elif last == "commitnetconfig":
            self.setup.remove(h)
        else:
            assert m == "DELETE" and not any(last in x for x in self.on.values())
            self.nets[:] = [n for n in self.nets if n["id"] != last]
        return {}

    def made(self, d):
        assert d["template"] == dict(name="Blank") and d["cluster"]["id"] == self.cl
        i = self.vm(d["name"], "image_locked", disk_attachments={}, nics={}, cdroms=dict(cdrom=[dict(id=U())]), **{k: d[k] for k in ("cpu", "os", "bios", "memory_policy")}, memory=str(d["memory"]), cluster=d["cluster"])
        self.soon(.3, lambda: self.vms[i].update(status="down"))
        return self.vms[i]

    def part(self, m, v, kind, i, d, q):
        if v["status"] == "image_locked" or any(y.get("status") == "locked" for y in self.disks.values()):
            self.busy("Cannot do it. Related operation is currently in progress.")
        a, b = dict(diskattachments=("disk_attachments", "disk_attachment"), nics=("nics", "nic"), cdroms=("cdroms", "cdrom"))[kind]
        l = v.setdefault(a, {}).setdefault(b, [])
        if m == "GET":
            return {b: l}
        x = next((y for y in l if (y["disk"] if kind == "diskattachments" else y)["id"] == i), None)
        if m == "DELETE":
            l.remove(x)
        elif kind == "cdroms":
            assert m == "PUT" and d["file"]["id"] in ("", self.iso["id"]) and (not q or v["status"] == "up")
            x["file"] = d["file"]
        elif kind == "nics" and m == "PUT":
            x.update(d)
        elif kind == "nics":
            assert d["vnic_profile"]["id"] in (self.profile["id"], self.profile2["id"]) and all(y["name"] != d["name"] for y in l)
            if e := self.fails.pop("nics", None):
                self.busy(e)
            l.append(dict(d, id=U(), mac=dict(address="56:6f:00:00:01:%02x" % next(self.n))))
        elif m == "PUT":
            k = x["disk"]
            k["status"], n = "locked", d["disk"]["provisioned_size"]
            self.disks[k["id"]] = k
            self.soon(.3, lambda: k.update(status="ok", provisioned_size=str(n)))
        else:
            assert d["disk"]["storage_domains"]["storage_domain"][0]["id"] == self.sd["id"]
            k = dict(d["disk"], id=U(), status="locked", provisioned_size=str(d["disk"]["provisioned_size"]), storage_type="image")
            self.disks[k["id"]] = k
            l.append(dict(d, bootable=str(d["bootable"]).lower(), disk=k))
            self.soon(.3, lambda: k.update(status="ok"))
        return {}

    def snapshot(self, m, v, i, restore, d):
        l = self.snaps[v["id"]]
        if not i and m == "GET":
            return dict(snapshot=l)
        if not i:
            n = dict(id=U(), description=d["description"], persist_memorystate=str(d["persist_memorystate"]).lower(), snapshot_type="regular", snapshot_status="locked", date=int(time.time() * 1000))
            l.append(n)
            self.soon(.5, lambda: l.remove(n) if self.fails.pop("snapshot", None) else n.update(snapshot_status="ok"))
            return 201, dict(n)
        x = next((x for x in l if x["id"] == i), None)
        if not x:
            raise No(404, dict(reason="Operation Failed", detail="Entity not found"))
        if restore:
            if v["status"] != "down":
                self.busy("Cannot revert to Snapshot. VM is not down.")
            v["status"], x["snapshot_status"] = "image_locked", "in_preview"

            def end():
                l[:] = [y for y in l if y["date"] <= x["date"] or y["snapshot_type"] == "active"]
                x["snapshot_status"], v["status"] = "ok", "suspended" if d["restore_memory"] and x["persist_memorystate"] == "true" else "down"
            self.soon(.6, end)
            return dict(status="complete")
        if m == "DELETE":
            x["snapshot_status"] = "locked"
            self.soon(.5, lambda: l.remove(x))
            return {}
        return x


# ---------- a Kubernetes cluster with KubeVirt ----------
class Cluster(World):
    old, snap = False, "snapshot.kubevirt.io/v1beta1"

    def __init__(self, token):
        super().__init__("Bearer " + token)
        self.vms, self.run, self.snaps, self.restores, self.denied, self.pages = {}, {}, {}, {}, set(), 0
        self.pvc = [dict(metadata=dict(name="disk-web", namespace="prod"), spec=dict(storageClassName="ceph-block"), status=dict(capacity=dict(storage="20Gi")))]
        self.cdi, self.data, self.nads = False, {}, None
        self.claim("prod", "debian-iso", "1Gi")

    def unknown(self):
        self.no(401, "Unauthorized")

    def no(self, s, m):
        raise No(s, dict(kind="Status", status="Failure", message=m, code=s))

    def vm(self, ns, name, on=False, **spec):
        k = f"{ns}/{name}"
        domain = dict(cpu=dict(cores=2, sockets=2), memory=dict(guest="4Gi"), firmware=dict(bootloader=dict(efi={})), devices=dict(disks=[dict(name="root", disk=dict(bus="virtio")), dict(name="ci", disk=dict(bus="virtio"))], interfaces=[dict(name="default", masquerade={}), dict(name="lan", bridge={}, macAddress="02:00:00:00:00:01")]))
        self.vms[k] = dict(metadata=dict(name=name, namespace=ns, uid=U()), spec=dict(runStrategy="Halted", template=dict(spec=dict(terminationGracePeriodSeconds=1, domain=domain, networks=[dict(name="default", pod={}), dict(name="lan", multus=dict(networkName="vlan20"))], volumes=[dict(name="root", persistentVolumeClaim=dict(claimName=f"disk-{name}")), dict(name="ci", cloudInitNoCloud={})])), **spec), status=dict(printableStatus="Stopped"))
        if on:
            self.up(k)
        return k

    def up(self, k):
        v = self.vms[k]
        v["status"]["printableStatus"] = "Running"
        self.run[k] = dict(metadata=dict(name=v["metadata"]["name"], namespace=v["metadata"]["namespace"], uid=U()), spec=v["spec"]["template"]["spec"], status=dict(nodeName="node1", interfaces=[dict(name="default", ipAddress="10.244.0.5", ipAddresses=["10.244.0.5", "fe80::1"])], guestOSInfo=dict(prettyName="Debian GNU/Linux 13"), conditions=[dict(type="AgentConnected", status="True")]))

    def down(self, k):
        if k in self.run:       # it stays for a while once it has ended
            i = self.run[k]
            i["status"]["phase"] = "Succeeded"
            self.soon(1, lambda: self.run.pop(k) if self.run.get(k) is i else None)
        self.vms[k]["status"]["printableStatus"] = "Stopped"

    def items(self, l, q):
        """Two at a time, to see that all are asked for."""
        a, self.pages = int(q.get("continue") or 0), self.pages + 1
        return dict(items=l[a:a + 2], metadata={"continue": str(a + 2)} if len(l) > a + 2 else {})

    def answer(self, m, p, q, d, req):
        for x in self.denied:
            if re.search(x, p):
                self.no(403, f"cannot {m} {p}")
        if p == "/apis":
            return dict(groups=[dict(name="kubevirt.io"), dict(name="config.openshift.io")] + ([dict(name="cdi.kubevirt.io")] if self.cdi else []) + ([dict(name="k8s.cni.cncf.io")] if self.nads is not None else []))
        if p == "/apis/subresources.kubevirt.io/v1":
            return dict(resources=[dict(name="virtualmachines/restart")] + ([] if self.old else [dict(name="virtualmachineinstances/reset")]))
        if p == "/apis/subresources.kubevirt.io/v1/version":
            return dict(gitVersion="v1.8.1")
        if p == "/apis/snapshot.kubevirt.io":
            return dict(preferredVersion=dict(groupVersion=self.snap))
        if p == "/api/v1/nodes":
            return self.items([dict(metadata=dict(name=n, labels=lb), status=dict(capacity=dict(cpu="32", memory="131072Ki" if n == "x" else "134217728Ki"), conditions=[dict(type="Ready", status="True")])) for n, lb in (("cp1", {}), ("node1", {"kubevirt.io/schedulable": "true"}), ("node2", {"kubevirt.io/schedulable": "false"}), ("node3", {"kubevirt.io/schedulable": "true", "kubernetes.io/hostname": "host-3"}))], q)
        if p == "/api/v1/nodes/node3":
            return dict(metadata=dict(name="node3", labels={"kubernetes.io/hostname": "host-3"}))
        if "/virtualmachineinstancemigrations" in p:
            return self.move(m, p, q, d)
        if p == "/api/v1/namespaces":
            return self.items([dict(metadata=dict(name=n)) for n in ("kube-system", "prod", "test")], q)
        if p == "/apis/storage.k8s.io/v1/storageclasses":
            return self.items([dict(metadata=dict(name="ceph-block", uid=U()), provisioner="rook-ceph.rbd.csi.ceph.com")], q)
        if p.startswith("/apis/k8s.cni.cncf.io/") and self.nads is not None:
            if m == "POST":
                assert json.loads(d["spec"]["config"])["type"] == "cnv-bridge" and "/namespaces/prod/" in p
                self.nads.append(d)
                return 201, d
            if m == "DELETE":
                self.nads[:] = [n for n in self.nads if n["metadata"]["name"] != p.rpartition("/")[2]]
                return {}
            return self.items(self.nads, q)
        if p.startswith("/apis/k8s.cni.cncf.io/"):
            self.no(404, "the server could not find the requested resource")
        x = re.fullmatch("/(api|apis/[^/]+)/([^/]+)(?:/namespaces/([^/]+))?/([a-z]+)(?:/([^/]+))?(?:/([a-z-]+))?", p)
        api, ns, kind, name, sub = x[1], x[3], x[4], x[5], x[6]
        l = {"virtualmachines": self.vms, "virtualmachineinstances": self.run, "virtualmachinesnapshots": self.snaps, "virtualmachinerestores": self.restores, "persistentvolumeclaims": {f"{c['metadata']['namespace']}/{c['metadata']['name']}": c for c in self.pvc}, "datavolumes": self.data}[kind]
        if "snapshot" in api:
            assert f"{api.removeprefix('apis/')}/{x[2]}" == self.snap
        if m == "POST":
            return 201, self.create(kind, l, ns, d)
        if not name:
            return self.items([v for k, v in l.items() if not ns or k.startswith(ns + "/")], q)
        k = f"{ns}/{name}"
        if k not in l:
            self.no(404, f'{kind} "{name}" not found')
        if sub == "expand-spec":
            return dict(l[k], spec=dict(l[k]["spec"], template=dict(spec=dict(l[k]["spec"]["template"]["spec"], domain=dict(l[k]["spec"]["template"]["spec"]["domain"], cpu=dict(sockets=8), memory=dict(guest="16Gi"))))))
        if m == "GET":
            return l[k]
        if m == "PATCH":
            assert req.headers["Content-Type"] == "application/merge-patch+json"
            return self.patch(kind, l[k], d)
        if m == "DELETE" and kind == "persistentvolumeclaims":
            self.pvc.remove(l[k])
        elif m == "DELETE" and kind == "datavolumes":
            self.pvc[:] = [c for c in self.pvc if c["metadata"]["name"] != name]
            l.pop(k)
        elif m == "DELETE":
            self.soon(.4, lambda: l.pop(k))
            return dict(status="Success")
        assert m == "PUT" and "subresources" in api
        if "*/*" not in req.headers["Accept"]:       # like the real one
            raise No(406, "406: Not Acceptable")
        self.act(k, sub, d)
        return 202, ""

    def move(self, m, p, q, d):
        if m == "POST":
            assert q["fieldValidation"] == "Strict" and d["kind"] == "VirtualMachineInstanceMigration"
            if self.old and "addedNodeSelector" in d["spec"]:
                self.no(400, 'strict decoding error: unknown field "spec.addedNodeSelector"')
            assert d["spec"].get("addedNodeSelector") in (None, {"kubernetes.io/hostname": "host-3"})
            n = d["metadata"]["name"] = f"allvisor-{next(self.n)}"
            self.moving = {n: dict(d, status=dict(phase="Pending"))}
            why, i = self.fails.pop("migrate", None), self.run[f"{d['metadata']['namespace']}/{d['spec']['vmiName']}"]

            def end():
                if n in self.moving:
                    self.moving[n]["status"] = dict(phase="Failed", migrationState=dict(failureReason=why)) if why else dict(phase="Succeeded")
                    if not why:
                        i["status"]["nodeName"] = "node3"
            if why != "pending":
                self.soon(.5, end)
            return 201, d
        n = p.rpartition("/")[2]
        if n not in self.moving:
            self.no(404, "not found")
        return self.moving.pop(n) if m == "DELETE" else self.moving[n]

    def act(self, k, sub, d):
        s, was = self.vms[k]["status"], self.vms[k]["status"]["printableStatus"]
        if sub == "start":
            if k in self.run and self.run[k]["status"].get("phase") != "Succeeded":
                self.no(409, "VM is already running")
            if e := self.fails.pop("start", None):
                return s.update(printableStatus="ErrorUnschedulable", conditions=[dict(type="PodScheduled", status="False", message=e)])
            s["printableStatus"] = "Starting"
            self.soon(.5, lambda: self.up(k))
        elif sub == "stop":
            s["printableStatus"] = "Stopping"
            self.soon(.2 if (d or {}).get("gracePeriod") == 0 else .8, lambda: self.down(k))
        elif sub == "restart":
            def again():
                self.down(k)
                self.soon(.3, lambda: self.up(k))
            self.soon(.3, again)
        elif sub == "reset":
            assert was == "Running"
        elif sub in ("pause", "unpause"):
            if was != ("Running" if sub == "pause" else "Paused"):
                self.no(409, "VMI is not in that state")
            s["printableStatus"] = "Paused" if sub == "pause" else "Running"

    def claim(self, ns, name, size, cls="ceph-block"):
        self.pvc.append(dict(metadata=dict(name=name, namespace=ns), spec=dict(storageClassName=cls, resources=dict(requests=dict(storage=size))), status=dict(phase="Bound", capacity=dict(storage=size))))

    def patch(self, kind, x, d):
        def merge(a, b):
            for k, y in b.items():
                if isinstance(y, dict) and isinstance(a.get(k), dict):
                    merge(a[k], y)
                else:
                    a[k] = y
        if kind == "persistentvolumeclaims":
            self.soon(.3, lambda: x["status"]["capacity"].update(storage=d["spec"]["resources"]["requests"]["storage"]))
        else:
            if d["metadata"].pop("resourceVersion") != x["metadata"].get("resourceVersion"):
                self.no(409, "the object has been modified")
            if e := self.fails.pop("patch", None):
                self.no(422, e)
            x["metadata"]["resourceVersion"] = str(next(self.n))
        merge(x, d)
        s = x["spec"]
        if kind == "virtualmachines":
            self.sound(s["template"]["spec"])
        return x

    def sound(self, s):
        """What its webhook looks at."""
        dev = s["domain"]["devices"]
        assert sorted(y["name"] for y in dev["disks"]) == sorted(y["name"] for y in s["volumes"]) and sorted(y["name"] for y in dev["interfaces"]) == sorted(y["name"] for y in s["networks"])
        assert len({y["name"] for y in dev["disks"]}) == len(dev["disks"])

    def create(self, kind, l, ns, d):
        md = d["metadata"]
        n = md.get("name") or md["generateName"] + f"{next(self.n):05}"
        if f"{ns}/{n}" in l:
            self.no(409, f'{kind} "{n}" already exists')
        if kind in ("persistentvolumeclaims", "datavolumes"):
            assert (kind == "datavolumes") == self.cdi
            s = d["spec"]["storage"] if self.cdi else d["spec"]
            if self.cdi:
                l[f"{ns}/{n}"] = d
            self.claim(ns, n, s["resources"]["requests"]["storage"], s["storageClassName"])
            return d
        if kind == "virtualmachines":
            if e := self.fails.pop(kind, None):
                self.no(422, e)
            self.sound(d["spec"]["template"]["spec"])
            l[f"{ns}/{n}"] = dict(d, metadata=dict(md, uid=U(), resourceVersion="1"), status=dict(printableStatus="Stopped"))
            return d
        v = l[f"{ns}/{n}"] = dict(d, metadata=dict(name=n, namespace=ns, creationTimestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())), status={})
        e = self.fails.pop(kind, None)
        if kind == "virtualmachinesnapshots":
            assert d["spec"]["source"]["apiGroup"] == "kubevirt.io"
            self.soon(.5, lambda: v["status"].update(dict(phase="Failed", error=dict(message=e)) if e else dict(phase="Succeeded", readyToUse=True, creationTime=v["metadata"]["creationTimestamp"])))
        else:
            assert self.vms[f"{ns}/{d['spec']['target']['name']}"]["status"]["printableStatus"] == "Stopped" and f"{ns}/{d['spec']['virtualMachineSnapshotName']}" in self.snaps
            self.soon(.5, lambda: v["status"].update(dict(conditions=[dict(type="Failure", status="True", message=e)]) if e else dict(complete=True)))
        return v
