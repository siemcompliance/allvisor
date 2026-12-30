"""Proxmox permissions and writes over HTTPS, with its access control rules: the token can do no more than its user."""
import email
import email.policy
import hashlib
import json
import re
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

import test_config as tc
import test_vm as tm
import test_prepare as tp
from test_prepare import watcher  # noqa: F401

AUDITOR = {"Sys.Audit", "Datastore.Audit", "VM.Audit", "Pool.Audit", "SDN.Audit", "Mapping.Audit"}
TOK, SEC = "panel@pve!migration", "s-1"


class PX(tp.API):
    def prepare(demo):
        PX.demo, PX.e, PX.used_ones, PX.isos = demo, demo.initial(), [], {}
        PX.roles = {"PVEAuditor": AUDITOR}
        PX.acl = {("/", "PVEAuditor", q): 1 for q in ("panel@pve", TOK)}

    def privs(q, path):
        parts, r = [x for x in path.split("/") if x], set()
        for n in range(len(parts) + 1):        # the most specific replaces what is inherited
            p = "/" + "/".join(parts[:n])
            new_ones = [PX.roles[role] for (a, role, who), h in PX.acl.items() if a == p and who == q and (h or p == path)]
            r = set().union(*new_ones) if new_ones else r
        return r

    def can(path):
        return PX.privs(TOK, path) & PX.privs("panel@pve", path)

    def body(self):
        self.file = None
        type = self.headers.get("Content-Type") or ""
        if "multipart" not in type:
            return super().body()
        n = int(self.headers["Content-Length"])
        m = email.message_from_bytes(f"Content-Type: {type}\r\n\r\n".encode() + self.rfile.read(n), policy=email.policy.HTTP)
        parts = [(p.get_param("name", header="content-disposition"), p.get_filename(), p.get_payload(decode=True)) for p in m.iter_parts()]
        assert parts[-1][1], "the file must go last"
        self.file = parts[-1][1:]
        return urlencode({k: v.decode() for k, _, v in parts[:-1]})

    def everything(self):
        u = urlsplit(self.path)
        d = {k: v[0] for k, v in parse_qs(u.query + "&" + self.body(), keep_blank_values=True).items()}
        r = unquote(u.path).removeprefix("/api2/json")
        ok = lambda x=None: self.reply(200, json.dumps(x if isinstance(x, dict) and "data" in x else {"data": x}))
        if r == "/access/ticket":
            good = d["username"] == "root@pam" and d["password"] == tp.ROOT
            return ok(dict(ticket="PVE:root@pam:1", username="root@pam", CSRFPreventionToken="c")) if good else self.reply(401, "", "authentication failure")
        if not self.headers.get("Authorization"):
            if unquote(self.headers.get("Cookie") or "") != "PVEAuthCookie=PVE:root@pam:1" or self.command != "GET" and self.headers.get("CSRFPreventionToken") != "c":
                return self.reply(401, "", "No ticket")
            if r == "/access/roles" and self.command == "GET":
                return ok([dict(roleid=k, privs=",".join(v)) for k, v in PX.roles.items()])
            if r.startswith("/access/roles"):
                n = d.get("roleid") or r.split("/")[-1]
                if (self.command == "POST") == (n in PX.roles):
                    return self.reply(500, "", f"role '{n}'")
                PX.roles[n] = set(re.split("[, ]+", d["privs"]))
                return ok()
            if r == "/access/acl" and self.command == "PUT":
                k = (d["path"], d["roles"], d.get("users") or d["tokens"])
                if k[1] not in PX.roles or k[2] not in ("panel@pve", TOK):
                    return self.reply(500, "", "no such user, token or role")
                PX.acl.pop(k, None) if d.get("delete") else PX.acl.update({k: int(d["propagate"])})
                return ok()
            return self.reply(501, "", "Method not implemented")
        if self.headers["Authorization"] != f"PVEAPIToken={TOK}={SEC}":
            return self.reply(401, "", "invalid token value!")
        if r == "/access/permissions":
            return ok({d["path"]: {p: 1 for p in PX.can(d["path"])}})
        if self.command != "GET":
            PX.used_ones.append((self.command, r))
            node = re.match(r"/nodes/[^/]+", r)
            where, priv = ("/", "Sys.Modify") if "/disks/" in r else (node[0], "Sys.Modify") if node else ("/storage", "Datastore.Allocate")
            vm = re.match(r"/nodes/[^/]+/(?:qemu|lxc)(?:/(\d+))?(.*)", r)
            if vm:      # the permissions each call asks for in PVE/API2/Qemu.pm
                where = f"/vms/{vm[1] or d.get('vmid')}"
                priv = "VM.Allocate" if not vm[2] else "VM.PowerMgmt" if "/status/" in vm[2] else "VM.Console" if "vnc" in vm[2] else "VM.Snapshot" if "/snapshot" in vm[2] else "VM.Config.Disk"
            if re.search("/storage/[^/]+/upload$", r) or "/content/" in r:
                where, priv = "/storage/" + r.split("/")[4], "Datastore.AllocateTemplate"
            if priv not in PX.can(where):
                return self.reply(403, "", f"Permission check failed ({where}, {priv})")
        PX.e["permissions"] = ["network", "storage_name", "disks", "vm", "iso"]        # access control has already decided here
        try:
            if self.file:
                PX.isos[self.file[0]] = self.file[1]
                PX.checksums = d.get("checksum") == hashlib.sha256(self.file[1]).hexdigest()
                PX.e.setdefault("isos", {})[f"{r.split('/')[4]}:iso/{self.file[0]}"] = len(self.file[1])
                x = None
            else:
                x = PX.demo._serve(PX.e, self.command, r, d)
        except Exception as e:
            return self.reply(500, "", str(e))
        ok(x)
    do_GET = do_POST = do_PUT = do_DELETE = everything


def test_permissions_and_writes(panel, admin, watcher, monkeypatch, tmp_path):     # noqa: F811
    monkeypatch.syspath_prepend(tc.__file__.rsplit("/", 2)[0])
    monkeypatch.setenv("ALLVISOR_DATA", str(tmp_path))
    from app.demo import pve
    PX.prepare(pve)
    s = tp.serve_up(PX, "127.0.0.1")
    x = dict(type="proxmox", address="127.0.0.1", port=s.server_address[1])
    x["fingerprint"] = admin("connections/identity", x)["fingerprint"]
    i = admin("connections", dict(x, name="px", user=TOK, secret_value=SEC))["id"]
    NODE, ini = dict(node="pve-demo"), dict(PX.acl)
    bridge = dict(kind="bridge", name="vmbr1", ports=["enp2s0"], **NODE)
    assert not any(tc.cfg(admin, i)["permissions"].values())
    assert "can only read" in tc.no(admin, i, "network_create", **bridge)
    r = admin(f"connections/{i}/permissions", dict(root_password="bad_one"), wait=502)
    assert "password" in r["error"] and PX.acl == ini and set(PX.roles) == {"PVEAuditor"}
    for _ in "ab":          # repeating it breaks nothing
        assert all(admin(f"connections/{i}/permissions", dict(root_user="root@pam", root_password=tp.ROOT))["has"].values())
    assert PX.can("/nodes/pve-demo") == {"Sys.Audit", "Sys.Modify", "Datastore.Audit", "Datastore.Allocate", "Datastore.AllocateSpace", "Datastore.AllocateTemplate"}
    assert PX.can("/storage/x") == PX.can("/nodes/pve-demo")
    assert PX.can("/vms/100") == set(pve.VM_PRIV.split(",")) and PX.can("/sdn/zones/localnetwork/vmbr1") == {"SDN.Audit", "SDN.Use"} and PX.can("/access") == AUDITOR and PX.can("/") == AUDITOR | {"Sys.Modify"}
    tc.perform(admin, i, "network_create", **bridge)
    tc.perform(admin, i, "network_edit", name="vmbr1", ports=["enp2s0", "enp3s0"], mtu=9000, remark="Más ñ & = +", **NODE)
    v = {q["name"]: q for q in tc.cfg(admin, i)["nodes"][0]["networks"]}["vmbr1"]
    assert v["comments"].strip() == "Más ñ & = +" and v["ports"] == ["enp2s0", "enp3s0"] and int(v["mtu"]) == 9000
    tc.perform(admin, i, "nfs_create", name="nas", server_name="10.0.30.20", path="/volumen1/vm", content=["images"])
    dk = {q["path"]: q for q in tc.cfg(admin, i)["nodes"][0]["disks"]}["/dev/sda"]
    tc.perform(admin, i, "disk_create", name="ssd", disk=dk["id"], mode="directory", **NODE)
    tc.perform(admin, i, "storage_remove", name="nas")
    tc.perform(admin, i, "network_delete", name="vmbr1", **NODE)
    tm.proxmox_life(admin, i)
    # they are withdrawn between reviewing and applying: nothing changes
    c = admin(f"connections/{i}/changes", dict(op="network_create", data=bridge))
    assert not any(admin(f"connections/{i}/permissions", dict(root_password=tp.ROOT, remove=True))["has"].values())
    assert PX.acl == ini
    n = len(PX.used_ones)
    admin(f"changes/{c['id']}/apply", {}, wait=400)
    assert len(PX.used_ones) == n
    s.shutdown()
    tp.no_trace(panel, watcher)
