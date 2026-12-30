"""HA against simulated ESXi hosts over real SSH: heartbeat on the datastore, network cut with iptables and a fake Redfish controller.

Needs Linux, root, sshd, iptables and openssl. Uses 127.0.1.1 to 127.0.1.3, ports 22 and 8443.
"""
import base64
import json
import os
import shutil
import subprocess
import tempfile
import time

import pytest

import test_prepare as tp

pytestmark = tp.lab_only
if shutil.which("iptables") is None:
    pytest.skip("no iptables", allow_module_level=True)

ESXCLI = r"""#!/bin/bash
case "$*" in
  *"vm process list"*) echo "ConfigFile,CartelID,DisplayName,"
    for p in /vmfs/volumes/uuid-*/*/*.vmx.pid; do [ -e "$p" ] && [ "$(cat "${p%.pid}.host" 2>/dev/null)" = "$(cat /simhost/name)" ] && echo "\"${p%.pid}\",1,x,"; done; exit 0;;
  *"memory get"*) echo "   Physical Memory: 34359738368 Bytes";;
  *"platform get"*) echo "   Vendor Name: ACME"; echo "   Serial Number: SN-$(cat /simhost/name)";;
  *"filesystem list"*) echo "Free,Size,Type,UUID,VolumeName,"; for l in /vmfs/volumes/*; do [ -L $l ] && echo "9000000000,90000000000,VMFS-6,$(readlink $l),$(basename $l),"; done; true;;
  *"cpu list"*) echo "Brand,Family,Model,Stepping,"; for i in 1 2 3 4; do echo "Xeon,6,85,7,"; done;;
  *) exec python3 /simbin/fake-esxcli/esxcli "$@";;
esac
"""
# the real vim-cmd asks "moved or copied?" when powering on at another server: the simulator does it if "ask" exists
VIMCMD = r"""#!/bin/bash
[ "$1" = vmsvc/power.on ] && P=$(python3 -c "import json;print(json.load(open('/simhost/inv.json'))['vms']['$2']['path'])")
python3 /simbin/real/vim-cmd "$@"; rc=$?
[ -n "$P" ] && [ $rc = 0 ] && cat /simhost/name > "$P.host"
exit $rc
"""


class Host(tp.ESXi):
    def __init__(self, d, n, password):
        super().__init__(d, f"h{n}", 22, "password", False)
        self.ip, self.common, self.fall = f"127.0.1.{n}", f"{d}/common", False
        c = open(f"{self.d}/etcssh/sshd_config").read()
        open(f"{self.d}/etcssh/sshd_config", "w").write(c + f"ListenAddress {self.ip}\n")
        open(self.keys, "a").write("\n" + password + "\n")
        os.makedirs(self.common, exist_ok=True)
        os.makedirs(f"{self.d}/vol/volumes/uuid-s")
        os.symlink("uuid-s", f"{self.d}/vol/volumes/{'common' if n != 2 else 'san'}")      # same storage, another name
        os.makedirs(f"{self.d}/bin/real")
        for t in ("vim-cmd",):
            shutil.move(f"{self.d}/bin/{t}", f"{self.d}/bin/real/{t}")
        shutil.copy(tp.LAB + "/guest.py", f"{self.d}/bin/guest.py")
        for t, x in (("esxcli", ESXCLI), ("vim-cmd", VIMCMD)):
            open(f"{self.d}/bin/{t}", "w").write(x)
            os.chmod(f"{self.d}/bin/{t}", 0o755)

    def power_on(self):
        self.fall = False
        d = self.d
        self.p = subprocess.Popen(["unshare", "-m", "-p", "-f", "--kill-child", "sh", "-c", f"""mkdir -p /vmfs /simhost /simbin; touch /simlog
mount -t proc proc /proc; mount --bind {d}/vol /vmfs; mount --bind {self.common} /vmfs/volumes/uuid-s
mount --bind {d}/sim /simhost; mount --bind {d}/bin /simbin; mount --bind {d}/shadow /etc/shadow; mount --bind {d}/etcssh /etc/ssh
exec /usr/sbin/sshd -D -E {d}/sshd.log -f /etc/ssh/sshd_config"""])
        time.sleep(.7)

    def no_power(self, locked=0):
        """SSH, the heartbeat and the VMs die. The locks on their files expire after "locked" seconds."""
        self.fall = True
        self.power_off()
        subprocess.run(["iptables", "-A", "INPUT", "-d", self.ip, "-j", "DROP"], check=True)
        mine = f"h{self.ip[-1]}"
        import threading

        def release():
            for r, _, fs in os.walk(self.common):
                for f in fs:
                    if f.endswith(".vmx.host") and open(f"{r}/{f}").read().strip() == mine and os.path.exists(f"{r}/{f[:-5]}.pid"):
                        os.remove(f"{r}/{f[:-5]}.pid")
        p = f"{self.d}/sim/inv.json"
        if os.path.exists(p):
            i = json.load(open(p))
            for v in i["vms"].values():
                v["state"] = "Powered off"
            json.dump(i, open(p, "w"))
        t = threading.Timer(locked, release)
        t.daemon = True     # otherwise, pytest does not finish until it expires
        t.start()

    def cut(self):
        """Is the rule there? None if iptables could not say: any code other than 0 and 1 is a fault, not a "no"."""
        r = subprocess.run(["iptables", "-w", "5", "-C", "INPUT", "-d", self.ip, "-j", "DROP"], capture_output=True)
        return {0: True, 1: False}.get(r.returncode)

    def network(self, yes):
        rule = ["INPUT", "-d", self.ip, "-j", "DROP"]
        for _ in range(20):         # another program may be changing the rules at the same time: what counts is how it ends
            subprocess.run(["iptables", "-w", "5", "-D" if yes else "-A", *rule], capture_output=True)
            if self.cut() == (not yes):
                return
            time.sleep(.2)
        raise RuntimeError("iptables does not obey")

    def order(self, c):
        return subprocess.run(["nsenter", "-t", str(self._inside()), "-m", "-p", "env", "PATH=/simbin:/usr/bin:/bin", "sh", "-c", c], capture_output=True, text=True, check=True).stdout

    def _inside(self):
        return int(subprocess.run(["pgrep", "-P", str(self.p.pid)], capture_output=True, text=True).stdout.split()[0])


class BMC(tp.API):
    host, state, seen_ones, stubborn = {}, {}, [], False

    def everything(self):
        d = self.body()
        h = BMC.host[self.server.server_address[0]]
        if self.headers.get("Authorization") != "Basic " + base64.b64encode("ha:se&cr'eto".encode()).decode():
            return self.reply(401, "{}")
        r = self.path.rstrip("/")
        ok = lambda x: self.reply(200, json.dumps(x), Content_Type="application/json")
        if r == "/redfish/v1/Systems":
            return ok(dict(Members=[{"@odata.id": "/redfish/v1/Systems/1"}]))
        if r == "/redfish/v1/Systems/1" and self.path[-1] != "/":      # like iLO: redirects to the path with a trailing slash
            return self.reply(308, "", Location="/redfish/v1/Systems/1/")
        if r == "/redfish/v1/Systems/1":
            return ok(dict(PowerState="On" if BMC.stubborn or not h.fall else "Off", Manufacturer="ACME", Model="R1", SerialNumber="PLATE-9", SKU=f"sn-h{h.ip[-1]}",
                           Actions={"#ComputerSystem.Reset": dict(target="/redfish/v1/Systems/1/Actions/ComputerSystem.Reset")}))
        if r.endswith("ComputerSystem.Reset") and self.command == "POST":
            BMC.seen_ones.append((h.ip, json.loads(d)["ResetType"]))
            if not h.fall and not BMC.stubborn:
                h.no_power()
            return self.reply(204, "")
        self.reply(404, "{}")
    do_GET = do_POST = everything


@pytest.fixture(scope="module", autouse=True)
def fast():
    os.environ["ALLVISOR_HA_CYCLE"] = "2"
    yield
    del os.environ["ALLVISOR_HA_CYCLE"]


@pytest.fixture(scope="module")
def lab(panel, admin):
    d = tempfile.mkdtemp(prefix="lab-", dir="/tmp")
    os.chmod(d, 0o755)
    hs = [Host(d, n, admin("ssh-key")["key"]) for n in (1, 2, 3)]
    BMC.host = {h.ip.replace("127.0.1", "127.0.2"): h for h in hs}
    srv = [tp.serve_up(BMC, ip, 8443) for ip in BMC.host]
    for h in hs:
        h.power_on()
    yield hs
    for h in hs:
        h.power_off()
        for _ in "abc":
            h.network(True)
    for s in srv:
        s.shutdown()
    shutil.rmtree(d, ignore_errors=True)


def vm(h, n):
    D = f"/vmfs/volumes/common/{n}"
    i = h.order(f"""mkdir '{D}'; cd '{D}'; printf 'displayName = "{n}"\\nmemSize = "2048"\\nscsi0:0.present = "TRUE"\\nscsi0:0.fileName = "vm.vmdk"\\nethernet0.present = "TRUE"\\nethernet0.networkName = "VM Network"\\n' > vm.vmx
echo 'RW 100 VMFS "vm-flat.vmdk"' > vm.vmdk; touch vm-flat.vmdk; vim-cmd solo/registervm '{D}/vm.vmx'""").split()[-1]
    h.order(f"vim-cmd vmsvc/power.on {i} >/dev/null 2>&1")


def wait_for(f, t=150, what=None):
    finish = time.time() + t
    while time.time() < finish:
        if x := f():
            return x
        time.sleep(.5)
    raise AssertionError(what and what())


def test_ha_over_ssh(panel, admin, lab):
    a, b, c = lab
    vm(a, "mail ñ")
    vm(a, "web, with comma")
    ids = {}
    for h in lab:
        x = dict(type="esxi", address=h.ip, port=22)
        ids[h] = admin("connections", dict(x, name=f"h{h.ip[-1]}", fingerprint=admin("connections/identity", x)["fingerprint"]))["id"]
    assert not [x["error"] for x in admin("connections") if x["error"]]
    cen = admin("datacenters", dict(name="C"))["id"]
    k = admin("clusters", dict(name="K", datacenter_id=cen))["id"]
    for i in ids.values():
        admin(f"connections/{i}/locate", dict(cluster_id=k))
    # controller: another server's is rejected, and the password does not go out if the certificate is not the confirmed one
    B = lambda h, **m: dict(address=h.ip.replace("127.0.1", "127.0.2"), port=8443, user="ha", password="se&cr'eto", fingerprint=admin("bmc/identity", dict(address=h.ip.replace("127.0.1", "127.0.2"), port=8443))["fingerprint"], **m)
    assert "another machine" in admin(f"connections/{ids[a]}/bmc", B(b), wait=409)["error"]
    assert "certificate" in admin(f"connections/{ids[a]}/bmc", {**B(a), "fingerprint": "AA"}, wait=502)["error"]
    assert "rejected" in admin(f"connections/{ids[a]}/bmc", {**B(a), "password": "x"}, wait=502)["error"]
    for h in lab:
        assert admin(f"connections/{ids[h]}/bmc", B(h))["state"] == "On"
    assert not panel.stored("se&cr'eto")
    admin(f"ha/{k}", dict(mode="confirm", wait=60))
    wait_for(lambda: all(r["ok"] for r in admin(f"ha/{k}")["requirements"]), what=lambda: [r for r in admin(f"ha/{k}")["requirements"] if not r["ok"]])
    admin(f"ha/{k}", dict(mode="auto", wait=60))
    where = lambda: {n: [h.ip[-1] for h in lab if not h.fall and n in h.order("esxcli --formatter=csv vm process list")] for n in ("mail ñ", "web, with comma")}
    assert where() == {"mail ñ": ["1"], "web, with comma": ["1"]}

    # 1. h1's network is cut, but it is still on and writing its heartbeat: it is not powered off and nothing is started
    a.network(False)
    x = wait_for(lambda: next((i for i in admin("ha/alerts")), None))
    assert x["verdict"] == "isolated", x
    time.sleep(5)
    assert where() == {"mail ñ": ["1"], "web, with comma": ["1"]} and not BMC.seen_ones
    a.network(True)
    wait_for(lambda: not admin("ha/alerts"))

    # 2. It really goes down. Its files stay locked for 12 s and h2/h3 ask whether the VM has been moved
    for h in (b, c):
        open(f"{h.d}/sim/ask", "w").write("Virtual machine message 77:\nmsg.uuid.altered:\n0. button.uuid.cancel (Cancel)\n1. button.uuid.movedTheVM (I Moved It)\n2. button.uuid.copiedTheVM (I Copied It) [default]\n")
    a.no_power(locked=12)
    y = wait_for(lambda: next((i for i in admin(f"ha/{k}")["incidents"] if i["state"] in ("done", "partial")), None), what=lambda: (admin(f"ha/{k}"), BMC.seen_ones, [os.listdir(h.d + "/sim") for h in lab]))
    assert y["state"] == "done" and y["verdict"] == "down" and y["off_state"] == "controller", y
    r = where()
    assert all(len(v) == 1 and v != ["1"] for v in r.values()), r
    assert any(os.path.exists(f"{h.d}/sim/ans") and open(f"{h.d}/sim/ans").read() == "1" for h in (b, c))      # "I moved it"

    # 3. h1 comes back: they are removed from its inventory and nothing else moves
    a.network(True)
    a.power_on()
    wait_for(lambda: not admin("ha/alerts"))
    assert ".vmx" not in a.order("vim-cmd vmsvc/getallvms") and where() == r
    BMC.seen_ones.clear()

    # 4. The controller says yes, but the server does not power off: nothing is started and a person decides
    wait_for(lambda: all(q["ok"] for q in admin(f"ha/{k}")["requirements"]))
    BMC.stubborn = True
    v = b if ["2"] in r.values() else c
    before = where()
    v.no_power(locked=9999)
    wait_for(lambda: next((i for i in admin("ha/alerts") if "does not confirm" in (i["reason"] or "")), None), 200)
    others = {n: s for n, s in where().items() if s}
    assert all(before[n] == s for n, s in others.items()) and set(BMC.seen_ones) == {(v.ip, "ForceOff")}
    BMC.stubborn = False
    v.network(True)
    v.power_on()
    wait_for(lambda: not admin("ha/alerts"))
    # when HA is turned off no trace of the heartbeat is left
    admin(f"ha/{k}", dict(mode="off", wait=60))
    assert not os.path.exists(a.common + "/.panel-ha"), os.listdir(a.common + "/.panel-ha")
    assert not glob_on()


def glob_on():
    return [f for f in os.listdir("/tmp") if f.startswith("panel-ha-") and f.endswith((".on", ".pid"))]
