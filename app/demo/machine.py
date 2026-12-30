"""Network, disks and storage array of the fake ESXi hosts. State lives in JSON files, so changes are really visible.

vmnic0 is wired to the management network and vmnic1 to another one: if management ends up on vmnic1, the server stops responding,
just as a real one would. That makes the rollback visible.
"""
import json
import os
import re
import sys
import time

DIR = os.environ.get("ALLVISOR_DEMO", "")
GB = 10**9
GUID = "AA31E02A400F11DB9590000C2911D1B8"
ARRAYS = {"10.0.30.10:3260": ("iqn.2020-01.demo:array", None), "10.0.30.11:3260": ("iqn.2020-01.demo:array-chap", "panel")}
NFS = {"10.0.30.20": ["/volumen1/vm", "/volumen1/iso"]}


def network(n):
    return dict(
        vsw={"vSwitch0": dict(mtu=1500, up=["vmnic0"], act=["vmnic0"], res=[], lb="srcport"), "vSwitch1": dict(mtu=1500, up=["vmnic2"], act=["vmnic2"], res=[], lb="srcport")},
        pg={"Management Network": ["vSwitch0", 0], "VM Network": ["vSwitch0", 0], "Production": ["vSwitch1", 20]},
        vmk={"vmk0": dict(pg="Management Network", mtu=1500, type="static", ip=f"10.0.10.1{n}", more="255.255.255.0", tags=["Management"])},
        nic={"vmnic0": dict(cable="management", speedText=1000, fixed=None), "vmnic1": dict(cable="storage_name", speedText=10000, fixed=None), "vmnic2": dict(cable="vm", speedText=10000, fixed=None), "vmnic3": dict(cable=None, speedText=0, fixed=None)},
        iscsi=dict(on=False, dst=[], chap={}), nfs={}, out=[], views=[])


def disks(n):
    """A server's local disks. The array's disks are common."""
    d = lambda **k: dict(dict(label="gpt", parts=[], fs=None, local=True, ssd=True, arr=False, tr="sas", lun=0, dst=None, model="SAS SSD"), **k)
    return {f"t10.DEMO_BOOT_{n}": d(total=120 * GB, arr=True, parts=[[i, 2048 * i, 2048 * i + 999, "x"] for i in range(1, 6)], model="M.2 BOOT", tr="sata"),
            f"naa.5000demo000000{n}1": d(total=2000 * GB, parts=[[1, 2048, 3906249966, GUID]], fs=dict(name="demo-local", uuid=f"uuid-esxi-demo-{n}")),
            f"naa.5000demo000000{n}2": d(total=960 * GB, label="unknown")}


def commons():
    d = lambda **k: dict(dict(label="unknown", parts=[], fs=None, local=False, ssd=False, arr=False, model="ARRAY Volume"), **k)
    c, h = ARRAYS["10.0.30.10:3260"][0], ARRAYS["10.0.30.11:3260"][0]
    return {"naa.6000demo0000000000a0": d(total=2000 * GB, label="gpt", parts=[[1, 2048, 3906249966, GUID]], fs=dict(name="demo-shared", uuid="uuid-common"), tr="fc", lun=0, dst=None),
            "naa.6000demo0000000000b1": d(total=3000 * GB, tr="iscsi", lun=1, dst=c),
            "naa.6000demo0000000000b2": d(total=1000 * GB, tr="iscsi", lun=2, dst=c, data=True),
            "naa.6000demo0000000000b3": d(total=500 * GB, tr="iscsi", lun=3, dst=c, label="gpt", parts=[[1, 2048, 976562174, "other_one"]]),
            "naa.6000demo0000000000c1": d(total=1500 * GB, tr="iscsi", lun=1, dst=h)}


def create(dir_, hosts):
    all_items = commons()
    for h in hosts:
        n = h[-1]
        json.dump(network(n), open(f"{dir_}/{h}/network.json", "w"))
        all_items.update(disks(n))
    os.makedirs(f"{dir_}/disks")
    for i, x in all_items.items():
        with open(f"{dir_}/disks/{i}", "wb") as f:
            f.truncate(x["total"])
            if x.get("data"):
                f.seek(1080)
                f.write(b"\x53\xef a file system from another machine")
    json.dump(all_items, open(f"{dir_}/disks.json", "w"))


class State:
    """Loads and saves under a lock, so that two commands at once do not overwrite each other."""
    def __init__(self, host):
        self.f = [f"{DIR}/{host}/network.json", f"{DIR}/disks.json"]

    def __enter__(self):
        import fcntl      # Windows does not have it, and does not have the demonstration either
        self.c = open(f"{DIR}/latch-machine", "w")
        fcntl.flock(self.c, fcntl.LOCK_EX)
        self.r, self.d = [json.load(open(f)) for f in self.f]
        return self

    def __exit__(self, t, *a):
        if t is None:
            for f, x in zip(self.f, (self.r, self.d)):
                json.dump(x, open(f + ".tmp", "w"))
                os.replace(f + ".tmp", f)
        self.c.close()


def link(n):
    return bool(n["cable"]) and n["fixed"] in (None, n["speedText"])


def reachable(host):
    """Does management traffic arrive through the right NIC, without VLAN and with its IP?"""
    r = json.load(open(f"{DIR}/{host}/network.json"))
    v = r["vmk"].get("vmk0")
    if not v or v["pg"] not in r["pg"]:
        return False
    sw, vlan = r["pg"][v["pg"]]
    s = r["vsw"].get(sw)
    alive_all = [u for u in (s["act"] + s["res"] if s else []) if u in s["up"] and link(r["nic"][u])]
    return vlan == 0 and bool(alive_all) and r["nic"][alive_all[0]]["cable"] == "management"


def visible(e, host):
    n = host[-1]
    return {i: x for i, x in e.d.items() if (x["local"] and (f"_{n}" == i[-2:] or i[-2] == n)) or (not x["local"] and (not x["dst"] or x["dst"] in e.r["views"]))}


def mount(e, host):
    """Leaves in volumes/ one link per datastore the server sees and has mounted."""
    v = f"{DIR}/{host}/volumes"
    there_is = {x["fs"]["name"]: x["fs"]["uuid"] for x in visible(e, host).values() if x["fs"] and x["fs"]["name"] not in e.r["out"]}
    there_is.update({k: x["uuid"] for k, x in e.r["nfs"].items()})
    for n in os.listdir(v):
        if n not in there_is:
            os.unlink(f"{v}/{n}")
    for n, u in there_is.items():
        os.makedirs(f"{DIR}/ds/{u}", exist_ok=True)
        if not os.path.islink(f"{v}/{n}"):
            os.symlink(f"{DIR}/ds/{u}", f"{v}/{n}")


AS_CSV = True


def csv(head, rows):
    if not AS_CSV:      # the default format: one block per item
        for f in rows:
            x = dict(zip(head, f))
            print(x.get("RuntimeName") or x.get("Device") or x["Name"])
            for k, v in x.items():
                print("   " + re.sub(r"(?<=[a-z])(?=[A-Z])", " ", k) + ": " + (", ".join(v) if isinstance(v, list) else str(v).lower() if isinstance(v, bool) else str(v)))
            print()
        return
    print(",".join(head) + ",")
    for f in rows:
        print(",".join('"' + ";".join(x).replace(";", ",") + '"' if isinstance(x, list) else str(x).lower() if isinstance(x, bool) else str(x) for x in f) + ",")


SHORT_ONES = {"i": "interface-name", "p": "portgroup-name", "v": "vswitch-name", "u": "uplink-name", "m": "mtu", "t": "type", "I": "ipv4", "N": "netmask", "A": "adapter", "a": "a", "s": "s", "l": "l", "n": "n", "S": "S", "D": "D"}


def esxcli(host, A):
    global AS_CSV
    AS_CSV = "--formatter=csv" in A
    A = [a for a in A if not a.startswith("--formatter")]
    pal = []
    while A and not A[0].startswith("-"):
        pal.append(A.pop(0))
    o, i = {}, 0
    while i < len(A):
        k = A[i]
        if k.startswith("--"):
            k, _, v = k[2:].partition("=")
        else:
            k, v = SHORT_ONES[k[1]], ""
            if i + 1 < len(A) and not A[i + 1].startswith("-"):
                i += 1
                v = A[i]
        o[k] = v
        i += 1
    c = " ".join(pal)
    av = f"{DIR}/{host}/breakdown"
    if os.path.exists(av) and (t := open(av).read()) and t in c:
        sys.exit("Simulated failure: " + c)
    if "rescan" in c or "rediscover" in c:
        time.sleep(0.6)
    with State(host) as e:
        r = _command_text(e, host, c, o)
    if r is None:
        sys.exit("command not simulated: esxcli " + c)


def _command_text(e, host, c, o):
    r, V, P, K = e.r, e.r["vsw"], e.r["pg"], e.r["vmk"]
    on = r["iscsi"]["on"]
    sw, pg, vk = o.get("vswitch-name"), o.get("portgroup-name"), o.get("interface-name")
    no = lambda t: sys.exit(t + " (simulated)")
    if c == "network vswitch standard list":
        csv(["Name", "MTU", "Uplinks", "Portgroups"], [[n, x["mtu"], x["up"], [p for p, y in P.items() if y[0] == n]] for n, x in V.items()])
    elif c == "network vswitch standard portgroup list":
        csv(["ActiveClients", "Name", "VLANID", "VirtualSwitch"], [[sum(v["pg"] == n for v in K.values()), n, x[1], x[0]] for n, x in P.items()])
    elif c == "network vswitch standard policy failover get":
        x = V[sw]
        print(f"   Load Balancing: {x['lb']}\n   Network Failure Detection: link\n   Notify Switches: true\n   Failback: true\n   Active Adapters: {', '.join(x['act'])}\n"
              f"   Standby Adapters: {', '.join(x['res'])}\n   Unused Adapters: {', '.join(u for u in x['up'] if u not in x['act'] + x['res'])}")
    elif c == "network vswitch standard policy failover set":
        x = V[sw]
        act = [u for u in o.get("a", "").split(",") if u]
        res = [u for u in o.get("s", "").split(",") if u] if "s" in o else [u for u in x["res"] if u not in act]
        if set(act + res) - set(x["up"]):
            no("Uplink not found")
        x.update(act=act, res=res, lb={"portid": "srcport", "mac": "srcmac"}.get(o.get("l"), o.get("l") or x["lb"]))
    elif c == "network vswitch standard add":
        sw in V and no("A vswitch with this name already exists")
        V[sw] = dict(mtu=1500, up=[], act=[], res=[], lb="srcport")
    elif c == "network vswitch standard remove":
        any(x[0] == sw for x in P.values()) and no("Virtual switch in use")
        V.pop(sw)
    elif c == "network vswitch standard set":
        V[sw]["mtu"] = int(o["mtu"])
    elif c == "network vswitch standard uplink add":
        u = o["uplink-name"]
        any(u in x["up"] for x in V.values()) and no("Uplink already exists")
        V[sw]["up"].append(u)
        V[sw]["act"].append(u)
    elif c == "network vswitch standard uplink remove":
        for k in ("up", "act", "res"):
            V[sw][k] = [u for u in V[sw][k] if u != o["uplink-name"]]
    elif c == "network vswitch standard portgroup add":
        pg in P and no("A portgroup with the name already exists")
        P[pg] = [sw, 0]
    elif c == "network vswitch standard portgroup remove":
        any(v["pg"] == pg for v in K.values()) and no("Portgroup in use")
        P.pop(pg)
    elif c == "network vswitch standard portgroup set":     # here -v is the VLAN
        P[pg][1] = int(sw)
    elif c == "network ip interface list":
        csv(["Name", "MACAddress", "Enabled", "Portset", "Portgroup", "VDSName", "MTU"], [[n, "00:50:56:00:00:0" + n[-1], True, P[v["pg"]][0], v["pg"], "N/A", v["mtu"]] for n, v in K.items()])
    elif c == "network ip interface ipv4 get":
        csv(["AddressType", "DHCPDNS", "IPv4Address", "IPv4Broadcast", "IPv4Netmask", "Name"], [[v["type"].upper(), False, v["ip"], "", v["more"], n] for n, v in K.items()])
    elif c == "network ip interface add":
        pg not in P and no("Portgroup not found")
        K[vk] = dict(pg=pg, mtu=int(o.get("mtu", 1500)), type="none", ip="", more="", tags=[])
    elif c == "network ip interface remove":
        K.pop(vk)
    elif c == "network ip interface set":
        K[vk]["mtu"] = int(o["mtu"])
    elif c == "network ip interface ipv4 set":
        K[vk].update(dict(type="dhcp", ip="10.0.99.50", more="255.255.255.0") if o["type"] == "dhcp" else dict(type="static", ip=o["ipv4"], more=o["netmask"]) if o["type"] == "static" else dict(type="none", ip="", more=""))
    elif c == "network ip interface tag get":
        print("   Tags: " + ", ".join(K[vk]["tags"]))
    elif c == "network ip interface tag add":
        K[vk]["tags"].append(o["type"])
    elif c == "network nic list":
        csv(["Name", "PCIDevice", "Driver", "AdminStatus", "LinkStatus", "Speed", "Duplex", "MACAddress", "MTU", "Description"],
            [[n, f"0000:0{i}:00.0", "ixgben" if x["speedText"] == 10000 else "igbn", "Up", "Up" if link(x) else "Down", x["speedText"] if link(x) else 0, "Full" if link(x) else "Half", f"3c:ec:ef:00:0{host[-1]}:0{i}",
              next((v["mtu"] for v in V.values() if n in v["up"]), 1500), "Simulated 10 GbE NIC" if x["speedText"] == 10000 else "Simulated 1 GbE NIC"] for i, (n, x) in enumerate(r["nic"].items())])
    elif c == "network nic get":
        print(f"   Auto Negotiation: {str(r['nic'][o['n']]['fixed'] is None).lower()}")
    elif c == "network nic set":
        r["nic"][o["n"]]["fixed"] = None if "a" in o else int(o["S"])
    elif c == "network vswitch dvs vmware list":
        pass
    elif c == "iscsi software get":
        print(str(on).lower())
    elif c == "iscsi software set":
        r["iscsi"]["on"] = o["enabled"] == "true"
    elif c == "iscsi adapter list":
        csv(["Adapter", "Description", "Driver", "State", "UID"], [["vmhba64", "iSCSI Software Adapter", "iscsi_vmk", "online", f"iqn.1998-01.com.vmware:{host}"]] if on else [])
    elif c == "iscsi adapter discovery sendtarget list":
        csv(["Adapter", "Sendtarget"], [["vmhba64", x] for x in r["iscsi"]["dst"]])
    elif c == "iscsi adapter discovery sendtarget add":
        on or no("Unknown adapter")
        r["iscsi"]["dst"].append(o["a"])
    elif c == "iscsi adapter discovery sendtarget remove":
        r["iscsi"]["dst"].remove(o["a"])
    elif c == "iscsi adapter discovery sendtarget auth chap set":
        len(o.get("secret", "")) < 12 and no("Invalid CHAP secret")
        r["iscsi"]["chap"][o["a"]] = o["authname"]
    elif c == "iscsi session list":
        csv(["Adapter", "Target", "ISID"], [["vmhba64", x, "1"] for x in r["views"]])
    elif c in ("iscsi adapter discovery rediscover", "storage core adapter rescan", "storage filesystem rescan"):
        r["views"] = [t for p, (t, u) in ARRAYS.items() if on and p in r["iscsi"]["dst"] and u in (None, r["iscsi"]["chap"].get(p))]
        mount(e, host)
    elif c == "storage core device list":
        csv(["Device", "DisplayName", "DevfsPath", "DeviceType", "Size", "Vendor", "Model", "IsLocal", "IsSSD", "IsUSB", "IsOffline", "IsBootDevice", "OtherUIDs"],
            [[i, f"{'Local' if x['local'] else x['tr'].upper() if x['tr'] == 'fc' else 'iSCSI'} Disk ({i})", f"/vmfs/devices/disks/{i}", "Direct-Access", x["total"] // 2**20, "DEMO", x["model"], x["local"], x["ssd"], False, False, x["arr"], ["vml.0100" + i[-6:]]]
             for i, x in visible(e, host).items()])
    elif c == "storage core path list":
        csv(["Device", "LUN", "RuntimeName", "State", "TargetIdentifier", "Transport"],
            [[i, x["lun"], f"vmhba64:C0:T0:L{x['lun']}", "active", f"{x['dst']},t,1" if x["dst"] else "x", x["tr"]] for i, x in visible(e, host).items()])
    elif c == "storage core device partition list":
        csv(["Device", "Partition", "StartSector", "EndSector", "Type", "Size"], [[i, p[0], p[1], p[2], "fb", 1] for i, x in visible(e, host).items() for p in [[0, 0, 0]] + x["parts"]])
    elif c == "storage vmfs extent list":
        csv(["VolumeName", "VMFSUUID", "ExtentNumber", "DeviceName", "Partition"], [[x["fs"]["name"], x["fs"]["uuid"], 0, i, 1] for i, x in visible(e, host).items() if x["fs"] and x["fs"]["name"] not in r["out"]])
    elif c == "storage filesystem list":
        f = [["", "", "", False, "", 0, 0]][:0]
        for n in sorted(os.listdir(f"{DIR}/{host}/volumes")):
            u = os.path.basename(os.path.realpath(f"{DIR}/{host}/volumes/{n}"))
            x = next((y for y in e.d.values() if y["fs"] and y["fs"]["uuid"] == u), None)
            tot = x["total"] if x else 4000 * GB
            f.append([int(tot * (.45 if u in ("uuid-common",) or u.startswith("uuid-esxi") else .99)), f"/vmfs/volumes/{u}", True, tot, "VMFS-6" if x else r["nfs"][n]["type"], u, n])
        csv(["Free", "MountPoint", "Mounted", "Size", "Type", "UUID", "VolumeName"], f)
    elif c == "storage filesystem unmount":
        r["out"].append(o["l"])
        mount(e, host)
    elif c == "storage filesystem mount":
        r["out"].remove(o["l"])
        mount(e, host)
    elif c in ("storage nfs list", "storage nfs41 list"):
        t = "NFS41" if "41" in c else "NFS"
        csv(["VolumeName", "Host" if t == "NFS" else "Host(s)", "Share", "Accessible"], [[n, x["host"], x["share"], True] for n, x in r["nfs"].items() if x["type"] == t])
    elif c in ("storage nfs add", "storage nfs41 add"):
        h = o.get("host") or o.get("hosts")
        time.sleep(0.5)
        f = f"{DIR}/gateways.json"         # whatever the S3 gateways publish, only to those they authorize
        s3 = json.load(open(f)).get(h) if os.path.exists(f) else None
        s3 and o["share"] == "/bucket" and any(v["ip"] in s3["hosts"] for v in K.values()) or o["share"] in NFS.get(h, []) or no(f"Unable to complete Sysinfo operation: Unable to connect to NFS server {h}:{o['share']}")
        r["nfs"][o["volume-name"]] = dict(host=h, share=o["share"], type="NFS41" if "41" in c else "NFS", uuid="nfs" + (h if s3 else "") + o["share"].replace("/", "-"))
        mount(e, host)
    elif c in ("storage nfs remove", "storage nfs41 remove"):
        r["nfs"].pop(o["volume-name"])
        mount(e, host)
    else:
        return None
    return True


def parted(host, A):
    o, i = A[0], os.path.basename(A[1])
    with State(host) as e:
        x = e.d.get(i) or sys.exit("Error: Could not stat device")
        finish = x["total"] // 512 - 34
        if o == "getptbl":
            print(f"{x['label']}\n{x['total'] // 512 // 16065} 255 63 {x['total'] // 512}")
            for p in x["parts"]:
                print(p[0], p[1], p[2], p[3], "vmfs" if p[3] == GUID else "other_one", 0)
        elif o == "mklabel":
            x["label"], x["parts"] = A[2], []
        elif o == "getUsableSectors":
            x["label"] == "gpt" or sys.exit("Error: unknown label")
            print(34, finish)
        elif o == "setptbl":
            n, a, b, g, _ = A[3].split()
            int(b) <= finish and g == GUID or sys.exit("Error: Invalid Partition information")
            x["label"], x["parts"] = "gpt", [[int(n), int(a), int(b), g]]
        elif o == "delete":
            x["parts"] = [p for p in x["parts"] if p[0] != int(A[2])]
            x["fs"] = None


def vmkfs(host, A):
    av = f"{DIR}/{host}/breakdown"
    if A[0] == "-V":
        with State(host) as e:
            mount(e, host)
    elif A[0] == "-C":
        if os.path.exists(av) and open(av).read() == "vmkfstools":
            sys.exit("Error: Input/output error (simulated failure)")
        time.sleep(1.5)
        i, _, p = os.path.basename(A[4]).rpartition(":")
        with State(host) as e:
            any(str(q[0]) == p and q[3] == GUID for q in e.d[i]["parts"]) or sys.exit("Error: No such device or address")
            u = "uuid-" + os.urandom(6).hex()
            e.d[i]["fs"] = dict(name=A[3], uuid=u)
            e.r["out"] = [n for n in e.r["out"] if n != A[3]]
            mount(e, host)
            for f in (".fbb.sf", ".sbc.sf"):
                open(f"{DIR}/ds/{u}/{f}", "w").close()
        print(f"Creating vmfs6 file system on \"{i}:{p}\"\nSuccessfully created new volume: {u}")
    elif A[0] == "-q":
        print("not an RDM")
