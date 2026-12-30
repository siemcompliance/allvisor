"""Fake ESXi: imitates only the commands the migrator uses, on local files."""
import fcntl
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import time

DIR = os.environ["ALLVISOR_DEMO"]
VOL = "/vmfs/volumes"
tool, A = sys.argv[1], sys.argv[2:]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
import machine   # noqa: E402
GBS_DISK, GBS_NETWORK = 2.0, 1.0   # simulated speeds

if tool == "ssh":
    i = 0
    while A[i].startswith("-"):
        i += 2
    host, cmd = A[i], A[i + 1]
    if not re.fullmatch(r"esxi-demo-\d", host):
        sys.exit(255)
    if os.path.exists(f"{DIR}/{host}/failure") and open(f"{DIR}/{host}/failure").read() or not machine.reachable(host):
        print(f"ssh: connect to host {host}: Connection timed out (simulated)", file=sys.stderr)
        sys.exit(255)
    m = re.match(r"cat > '?/vmfs/volumes/(.+?)'?$", cmd)
    if m:   # copy between hosts: simulates network time
        path = f"{DIR}/{host}/volumes/{m[1]}"
        if path.endswith(".vmss"):
            # The .vmx may not have reached the target yet: look at the origin's
            f = glob.glob(f"{DIR}/*/volumes/{glob.escape(os.path.dirname(m[1]))}/vm.vmx")
            r = re.search(r'memSize = "(\d+)"', open(f[0]).read()) if f else None
            time.sleep((int(r[1]) if r else 4096) / 1024 / GBS_NETWORK)
        elif path.endswith("-flat.vmdk"):
            time.sleep(4)

    def finish(rc, out=None):       # a server that went down meanwhile does not get to answer, and even less to say that it has no VMs on
        f = f"{DIR}/{host}/failure"
        if os.path.exists(f) and open(f).read() == "fall":
            sys.exit(255)
        if out is not None:
            sys.stdout.write(out)
        sys.exit(rc)
    env = {"PATH": f"{DIR}/bin:/usr/bin:/bin", "SIM_HOST": host, "LC_ALL": "C", "SSH_CONNECTION": f"10.0.10.200 50000 10.0.10.1{host[-1]} 22"}
    if cmd == "sh -s":      # the script arrives on standard input
        g = sys.stdin.read().replace(VOL, f"{DIR}/{host}/volumes").replace("/vmfs/devices/disks", f"{DIR}/disks")
        p = subprocess.run(["/bin/sh", "-s"], input=g, text=True, env=env, stdout=subprocess.PIPE, errors="replace")
        finish(p.returncode, p.stdout.replace(f"{DIR}/{host}/volumes", VOL))
    if re.match(r"cat [^|;&]+\.vmx'?$", cmd):
        p = subprocess.run(["/bin/sh", "-c", cmd.replace(VOL, f"{DIR}/{host}/volumes")], env=env, stdout=subprocess.PIPE, text=True, errors="replace")
        finish(p.returncode, p.stdout.replace(f"{DIR}/{host}/volumes", VOL))
    finish(subprocess.run(["/bin/sh", "-c", cmd.replace(VOL, f"{DIR}/{host}/volumes")], env=env).returncode)

if tool == "stat":        # stat -c FORMAT file
    print(A[1].replace("%s", str(os.stat(A[2]).st_size)).replace("%n", A[2]))
    sys.exit()
if tool == "sha256sum":
    h = hashlib.sha256()
    with open(A[0], "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    print(h.hexdigest(), A[0])
    sys.exit()
if tool == "readlink":
    print(os.path.realpath(A[1]))
    sys.exit()
if tool == "dd" and any(a.startswith("if=") and "/disks/" in a for a in A):
    os.execv("/bin/dd", ["dd", *A])
if tool == "dd":          # "measure" writes 2 GB: here it only waits
    time.sleep(2 / GBS_DISK)
    open([a[3:] for a in A if a.startswith("of=")][0], "w").close()
    sys.exit()

host = os.environ["SIM_HOST"]
ROOT_DIR = f"{DIR}/{host}/volumes"
if tool == "vmware":
    print("VMware ESXi 8.0.3 build-SIMULATED")
    sys.exit()

if tool == "partedUtil":
    machine.parted(host, A)
    sys.exit()
if tool == "vmkfstools" and A[0] in ("-c", "-X", "-U"):       # a VM disk: only its descriptor counts
    f = A[-1]
    if A[0] == "-U":
        os.path.exists(f) or sys.exit("Failed to delete virtual disk: No such file or directory (0x2).")
        os.remove(f)
        os.path.exists(f[:-5] + "-flat.vmdk") and os.remove(f[:-5] + "-flat.vmdk")
    else:
        if A[0] == "-c" and os.path.exists(f) or A[0] == "-X" and not os.path.exists(f):
            sys.exit("Failed to create virtual disk: The destination file already exists (0x4300001a)." if A[0] == "-c" else "Failed to open virtual disk (0x2).")
        time.sleep(1)
        b = os.path.basename(f)[:-5]
        open(f, "w").write(f'# Disk DescriptorFile\ncreateType="vmfs"\nRW {int(A[1][:-1]) * 2**21} VMFS "{b}-flat.vmdk"\n')
        with open(f[:-5] + "-flat.vmdk", "ab") as h:
            h.truncate(2**20)
    sys.exit()
if tool == "vmkfstools" and A[0] == "-i":       # a VMDK that arrived compressed becomes a disk of the datastore
    os.path.exists(A[1]) or sys.exit("Failed to open the disk to clone (0x2).")
    os.path.exists(A[4]) and sys.exit("Failed to clone disk: The file already exists (39).")
    time.sleep(2)
    b = os.path.basename(A[4])[:-5]
    open(A[4], "w").write(f'# Disk DescriptorFile\ncreateType="vmfs"\nRW {7 * 2**20} VMFS "{b}-flat.vmdk"\n')
    open(A[4][:-5] + "-flat.vmdk", "wb").truncate(2**20)
    sys.exit()
if tool == "vmkfstools":
    machine.vmkfs(host, A)
    sys.exit()

latch = open(f"{DIR}/{host}/latch", "w")


def read():
    return json.load(open(f"{DIR}/{host}/inventory.json"))


def change(f):
    fcntl.flock(latch, fcntl.LOCK_EX)
    d = read()
    r = f(d)
    t = f"{DIR}/{host}/inventory.tmp"
    json.dump(d, open(t, "w"))
    os.replace(t, t[:-3] + "json")
    fcntl.flock(latch, fcntl.LOCK_UN)
    return r


def view(p, k):
    m = re.search(rf'^{re.escape(k)} = "(.*)"$', open(p).read(), re.M) if os.path.exists(p) else None
    return m and m[1]


def place(p, k, v):
    t = re.sub(rf'^{re.escape(k)} = ".*"\n', "", open(p).read(), flags=re.M)
    open(p, "w").write(t + (f'{k} = "{v}"\n' if v is not None else ""))


if tool == "esxcli":
    c = " ".join(A)
    if "cpu list" in c:
        d = read()
        print("Brand,Family,Model,Stepping,")
        for _ in range(16):
            print(f"{d['brand']},{d['signature']},")
    elif "vm process list" in c:
        print("ConfigFile,DisplayName,WorldID,")
        for v in read()["vms"].values():
            if v["state"] == "Powered on":
                print(f"/vmfs/volumes/{v['path']},x,1,")
    elif "memory get" in c:
        print("   Physical Memory: 34359738368 Bytes\n   NUMA Node Count: 2")
    elif "platform get" in c:
        print(f"Platform Information\n   Product Name: Simulated server\n   Vendor Name: Demo\n   Serial Number: DEMO-{host[-1]}")
    else:
        machine.esxcli(host, A)
    sys.exit()

order, A = A[0], A[1:]
if order.startswith("hostsvc/autostartmanager/"):
    o, au = order.rsplit("/", 1)[1], read().get("auto", dict(yes=False, ready=[]))
    if o == "get_defaults":
        print(f"(vim.host.AutoStartManager.SystemDefaults) {{\n   enabled = {str(au['yes']).lower()}, \n   startDelay = 120, \n   stopAction = \"PowerOff\"\n}}")
    elif o == "get_autostartseq":
        print("(vim.host.AutoStartManager.AutoPowerInfo) [" + ", ".join(f"\n   (vim.host.AutoStartManager.AutoPowerInfo) {{\n      key = 'vim.VirtualMachine:{i}', \n      startOrder = 1\n   }}" for i in au["ready"]) + "\n]")
    else:
        if o == "enable_autostart":
            au["yes"] = A[0] == "1"
        elif A[0] not in read()["vms"] or len(A) != 7 or A[5:] != ["systemDefault"] * 2:
            sys.exit("Invalid argument")
        else:
            au["ready"] = sorted({*au["ready"], A[0]})
        change(lambda d: d.update(auto=au))
        print("Enabled AutoStart" if o == "enable_autostart" else "Updated AutoStart order.")
    sys.exit()


def first_starts(d):
    for v in d["vms"].values():
        if v.get("off_at") and time.time() > v["off_at"]:       # the first start is over: the system powered itself off
            v["state"] = "Powered off"
            v.pop("off_at")


if any(v.get("off_at") and time.time() > v["off_at"] for v in read()["vms"].values()):
    change(first_starts)
vms = read()["vms"]
if A and order.startswith("vmsvc/") and A[0] not in vms:
    sys.exit("(vim.fault.NotFound)")
vm = vms.get(A[0]) if A else None
vmx = f"{ROOT_DIR}/{vm['path']}" if vm else None
if order == "vmsvc/getallvms":
    print("Vmid   Name   File   Guest OS   Version   Annotation")
    for i, v in vms.items():
        ds, r = v["path"].split("/", 1)
        print(f"{i}   {view(ROOT_DIR + '/' + v['path'], 'displayName') or 'x'}   [{ds}] {r}   otherGuest64   vmx-21")
elif order == "vmsvc/power.getstate":
    print("Retrieved runtime info\n" + vm["state"])
elif order == "solo/registervm":
    if not os.path.exists(A[0]):
        sys.exit("(vim.fault.NotFound)")
    e = "Suspended" if view(A[0], "checkpoint.vmState") else "Powered off"

    def enroll(d):
        d["n"] += 1
        d["vms"][str(d["n"])] = {"path": os.path.relpath(A[0], ROOT_DIR), "state": e}
        return d["n"]
    print(change(enroll))
elif order == "vmsvc/get.tasklist":
    print("(ManagedObjectReference) []")
elif order == "vmsvc/get.guest":
    on = vm["state"] == "Powered on" and view(vmx, "demo.source")       # those created from the panel have no operating system inside
    print(f'Guest information:\n\n(vim.vm.GuestInfo) {{\n   toolsRunningStatus = "{"guestToolsRunning" if on else "guestToolsNotRunning"}", ' + (f'\n   ipAddress = "10.0.50.{100 + int(A[0])}", ' if on else "\n   ipAddress = <unset>, ") + "\n}")
elif order in ("vmsvc/power.off", "vmsvc/power.shutdown", "vmsvc/power.reboot", "vmsvc/power.reset"):
    if vm["state"] == "Powered off" or order != "vmsvc/power.off" and vm["state"] != "Powered on":
        sys.exit("(vim.fault.InvalidPowerState)")
    time.sleep(1 if order != "vmsvc/power.shutdown" else 2)
    if order in ("vmsvc/power.off", "vmsvc/power.shutdown"):
        place(vmx, "checkpoint.vmState", None)
        change(lambda d: d["vms"][A[0]].update(state="Powered off"))
elif order == "vmsvc/reload":
    pass
elif order == "vmsvc/destroy":
    if vm["state"] != "Powered off":
        sys.exit("(vim.fault.InvalidPowerState)")
    import shutil
    shutil.rmtree(os.path.dirname(vmx))
    change(lambda d: d["vms"].pop(A[0]))
elif order == "vmsvc/snapshot.get":
    print("Get Snapshot:")
    l = vm.get("snaps", [])

    def tree(parent, n):
        for s in [x for x in l if x["parent"] == parent]:
            g = "--" * n
            print(f"{g}|-{'CHILD' if n else 'ROOT'}")
            for k, v in (("Name        ", s["name"]), ("Id        ", s["id"]), ("Desciption  ", s["desc"]), ("Created On  ", s["when_text"]), ("State       ", "powered on" if s["mem"] else "powered off")):
                print(f"{g}--Snapshot {k}: {v}")
            tree(s["id"], n + 1)
    tree(None, 0)
elif order in ("vmsvc/snapshot.remove", "vmsvc/snapshot.revert"):
    s = next((x for x in vm.get("snaps", []) if str(x["id"]) == A[1]), None) or sys.exit("(vim.fault.NotFound)")
    time.sleep(1.5)

    def touches(d):
        v = d["vms"][A[0]]
        if order.endswith("revert"):
            v["current"], v["state"] = s["id"], "Powered on" if s["mem"] else "Powered off"
            return v
        v["snaps"] = [dict(x, parent=s["parent"] if x["parent"] == s["id"] else x["parent"]) for x in v["snaps"] if x["id"] != s["id"]]
        v["current"] = s["parent"] if v.get("current") == s["id"] else v.get("current")
        return v
    v = change(touches)
    D = os.path.dirname(vmx)
    if not v["snaps"] and v.get("base"):
        place(vmx, "scsi0:0.fileName", v["base"])
        for f in glob.glob(glob.escape(D) + "/*-0000[0-9][0-9]*.vmdk"):
            os.remove(f)
    open(vmx[:-4] + ".vmsd", "w").write("".join(f'snapshot{i}.uid = "{x["id"]}"\n' for i, x in enumerate(v["snaps"])) + (f'snapshot.current = "{v["current"]}"\n' if v["snaps"] else ""))
elif order == "vmsvc/unregister":
    if vm["state"] == "Powered on":
        sys.exit("InvalidPowerState")
    change(lambda d: d["vms"].pop(A[0]))
elif order == "vmsvc/snapshot.create":
    D = os.path.dirname(vmx)
    n = len([x for x in os.listdir(D) if x.endswith("-sesparse.vmdk")]) + 1
    base = view(vmx, "scsi0:0.fileName")
    b = f"disk-{n:06d}"
    size_text = re.search(r"^RW (\d+)", open(f"{D}/{base}").read(), re.M)[1]
    open(f"{D}/{b}.vmdk", "w").write(f'# simulated descriptor\nRW {size_text} SESPARSE "{b}-sesparse.vmdk"\n')
    with open(f"{D}/{b}-sesparse.vmdk", "wb") as f:
        f.truncate(max(2, 180 // 6 ** (n - 1)) * 2**20)   # each round leaves fewer changes
    place(vmx, "scsi0:0.fileName", b + ".vmdk")
    print("Create Snapshot:")
    if len(A) > 1 and not A[1].startswith("mig-"):       # the migrator's own snapshots are not recorded: it tracks them by their files
        def note_down(d):
            v = d["vms"][A[0]]
            v["nsnap"] = v.get("nsnap", 0) + 1
            v.setdefault("base", base)
            v.setdefault("snaps", []).append(dict(id=v["nsnap"], name=A[1], desc=A[2] if len(A) > 2 else "", when_text=time.strftime("%m/%d/%Y %H:%M:%S"), mem=A[3:4] == ["1"], parent=v.get("current")))
            v["current"] = v["nsnap"]
            return v
        v = change(note_down)
        open(vmx[:-4] + ".vmsd", "w").write("".join(f'snapshot{i}.uid = "{x["id"]}"\n' for i, x in enumerate(v["snaps"])) + f'snapshot.current = "{v["current"]}"\n')
elif order == "vmsvc/power.suspend":
    if vm["state"] != "Powered on":
        sys.exit("InvalidPowerState")
    time.sleep(int(view(vmx, "memSize")) / 1024 / GBS_DISK)
    with open(os.path.dirname(vmx) + "/vm-1.vmss", "wb") as f:
        f.truncate(2**20)
    place(vmx, "checkpoint.vmState", "vm-1.vmss")
    change(lambda d: d["vms"][A[0]].update(state="Suspended"))
elif order == "vmsvc/message":
    print("No message.")
elif order == "vmsvc/power.on":
    for f in glob.glob(f"{DIR}/esxi-demo-*/inventory.json"):     # the VMFS lock: only one server can have it open
        o = os.path.dirname(f)
        if o != f"{DIR}/{host}" and any(v["state"] == "Powered on" and os.path.realpath(f"{o}/volumes/{v['path']}") == os.path.realpath(vmx)
                                        for v in json.load(open(f))["vms"].values()):
            sys.exit("Failed to lock the file (simulated)")
    if view(vmx, "demo.fails") and view(vmx, "demo.source") != host and view(vmx, "checkpoint.vmState"):
        time.sleep(1)
        sys.exit("Module 'CheckpointLate' power on failed. (simulated failure)")
    time.sleep(0.8)
    place(vmx, "checkpoint.vmState", None)
    first = view(vmx, "sata0:0.fileName") == "first-start.iso" and view(vmx, "sata0:0.startConnected") == "TRUE" and os.path.exists(os.path.dirname(vmx) + "/first-start.iso")
    change(lambda d: d["vms"][A[0]].update(state="Powered on", **({"off_at": time.time() + float(os.environ.get("DEMO_FIRST") or 4)} if first else {})))
    print("Powering on VM:")
else:
    sys.exit("command not simulated: " + order)
