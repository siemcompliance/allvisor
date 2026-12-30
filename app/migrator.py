#!/usr/bin/env python3
"""Moves a running VM between two standalone ESXi hosts: suspend, hand over and resume.

PROTOTYPE. Use it only with test VMs. It runs on a Linux VM (the proxy) with
Python 3.9+ and the ssh client. Without --execute it only checks and changes nothing.

  migrator.py measure  --host root@esxi-a --datastore DS --ram-gb 8
  migrator.py migrate  --source root@esxi-a --target root@esxi-b --vm NAME [--target-datastore DS] [--execute]
  migrator.py status   --source ... --target ... --vm NAME

Safety rule: the target only starts when the source is suspended and
withdrawn; the source only comes back when it is known that the target did not start.
If that cannot be known, the program stops and powers nothing on.
"""
import argparse, csv, io, json, os, re, shlex, shutil, subprocess, sys, tempfile, time
from pathlib import Path

VOL = "/vmfs/volumes"
q = shlex.quote


class Failure(Exception):
    """Error before the pause or already resolved; the VM is not left in doubt."""


class Indeterminate(Exception):
    """It is not known whether the target started. Nothing is ever powered on after this."""


try:
    from .system import HIDDEN, PLAIN_SSH, lock
except ImportError:      # run as a program, not as part of the panel
    from system import HIDDEN, PLAIN_SSH, lock
SHARED = not PLAIN_SSH      # one SSH connection for all the commands: it saves up to half a second in each

def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


class Host:
    def __init__(self, target, options=()):
        self.name = target
        self._dir = tempfile.mkdtemp(prefix="mig-")
        self.base = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                     "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3"]
        if SHARED:
            self.base += ["-o", "ControlMaster=auto", "-o", f"ControlPath={self._dir}/s", "-o", "ControlPersist=600"]
        for o in options:
            self.base += ["-o", o]

    def argv(self, cmd):
        return self.base + [self.name, cmd]

    def close(self):
        if SHARED:
            try:
                subprocess.run(self.base + ["-O", "exit", self.name], capture_output=True, timeout=5)
            except subprocess.TimeoutExpired:
                pass
        shutil.rmtree(self._dir, ignore_errors=True)

    def run(self, cmd, ok=True, timeout=60):
        try:
            p = subprocess.run(self.argv(cmd), stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, errors="replace", timeout=timeout, **HIDDEN)
        except subprocess.TimeoutExpired:
            raise Failure(f"{self.name}: no reply after {timeout} s: {cmd}")
        if p.returncode == 255:
            raise Failure(f"{self.name}: SSH failure: {p.stderr.strip()}")
        if ok and p.returncode:
            raise Failure(f"{self.name}: \"{cmd}\" failed: {(p.stderr or p.stdout).strip()}")
        return p.stdout if ok else (p.returncode, p.stdout + p.stderr)

    def csv(self, cmd):
        return list(csv.DictReader(io.StringIO(self.run(f"esxcli --formatter=csv {cmd}"))))

    def exists(self, path):
        return self.run(f"[ -e {q(path)} ] && echo YES || echo NO").strip() == "YES"

    def read(self, path):
        return self.run(f"cat {q(path)}")

    def vms(self):
        r = []
        for l in self.run("vim-cmd vmsvc/getallvms").splitlines():
            m = re.match(r"(\d+)\s+(.+?)\s+\[(.+?)\]\s+(.+?\.vmx)(\s|$)", l)
            if m:
                r.append(dict(id=m[1], name=m[2], ds=m[3], path=f"{VOL}/{m[3]}/{m[4]}"))
        return r

    def state(self, vmid):
        t = self.run(f"vim-cmd vmsvc/power.getstate {vmid}")
        for e in ("Powered on", "Powered off", "Suspended"):
            if e in t:
                return e
        raise Failure(f"{self.name}: unknown state of VM {vmid}: {t.strip()}")

    def uuid_ds(self, ds):
        """Real identity of the datastore: the name is a link to its UUID."""
        return self.run(f"readlink -f {q(VOL + '/' + ds)}").strip()


def read_vmx(text):
    d = {}
    for l in text.splitlines():
        m = re.match(r'\s*([^#\s=]+)\s*=\s*"(.*)"\s*$', l)
        if m:
            d[m[1].lower()] = m[2]
    return d


def vmx_disks(vmx):
    return [v for k, v in vmx.items()
            if re.fullmatch(r"(scsi|sata|nvme|ide)\d+:\d+\.filename", k) and v.lower().endswith(".vmdk")
            and vmx.get(k.replace("filename", "present"), "TRUE").upper() == "TRUE"]


def extents(desc):
    return re.findall(r'^(?:RW|RDONLY|NOACCESS)\s+\d+\s+\S+\s+"([^"]+)"', desc, re.M)


def files_list(h, d):
    """name -> bytes, without subfolders."""
    out = h.run(f"cd {q(d)} && for f in *; do [ -f \"$f\" ] && stat -c '%s %n' \"$f\"; done; true")
    return {n: int(s) for s, n in (l.split(" ", 1) for l in out.splitlines())}


LONG = 600      # once the VM is paused it is better to finish; but not if so long has passed that someone may have started it by hand


class Journal:
    """Records each step on disk before taking it, to know where it stopped."""

    def __init__(self, folder, vm):
        Path(folder).mkdir(parents=True, exist_ok=True)
        clean = re.sub(r"[^\w.-]", "_", vm)
        self.f = open(Path(folder) / f"{clean}.jsonl", "a+")
        if not lock(self.f):
            raise Failure("Another migration of this VM is already in progress on this proxy.")
        self.f.seek(0)
        lines = self.f.read().splitlines()
        self.last = json.loads(lines[-1]) if lines else {}

    def __call__(self, step, **data):
        self.f.write(json.dumps(dict(step=step, at=time.time(), **data)) + "\n")
        self.f.flush()
        os.fsync(self.f.fileno())


class Migration:
    def __init__(self, a, b, args):
        self.a, self.b, self.args = a, b, args
        self.ids_b = None
        self.out = False      # the source can no longer start
        self.order_given = False # the start on the target has been requested

    # ---------- checks ----------
    def check(self):
        a, b, args = self.a, self.b, self.args
        vms = [v for v in a.vms() if v["name"] == args.vm]
        if len(vms) != 1:
            raise Failure(f"There are {len(vms)} VMs named \"{args.vm}\" on {a.name}; there must be one.")
        self.vm = v = vms[0]
        self.dir_a, self.f_vmx = os.path.split(v["path"])
        self.vmx = vmx = read_vmx(a.read(v["path"]))
        errors, warnings = [], []
        if a.state(v["id"]) != "Powered on":
            errors.append("The VM is not powered on.")

        cpu = [[h.csv("hardware cpu list")[0].get(c) for c in ("Family", "Model", "Stepping")] for h in (a, b)]
        if cpu[0] != cpu[1] or None in cpu[0]:
            errors.append(f"Different CPUs (family, model, stepping): {cpu[0]} and {cpu[1]}. It would not resume.")
        view = [h.run("vmware -v").strip() for h in (a, b)]
        if view[0] != view[1]:
            errors.append(f"Different ESXi versions: {view[0]} / {view[1]}.")

        networks = {r["Name"] for r in b.csv("network vswitch standard portgroup list")}
        for k, network in vmx.items():
            n = re.fullmatch(r"(ethernet\d+)\.networkname", k)
            if n and vmx.get(n[1] + ".present", "").upper() == "TRUE" and network not in networks:
                errors.append(f"The target does not have the network \"{network}\".")

        for k, val in vmx.items():
            if val.upper() == "TRUE" and (re.fullmatch(r"(pcipassthru\d+|usb_xhci:\d+|usb:\d+)\.present", k)
                                          or k in ("vtpm.present", "ctkenabled")):
                errors.append(f"Option not supported by the prototype: {k}.")
            if k.endswith(".filename") and val.lower().endswith(".iso") \
                    and vmx.get(k.replace("filename", "startconnected"), "TRUE").upper() == "TRUE":
                errors.append(f"There is an ISO connected ({val}); disconnect it.")

        ds_b = args.target_datastore or v["ds"]
        self.shared = False
        if b.exists(f"{VOL}/{v['ds']}") and a.uuid_ds(v["ds"]) == b.uuid_ds(v["ds"]):
            self.shared = b.exists(v["path"])
        if self.shared:
            if args.target_datastore and args.target_datastore != v["ds"]:
                errors.append("The VM is already on a shared datastore; remove --target-datastore.")
            self.dir_b = self.dir_a
        else:
            self.dir_b = f"{VOL}/{ds_b}/{os.path.basename(self.dir_a)}"
            if not b.exists(f"{VOL}/{ds_b}"):
                errors.append(f"The target does not have the datastore \"{ds_b}\".")
            elif b.exists(self.dir_b):
                errors.append(f"{self.dir_b} already exists on the target.")
            if any("/" in d for d in vmx_disks(vmx)):
                errors.append("There are disks outside the VM's folder.")
            else:
                for d in vmx_disks(vmx):
                    if "RawDeviceMap" in a.read(f"{self.dir_a}/{d}"):
                        errors.append(f"RDM disk not supported: {d}.")
            if re.search(r"snapshot\d+\.uid", a.run(f"cat {q(self.dir_a)}/*.vmsd 2>/dev/null; true")):
                errors.append("The VM already has snapshots; delete them first.")
        self.vmx_b = f"{self.dir_b}/{self.f_vmx}"

        # Separate working folder (memory on a datastore seen by both)
        self.dir_mem = vmx.get("workingdir", "").rstrip("/")
        if self.dir_mem in (".", self.dir_a):
            self.dir_mem = ""
        if self.dir_mem:
            r = [h.run(f"readlink -f {q(self.dir_mem)}; true").strip() for h in (a, b)]
            if not self.dir_mem.startswith("/") or r[0] != r[1] or not b.exists(self.dir_mem):
                errors.append(f"The target does not see the same memory folder {self.dir_mem}.")

        self.ram = int(vmx.get("memsize", "4")) * 2**20
        size_text = files_list(a, self.dir_a) if not self.shared else {}
        missing = self.ram * 1.1 + sum(size_text.values()) * 1.1
        spot = ds_b if not self.shared else v["ds"]
        for h, ds, bytes_ in ((a, v["ds"], self.ram * 1.1), (b, spot, missing)):
            free_space = [int(f["Free"]) for f in h.csv("storage filesystem list") if f.get("VolumeName") == ds]
            if free_space and free_space[0] < bytes_:
                errors.append(f"Not enough space on {ds} of {h.name}: {bytes_/2**30:.1f} GB are needed.")
        if any(x["name"] == args.vm for x in b.vms()):
            errors.append("The target already has a VM with that name registered.")

        log(f"VM \"{args.vm}\": {self.ram/2**30:.1f} GB of RAM, "
            + ("shared datastore: the disk is not copied." if self.shared
               else f"local disks: they are copied to {self.dir_b}."))
        for x in warnings:
            log("WARNING: " + x)
        if errors:
            raise Failure("It cannot be migrated:\n  - " + "\n  - ".join(errors))
        log("Checks passed.")

    # ---------- copy ----------
    def copy_to(self, name):
        """Copies through the proxy, storing nothing on it, and compares sizes."""
        o, d = f"{self.dir_a}/{name}", f"{self.dir_b}/{name}"
        p1 = subprocess.Popen(self.a.argv(f"cat {q(o)}"), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, **HIDDEN)
        p2 = subprocess.Popen(self.b.argv(f"cat > {q(d)}"), stdin=p1.stdout, **HIDDEN)
        p1.stdout.close()
        r2, r1 = p2.wait(), p1.wait()
        n = [int(h.run(f"stat -c %s {q(r)}")) for h, r in ((self.a, o), (self.b, d))]
        if r1 or r2 or n[0] != n[1]:
            raise Failure(f"Incomplete copy of {name} ({n[1]} of {n[0]} bytes).")

    def frozen(self):
        """Disks the VM no longer writes to: all but those in the current .vmx."""
        vmx = read_vmx(self.a.read(self.vm["path"]))
        alive_ones = set()
        for d in vmx_disks(vmx):
            alive_ones |= {d, *extents(self.a.read(f"{self.dir_a}/{d}"))}
        t = files_list(self.a, self.dir_a)
        return ({n: s for n, s in t.items() if n.endswith(".vmdk") and n not in alive_ones},
                sum(s for n, s in t.items() if n in alive_ones))

    def precopy(self):
        self.b.run(f"mkdir {q(self.dir_b)}")
        self.created = True
        self.done_list = set()
        for i in range(1, self.args.rounds + 1):
            self.a.run(f"vim-cmd vmsvc/snapshot.create {self.vm['id']} mig-{i} migrator 0 0", timeout=600)
            for _ in range(60):
                fixed_ones, _alive = self.frozen()
                new_ones = [n for n in fixed_ones if n not in self.done_list]
                if new_ones:
                    break
                time.sleep(1)
            else:
                raise Failure("The snapshot did not change the active disks.")
            t = time.time()
            for n in new_ones:
                self.copy_to(n)
                if not self.args.no_hash:
                    s = [h.run(f"sha256sum {q(d + '/' + n)}", timeout=86400).split()[0]
                         for h, d in ((self.a, self.dir_a), (self.b, self.dir_b))]
                    if s[0] != s[1]:
                        raise Failure(f"The copied content of {n} does not match.")
                self.done_list.add(n)
            _, pending = self.frozen()
            log(f"Round {i}: {sum(fixed_ones[n] for n in new_ones)/2**20:.0f} MB copied in {time.time()-t:.1f} s; "
                f"{pending/2**20:.0f} MB of changes left.")
            if pending <= self.args.rest_mb * 2**20:
                break

    # ---------- pause ----------
    def suspend(self):
        rc, out = self.a.run(f"vim-cmd vmsvc/power.suspend {self.vm['id']}", ok=False, timeout=3600)
        finish = time.time() + (5 if rc else 60)
        while self.a.state(self.vm["id"]) != "Suspended":
            if time.time() > finish:
                raise Failure(f"ESXi did not suspend the VM: {out.strip()}")
            time.sleep(0.2)
        vmx = read_vmx(self.a.read(self.vm["path"]))
        self.vmss = vmx.get("checkpoint.vmstate", "")
        path = self.vmss if self.vmss.startswith("/") else f"{self.dir_mem or self.dir_a}/{self.vmss}"
        if not self.vmss or not self.a.exists(path):
            raise Failure("The memory file (.vmss) does not appear after suspending.")
        if not self.shared and self.vmss.startswith("/") and not (self.dir_mem and self.vmss.startswith(self.dir_mem + "/")):
            raise Failure(f"The memory file is at a fixed path the target would not have: {self.vmss}")
        self.vmss_path = path

    def withdraw_source(self):
        """After this nobody can start the original by mistake from the inventory."""
        self.a.run(f"vim-cmd vmsvc/unregister {self.vm['id']}")
        if any(x["path"] == self.vm["path"] for x in self.a.vms()):
            raise Failure("The source still has the VM in its inventory.")
        if not self.shared:
            self.a.run(f"mv {q(self.vm['path'])} {q(self.vm['path'] + '.withdrawn')}")
        self.out = True

    def start_on_target(self):
        r = self.b.run(f"vim-cmd solo/registervm {q(self.vmx_b)}").strip().splitlines()
        if not r or not r[-1].strip().isdigit():
            raise Failure(f"The target did not register the VM: {r}")
        self.id_b = i = r[-1].strip()
        try:
            self.allowed(LONG)
        except Failure as e:
            raise Indeterminate(str(e))
        s = f"/tmp/mig-{i}-{int(time.time())}"
        self.order_given = True
        self.journal("boot_order", target_id=i)
        try:
            self.b.run(f"(vim-cmd vmsvc/power.on {i} > {s}.out 2>&1; echo $? > {s}.rc) < /dev/null > /dev/null 2>&1 &")
            answered, finish = set(), time.time() + self.args.wait
            while time.time() < finish:
                if self.b.state(i) == "Powered on":
                    self.b.run(f"rm -f {s}.out {s}.rc", ok=False)
                    return
                rc = self.b.run(f"cat {s}.rc 2>/dev/null; true").strip()
                if rc:
                    if self.b.state(i) == "Powered on":
                        return
                    raise Failure("The target could not resume: " + self.b.run(f"cat {s}.out").strip())
                m = self.b.run(f"vim-cmd vmsvc/message {i}", ok=False)[1]
                num = re.search(r"message (\d+)", m)
                if num and num[1] not in answered:
                    ops = {n: t for n, t in re.findall(r"^\s*(\d+)\.\s*(.+)$", m, re.M)}
                    moved = [n for n, t in ops.items() if "movedTheVM" in t]
                    cancel = [n for n, t in ops.items() if "ancel" in t]
                    if not moved and not cancel:
                        raise Indeterminate(f"The target asks a question I cannot answer:\n{m}")
                    log("ESXi asks: I answer that the VM has been moved." if moved
                        else f"Unexpected question; I cancel it:\n{m.strip()}")
                    self.b.run(f"vim-cmd vmsvc/message {i} {num[1]} {(moved or cancel)[0]}")
                    answered.add(num[1])
                time.sleep(0.1)
            raise Indeterminate("The target did not finish starting in time.")
        except Failure as e:
            if str(e).startswith("The target could not resume"):
                raise
            raise Indeterminate(str(e))

    def roll_back(self, cause):
        """It only gets here if it is known that the target is not powered on."""
        log(f"FAILED: {cause}")
        log("Going back: resuming the VM on the source.")
        try:
            for x in self.b.vms():
                if x["path"] == self.vmx_b:
                    e = self.b.state(x["id"])
                    if e == "Powered on" or (self.order_given and e != "Suspended"):
                        raise Indeterminate(f"The target is in state \"{e}\".")
                    self.b.run(f"vim-cmd vmsvc/unregister {x['id']}")
            if any(x["path"] == self.vmx_b for x in self.b.vms()):
                raise Indeterminate("The target still has the VM registered.")
            if not self.shared and self.b.exists(self.vmx_b):
                self.b.run(f"mv {q(self.vmx_b)} {q(self.vmx_b + '.failed')}")
            if self.out:
                if not self.shared:
                    self.a.run(f"mv {q(self.vm['path'] + '.withdrawn')} {q(self.vm['path'])}")
            vms = [x for x in self.a.vms() if x["path"] == self.vm["path"]]
            i = vms[0]["id"] if vms else self.a.run(f"vim-cmd solo/registervm {q(self.vm['path'])}").split()[-1]
            e = self.a.state(i)
            if e == "Suspended":
                if not self.a.exists(self.vmss_path):
                    raise Indeterminate("The memory file is missing on the source.")
                self.allowed(LONG)
                self.a.run(f"vim-cmd vmsvc/power.on {i}", timeout=self.args.wait)
            elif e != "Powered on":
                raise Indeterminate(f"The source is in state \"{e}\".")
            if self.a.state(i) != "Powered on":
                raise Indeterminate("The source did not resume.")
        except Failure as e:
            raise Indeterminate(f"Going back was not completed: {e}")
        self.journal("rollback_plan", cause=str(cause))
        extra = "" if self.shared else " \"mig-\" snapshots remain on the source and an unused copy on the target."
        raise Failure(f"Not migrated. The VM keeps running on {self.a.name}.{extra} Cause: {cause}")

    def allowed(self, seconds, wait=0):
        """Whoever launched this keeps touching a file while it still counts for the others. If it stopped, or this computer was asleep, someone else may have taken over."""
        finish = time.time() + wait
        while self.args.permit:
            try:
                if -5 < time.time() - os.stat(self.args.permit).st_mtime < seconds:
                    return
            except OSError:
                pass
            if time.time() > finish:
                raise Failure("This copy of the panel has been out of contact with the others.")
            time.sleep(1)

    # ---------- whole sequence ----------
    def execute(self, journal):
        self.journal, self.created = journal, False
        self.vmss_path = None
        journal("start", source=self.a.name, target=self.b.name, vmx=self.vm["path"])
        try:
            if not self.shared:
                self.precopy()
            self.allowed(self.args.permit_seconds, 60)
        except Failure:
            if self.created:
                self.b.run(f"rm -rf {q(self.dir_b)}", ok=False)
            journal("cancelled_before_pause")
            raise
        self.b.run("true")  # connection ready before stopping anything
        journal("pause")
        stages, t0 = {}, time.time()

        def stage(name, f):
            t = time.time()
            f()
            stages[name] = time.time() - t

        def move_rest():
            for n in files_list(self.a, self.dir_a):
                if n not in self.done_list and not re.search(r"\.(log|vswp|lck)$", n):
                    self.copy_to(n)
        log("PAUSE: suspending the VM.")
        try:
            stage("save the memory (suspend)", self.suspend)
            if not self.shared:
                stage("copy memory and last changes", move_rest)
            journal("withdraw_source")
            stage("withdraw the source", self.withdraw_source)
            stage("register and resume on the target", self.start_on_target)
        except Failure as e:
            self.roll_back(e)
        total = time.time() - t0
        journal("completed", pause=total, stages=stages)
        log(f"MIGRATED. The VM is running on {self.b.name}. Measured pause: {total:.2f} s")
        for k, s in stages.items():
            log(f"  {s:7.2f} s  {k}")
        if not self.shared:
            log(f"The original copy is left withdrawn at {self.dir_a}. Delete it only after checking the VM.")
            log(f"Once you have checked it, merge the snapshots: vim-cmd vmsvc/snapshot.removeall {self.id_b}")


def measure(h, ds, ram_gb):
    f = f"{VOL}/{ds}/.migrator-trial-{os.getpid()}"
    try:
        t = time.time()
        h.run(f"dd if=/dev/zero of={q(f)} bs=1048576 count=2048 && sync", timeout=900)
        v = 2 / (time.time() - t)
    finally:
        h.run(f"rm -f {q(f)}", ok=False)
    log(f"Writing to {ds}: {v:.2f} GB/s. Saving {ram_gb} GB of RAM: about {ram_gb / v:.0f} s, plus the ESXi commands.")
    log("It is a rough guide: zeros are written and some storage arrays compress them.")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="order", required=True)
    m = s.add_parser("measure")
    m.add_argument("--host", required=True)
    m.add_argument("--datastore", required=True)
    m.add_argument("--ram-gb", type=float, required=True)
    for n in ("migrate", "state"):
        x = s.add_parser(n)
        x.add_argument("--source", required=True)
        x.add_argument("--target", required=True)
        x.add_argument("--vm", required=True)
        x.add_argument("--journal", default=str(Path.home() / ".migrator-esxi"))
        if n == "migrate":
            x.add_argument("--target-datastore", help="only if the disks are local")
            x.add_argument("--rounds", type=int, default=4, help="maximum number of prior copies of changes")
            x.add_argument("--rest-mb", type=int, default=64, help="changes accepted to be copied during the pause")
            x.add_argument("--wait", type=int, default=600, help="maximum seconds to resume")
            x.add_argument("--permit", help="file that must stay recent to begin the pause")
            x.add_argument("--permit-seconds", type=float, default=30)
            x.add_argument("--no-hash", action="store_true", help="do not compare the content copied beforehand")
            x.add_argument("--execute", action="store_true", help="actually migrate")
    for x in s.choices.values():
        x.add_argument("--ssh-option", action="append", default=[], help="ssh -o option, e.g. Port=22")
    a = p.parse_args()
    try:
        if a.order == "measure":
            return measure(Host(a.host, a.ssh_option), a.datastore, a.ram_gb)
        A, B = Host(a.source, a.ssh_option), Host(a.target, a.ssh_option)
        if a.order == "state":
            for h in (A, B):
                v = [f"{x['path']}: {h.state(x['id'])}" for x in h.vms() if x["name"] == a.vm]
                log(f"{h.name}: " + ("; ".join(v) or "not registered there"))
            log(f"Last recorded step: {Journal(a.journal, a.vm).last or 'none'}")
            return
        d = Journal(a.journal, a.vm)
        if d.last.get("step") in ("pause", "withdraw_source", "boot_order", "undetermined"):
            raise Failure(f"The previous migration was left halfway at \"{d.last['step']}\". Look at \"status\", "
                        "resolve it by hand and delete its journal before repeating.")
        mig = Migration(A, B, a)
        mig.check()
        if not a.execute:
            return log("Check only: nothing has been changed. Add --execute to migrate.")
        try:
            mig.execute(d)
        except Indeterminate as e:
            d("undetermined", cause=str(e))
            log(f"STOPPED WITHOUT POWERING ANYTHING ELSE ON: {e}")
            log("Do not power on the VM on any host until you have checked on both whether it is running.")
            return 2
    except Failure as e:
        log(str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
