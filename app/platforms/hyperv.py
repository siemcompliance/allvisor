"""Microsoft Hyper-V: a Windows Server or a Windows with the Hyper-V role, through its own PowerShell module over WinRM."""
from ..esxi_config import NotPossible
from ..ssh import ConnectionFailure
from . import winrm

NAME, PORT, TRANSPORT, NODES = "Hyper-V", 5986, "tls", False
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete")
SNAPSHOT_MEMORY = "vm"
SNAPSHOT_NAME, SNAPSHOT_HELP = r"[^\x00-\x1f]{1,80}", "The name has between 1 and 80 characters."
USER, USER_HELP = r"[^\s/\[\]:;|=,+*?<>\"@\\][^/\[\]:;|=,+*?<>\"\x00-\x1f]{0,199}", "The user looks like Administrator, DOMAIN\\name or name@domain.local."
STATE = {"Running": "powered_on", "Off": "powered_off", "Paused": "suspended", "Saved": "suspended", "FastSaved": "suspended", "RunningCritical": "powered_on", "OffCritical": "powered_off", "PausedCritical": "suspended", "SavedCritical": "suspended", "FastSavedCritical": "suspended"}

SETUP = r"""$c = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddYears(10)
Enable-PSRemoting -Force -SkipNetworkProfileCheck
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $c.Thumbprint -Force
New-NetFirewallRule -Name AllVisor-WinRM -DisplayName 'WinRM over HTTPS' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow
[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)) -replace '-', ':'"""


def guide(key):
    return dict(intro="On the Hyper-V server, open PowerShell as administrator and run this once. It lets the panel in over HTTPS, with a certificate made there. The last line it writes is the identity you will compare in the next step.", command=SETUP,
                notes=["Limit that firewall rule to the address of the panel if you can. Enable-PSRemoting also turns on the usual HTTP port, 5985, which the panel never uses.", "The user has to belong to Administrators or to Hyper-V Administrators and Remote Management Users. A local administrator other than the built-in one also needs the value LocalAccountTokenFilterPolicy=1 of Windows.",
                       "The password is stored encrypted, and never travels to the server: only the proof that the panel knows it."],
                where="It is the last line written by the commands above.", user="Administrator", user_help="A local account, DOMAIN\\name or name@domain.local.")


# Common to the inventory and to one VM. Enumerated values are turned into their names: Windows PowerShell would give numbers.
FUNCTIONS = r"""
function Vol($p){if($p -match '^([A-Za-z]:\\ClusterStorage\\[^\\]+)'){$matches[1]}elseif($p -match '^(\\\\[^\\]+\\[^\\]+)'){$matches[1]}elseif($p -match '^([A-Za-z]:)'){$matches[1].ToUpper()}else{''}}
function Vm($v){$d=@($v.HardDrives|Where-Object{$_.Path});$n=@($v.NetworkAdapters)
@{uid="$($v.Id)";name=$v.Name;state="$($v.State)";cpus=[int]$v.ProcessorCount;startup=[long]$v.MemoryStartup;assigned=[long]$v.MemoryAssigned;generation=[int]$v.Generation;clustered=[bool]$v.IsClustered;
disks=@($d|ForEach-Object{"$($_.Path)"});vol=$(if($d.Count){Vol "$($d[0].Path)"}else{Vol "$($v.Path)"});networks=@($n|Where-Object{$_.SwitchName}|ForEach-Object{"$($_.SwitchName)"})}}
"""
INVENTORY = FUNCTIONS + r"""
if(-not (Get-Module -ListAvailable Hyper-V)){throw 'This Windows does not have the Hyper-V PowerShell module. Add the Hyper-V role with its management tools.'}
$h=Get-VMHost;$o=Get-CimInstance Win32_OperatingSystem;$q=Get-CimInstance Win32_ComputerSystem;$p=@(Get-CimInstance Win32_Processor)
$t=@{}
foreach($x in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')){if($x.Size){$t[$x.DeviceID]=@{name=$x.DeviceID;kind="$($x.FileSystem)";free=[long]$x.FreeSpace;total=[long]$x.Size;shared=$false}}}
if(Get-Command Get-ClusterSharedVolume -ErrorAction SilentlyContinue){try{foreach($x in @(Get-ClusterSharedVolume -ErrorAction Stop)){foreach($i in @($x.SharedVolumeInfo)){$n="$($i.FriendlyVolumeName)";$t[$n]=@{name=$n;kind='CSV';free=[long]$i.Partition.FreeSpace;total=[long]$i.Partition.Size;shared=$true}}}}catch{}}
Say @{os="$($o.Caption)";build="$($o.Version)";host="$($q.Name)";vendor="$($q.Manufacturer)";model="$($q.Model)";cpu="$($p[0].Name)";threads=[int]$h.LogicalProcessorCount;memory=[long]$h.MemoryCapacity;
volumes=@($t.Values);switches=@(Get-VMSwitch|ForEach-Object{@{name=$_.Name;kind="$($_.SwitchType)"}});vms=@(Get-VM|ForEach-Object{Vm $_})}
"""
READ = FUNCTIONS + r"""
$v=@(Get-VM|Where-Object{"$($_.Id)" -eq $a.uid});if(-not $v.Count){Say @{gone=$true};return}
$v=$v[0];$r=Vm $v;$r.checkpoints="$($v.CheckpointType)";$r.current="$($v.ParentSnapshotId)"
$r.tools=[bool]@($v.VMIntegrationService|Where-Object{"$($_.Id)" -like '*9F8233AC-BE49-4C79-8EE3-E7E1985B2077' -and $_.Enabled -and ('Ok' -in "$($_.PrimaryOperationalStatus)","$($_.PrimaryStatusDescription)")}).Count
$r.sizes=@($v.HardDrives|ForEach-Object{$z=0;try{$z=[long](Get-VHD -Path $_.Path -ErrorAction Stop).Size}catch{};@{key="$($_.ControllerType) $($_.ControllerNumber):$($_.ControllerLocation)";path="$($_.Path)";bytes=$z;physical=($null -ne $_.DiskNumber)}})
$r.nics=@($v.NetworkAdapters|ForEach-Object{$l=0;try{$l=[int]$_.VlanSetting.AccessVlanId}catch{};@{name="$($_.Name)";network="$($_.SwitchName)";mac="$($_.MacAddress)";legacy=[bool]$_.IsLegacy;vlan=$l;ip=@($_.IPAddresses)}})
$r.dvd=@($v.DVDDrives|ForEach-Object{"$($_.Path)"})
$r.snapshots=@(Get-VMSnapshot -VM $v|ForEach-Object{@{id="$($_.Id)";name=$_.Name;notes="$($_.Notes)";type="$($_.SnapshotType)";state="$($_.State)";parent="$($_.ParentSnapshotId)";at=[long]($_.CreationTime.ToUniversalTime()-[datetime]'1970-01-01').TotalSeconds}})
Say $r
"""
FIND = r"""$v=@(Get-VM|Where-Object{"$($_.Id)" -eq $a.uid});if(-not $v.Count){throw 'That VM is no longer on the server.'};$v=$v[0]
if($a.snapshot){$s=@(Get-VMSnapshot -VM $v|Where-Object{"$($_.Id)" -eq $a.snapshot});if(-not $s.Count){throw 'That snapshot no longer exists.'};$s=$s[0]}
"""
# "Restart-VM" cuts the power. To restart in order, the system is shut down first.
DO = {
    "resume": ("Resume-VM", "Resume-VM -VM $v"), "start": ("Start-VM", "Start-VM -VM $v"), "shutdown": ("Stop-VM", "Stop-VM -VM $v -Confirm:$false"),
    "reboot": ("Stop-VM, and then Start-VM", "Stop-VM -VM $v -Confirm:$false\ntry{Start-VM -VM (Get-VM|Where-Object{\"$($_.Id)\" -eq $a.uid})}catch{throw \"It was shut down, but it did not start again: $($_.Exception.Message)\"}"),
    "off": ("Stop-VM -TurnOff", "Stop-VM -VM $v -TurnOff -Force -Confirm:$false"), "reset": ("Restart-VM -Force", "Restart-VM -VM $v -Force -Confirm:$false"), "pause": ("Suspend-VM", "Suspend-VM -VM $v -Confirm:$false"),
    "discard": ("Remove-VMSavedState", "Remove-VMSavedState -VM $v"),
    "snap": ("Checkpoint-VM", "Checkpoint-VM -VM $v -SnapshotName $a.name"),
    "revert": ("Restore-VMSnapshot", "Restore-VMSnapshot -VMSnapshot $s -Confirm:$false"), "unsnap": ("Remove-VMSnapshot", "Remove-VMSnapshot -VMSnapshot $s -Confirm:$false"),
}
RUNNING_CLUSTER = "This VM belongs to a Windows failover cluster. If the panel changed its state behind the cluster's back, the cluster could start it again. Do it from Failover Cluster Manager for now."


def _q(t):
    return "'" + str(t).replace("'", "''") + "'"


def inventory(conn, secret):
    i = winrm.run(conn, secret, INVENTORY, limit=120)
    return dict(version=f"{i['os'].replace('Microsoft ', '')} (Hyper-V)", machines=[dict(name=i["host"], cpu=i["cpu"].strip(), cores_per_socket=i["threads"], signature=None, ram_mb=i["memory"] // 2**20, is_powered_on=True, vendor=i["vendor"], model=i["model"])],
                datastores=[dict(name=x["name"], uuid="", type=x["kind"], free_space=x["free"], total=x["total"]) for x in sorted(i["volumes"], key=lambda x: x["name"])],
                networks=[dict(name=x["name"], vlan=0, switch=x["kind"]) for x in i["switches"]], vms=[_vm(v) for v in i["vms"]])


def _vm(v):
    return dict(name=v["name"], ds=v["vol"], folder=v["uid"], path=v["uid"], uid=v["uid"].lower(), state=STATE.get(v["state"], "unknown"), ram_mb=(v["assigned"] or v["startup"]) // 2**20, cpus=v["cpus"], so="", separate_memory=False, networks=v["networks"], disks=len(v["disks"]), ha="Failover cluster" if v["clustered"] else None)


def read(conn, secret, path):
    v = winrm.run(conn, secret, READ, dict(uid=path), 90)
    if v.get("gone"):
        raise NotPossible("That VM is no longer on the server. Press \"Refresh\".")
    by, l = {s["id"]: s for s in v["snapshots"] if s["type"] in ("Standard", "")}, []

    def walk(parent, n):
        for s in sorted((s for s in by.values() if (s["parent"] if s["parent"] in by else None) == parent), key=lambda s: s["at"]):
            l.append(dict(id=s["id"], name=s["name"], description=s["notes"].strip(), when_text=s["at"], memory=s["state"] not in ("Off", ""), level=n, parent=parent, current=s["id"] == v["current"]))
            walk(s["id"], n + 1)
    walk(None, 0)
    return dict(id=v["uid"], uid=v["uid"].lower(), path=v["uid"], name=v["name"], state=STATE.get(v["state"], "unknown"), cpus=v["cpus"], ram_mb=v["startup"] // 2**20, so="", firmware="efi" if v["generation"] == 2 else "bios", tools=v["tools"],
                ip=[i for n in v["nics"] for i in n["ip"] or [] if ":" not in i], disks=[dict(key=d["key"], file=d["path"], path=d["path"], bytes=d["bytes"], rdm=d["physical"], cd=False, set=True) for d in v["sizes"]],
                nics=[dict(key=f"{n['name']} {k}" if [m["name"] for m in v["nics"]].count(n["name"]) > 1 else n["name"], network=n["network"], vlan=n["vlan"], model="legacy" if n["legacy"] else "synthetic", mac=":".join(n["mac"][i:i + 2] for i in range(0, len(n["mac"]), 2))) for k, n in enumerate(v["nics"], 1)],
                cd=dict(key="DVD", iso=next((p for p in v["dvd"] if p), "")) if v["dvd"] else None, snapshots=l, locked="", _clustered=v["clustered"], _raw=v["state"], _checkpoints=v["checkpoints"])


def order(e, op, d):
    if e["_clustered"] and op not in ("snap_create", "snap_delete"):
        raise NotPossible(RUNNING_CLUSTER)
    if op == "snap_create" and e["_checkpoints"] == "Disabled":
        raise NotPossible("Checkpoints are turned off in the settings of this VM. Turn them on in Hyper-V first.")
    s = d.get("snapshot") or {}
    what = {"vm_power_on": "resume" if e["_raw"].startswith("Paused") else "start", "vm_shutdown": "shutdown", "vm_reboot": "reboot", "vm_power_off": "discard" if "Saved" in e["_raw"] else "off", "vm_reset": "reset", "vm_suspend": "pause", "snap_create": "snap", "snap_revert": "revert", "snap_delete": "unsnap"}[op]
    text = {"resume": "Resume it", "start": "Start it", "shutdown": "Ask the system to shut down", "reboot": "Ask the system to shut down, and start it again", "off": "Cut its power", "reset": "Reset it", "pause": "Pause it", "discard": "Throw away its saved memory",
            "snap": f"Create the checkpoint {d.get('name')}", "revert": "Go back to that moment", "unsnap": "Delete it"}[what]
    show = f"Get-VM -Id {e['uid']} | " + DO[what][0]
    if what == "snap":
        show += f" -SnapshotName {_q(d['name'])}"
    if what in ("revert", "unsnap"):
        show = f"Get-VM -Id {e['uid']} | Get-VMSnapshot | Where-Object Id -eq {s['id']} | {DO[what][0]}"
    return text, dict(do=what, uid=e["uid"], snapshot=s.get("id", ""), name=d.get("name", "") if what == "snap" else ""), show


def remarks(e, op, d):
    if op == "snap_create" and d["description"]:
        yield "Hyper-V does not keep a description for its checkpoints: only the name is saved."
    if op == "vm_suspend":
        yield "It stops serving until you resume it. Its memory stays in use on the server."
    if op == "snap_create" and e["state"] == "powered_on":
        yield "It is a standard checkpoint: it also keeps the memory, and the system inside does not know about it." if e["_checkpoints"] == "Standard" else "By its settings it is a production checkpoint: the disks are left consistent, and the memory is not kept."
    if op == "snap_revert":
        yield "If that checkpoint kept the memory, the VM comes back running or saved. If not, it comes back powered off." if d["snapshot"]["memory"] else "It will come back powered off, because that checkpoint did not keep the memory."


def perform(conn, secret, o, limit):
    try:
        winrm.run(conn, secret, FIND + DO[o["do"]][1] + "\nSay @{done=$true}", o, limit)
    except winrm.NoAnswer:
        raise
    except ConnectionFailure as e:
        raise ConnectionFailure(f"Hyper-V did not do it: {e}")
    return ""
