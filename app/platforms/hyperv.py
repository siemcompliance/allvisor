"""Microsoft Hyper-V: a Windows Server or a Windows with the Hyper-V role, through its own PowerShell module over WinRM."""
from ..esxi_config import NotPossible
from ..ssh import ConnectionFailure
from . import lans, machines, winrm

NAME, PORT, TRANSPORT, NODES = "Hyper-V", 5986, "tls", False
OPS = ("vm_power_on", "vm_shutdown", "vm_reboot", "vm_suspend", "vm_power_off", "vm_reset", "snap_create", "snap_revert", "snap_delete", *machines.OPS, *lans.OPS)
LIVE, VLAN = {"nic_add", "nic_network", "disk_add", "disk_expand", "cd_set"}, True
VM_NAME, VM_NAME_HELP = r"[^\s.\x00-\x1f\\/:*?\"<>|](?:[^\x00-\x1f\\/:*?\"<>|]{0,77}[^\s.\x00-\x1f\\/:*?\"<>|])?", "The name has up to 79 characters, without \\ / : * ? \" < > | because its folder has the same one."
SYSTEMS = machines.LINUX_WINDOWS
SNAPSHOT_MEMORY, SNAPSHOT_DESCRIPTION = "vm", False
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
VOLUMES = r"""$t=@{}
foreach($x in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')){if($x.Size){$t[$x.DeviceID]=@{name=$x.DeviceID;kind="$($x.FileSystem)";free=[long]$x.FreeSpace;total=[long]$x.Size;shared=$false}}}
if(Get-Command Get-ClusterSharedVolume -ErrorAction SilentlyContinue){try{foreach($x in @(Get-ClusterSharedVolume -ErrorAction Stop)){foreach($i in @($x.SharedVolumeInfo)){$n="$($i.FriendlyVolumeName)";$t[$n]=@{name=$n;kind='CSV';free=[long]$i.Partition.FreeSpace;total=[long]$i.Partition.Size;shared=$true}}}}catch{}}
"""
INVENTORY = FUNCTIONS + r"""
if(-not (Get-Module -ListAvailable Hyper-V)){throw 'This Windows does not have the Hyper-V PowerShell module. Add the Hyper-V role with its management tools.'}
$h=Get-VMHost;$o=Get-CimInstance Win32_OperatingSystem;$q=Get-CimInstance Win32_ComputerSystem;$p=@(Get-CimInstance Win32_Processor)
""" + VOLUMES + r"""Say @{os="$($o.Caption)";build="$($o.Version)";host="$($q.Name)";vendor="$($q.Manufacturer)";model="$($q.Model)";cpu="$($p[0].Name)";threads=[int]$h.LogicalProcessorCount;memory=[long]$h.MemoryCapacity;
volumes=@($t.Values);switches=@(Get-VMSwitch|ForEach-Object{@{name=$_.Name;kind="$($_.SwitchType)"}});vms=@(Get-VM|ForEach-Object{Vm $_})}
"""
READ = FUNCTIONS + r"""
$v=@(Get-VM|Where-Object{"$($_.Id)" -eq $a.uid});if(-not $v.Count){Say @{gone=$true};return}
$v=$v[0];$r=Vm $v;$r.checkpoints="$($v.CheckpointType)";$r.current="$($v.ParentSnapshotId)"
$r.tools=[bool]@($v.VMIntegrationService|Where-Object{"$($_.Id)" -like '*9F8233AC-BE49-4C79-8EE3-E7E1985B2077' -and $_.Enabled -and ('Ok' -in "$($_.PrimaryOperationalStatus)","$($_.PrimaryStatusDescription)")}).Count
$r.sizes=@($v.HardDrives|ForEach-Object{$z=0;try{$z=[long](Get-VHD -Path $_.Path -ErrorAction Stop).Size}catch{};@{key="$($_.ControllerType) $($_.ControllerNumber):$($_.ControllerLocation)";path="$($_.Path)";bytes=$z;physical=($null -ne $_.DiskNumber)}})
$r.nics=@($v.NetworkAdapters|ForEach-Object{$l=0;try{$l=[int]$_.VlanSetting.AccessVlanId}catch{};@{id="$($_.Id)";name="$($_.Name)";network="$($_.SwitchName)";mac="$($_.MacAddress)";legacy=[bool]$_.IsLegacy;vlan=$l;ip=@($_.IPAddresses)}})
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
                nics=[dict(key=f"{n['name']} {k}" if [m["name"] for m in v["nics"]].count(n["name"]) > 1 else n["name"], network=n["network"], vlan=n["vlan"], _id=n["id"], model="legacy" if n["legacy"] else "synthetic", mac=":".join(n["mac"][i:i + 2] for i in range(0, len(n["mac"]), 2))) for k, n in enumerate(v["nics"], 1)],
                cd=dict(key="DVD", iso=next((p for p in v["dvd"] if p), "")) if v["dvd"] else None, snapshots=l, locked="", _clustered=v["clustered"], _raw=v["state"], _checkpoints=v["checkpoints"])


# ---------- creating and changing VMs ----------
OPTIONS = FUNCTIONS + VOLUMES + r"""
$h=Get-VMHost;$r=@{};foreach($k in @($t.Keys)){$r[$k]=$k+'\Hyper-V'};$m=("$($h.VirtualMachinePath)").TrimEnd('\');if($m -and $t.ContainsKey((Vol $m))){$r[(Vol $m)]=$m}
$l=@();foreach($k in @($t.Keys)){$l+=@(Get-ChildItem -Path ($k+'\') -Directory -ErrorAction SilentlyContinue|Where-Object{$_.Name -match '^(ISO|ISOs|Hyper-V|Images)$'}|ForEach-Object{$_.FullName})};$l+="$($h.VirtualHardDiskPath)";$l+=$m
$f=@{};foreach($k in ($l|Where-Object{$_}|Select-Object -Unique)){foreach($x in @(Get-ChildItem -Path $k -Filter *.iso -File -Recurse -Depth 3 -ErrorAction SilentlyContinue)){$f[$x.FullName]=$x.Name}}
Say @{threads=[int]$h.LogicalProcessorCount;memory=[long]$h.MemoryCapacity;volumes=@($t.Values);folders=$r;switches=@(Get-VMSwitch|ForEach-Object{"$($_.Name)"});isos=@($f.Keys|ForEach-Object{@{id=$_;name=$f[$_]}})}
"""
CREATE = r"""
$d=Join-Path $a.folder $a.name;$p=Join-Path $d "Virtual Hard Disks\$($a.name).vhdx"
if(Test-Path -LiteralPath $p){throw "There is already a disk at $p."}
$g=$(if($a.efi){2}else{1});$x=@{};if($a.network){$x.SwitchName=$a.network}
$v=New-VM -Name $a.name -Generation $g -MemoryStartupBytes ([long]$a.ram*1MB) -Path $a.folder -NewVHDPath $p -NewVHDSizeBytes ([long]$a.gb*1GB) @x
try{
Set-VMProcessor -VM $v -Count $a.cpus;Set-VMMemory -VM $v -DynamicMemoryEnabled $false
if((Get-Command Set-VM).Parameters.ContainsKey('AutomaticCheckpointsEnabled')){Set-VM -VM $v -AutomaticCheckpointsEnabled $false}
if(-not $a.network){@(Get-VMNetworkAdapter -VM $v)|Remove-VMNetworkAdapter}elseif($a.vlan){Set-VMNetworkAdapterVlan -VMNetworkAdapter @(Get-VMNetworkAdapter -VM $v)[0] -Access -VlanId $a.vlan}
if($g -eq 2){Add-VMDvdDrive -VM $v;if($a.so -eq 'linux'){Set-VMFirmware -VM $v -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority}elseif($a.so -eq 'other'){Set-VMFirmware -VM $v -EnableSecureBoot Off}
Set-VMFirmware -VM $v -BootOrder (@(Get-VMHardDiskDrive -VM $v)+@(Get-VMDvdDrive -VM $v)+@(Get-VMNetworkAdapter -VM $v))}
if($a.iso){$c=@(Get-VMDvdDrive -VM $v)[0];Set-VMDvdDrive -VMDvdDrive $c -Path $a.iso}
if($a.so -eq 'win11'){Set-VMKeyProtector -VM $v -NewLocalKeyProtector;Enable-VMTPM -VM $v}
}catch{$e=$_.Exception.Message;try{Remove-VM -VM $v -Force -Confirm:$false;Remove-Item -LiteralPath $p -Force}catch{$e+=" What had been created could not be removed: $($_.Exception.Message)"};throw $e}
"""
OFF = "if(\"$($v.State)\" -ne $a.raw){throw 'The VM was powered on or off in the meantime. Nothing was done: prepare the change again.'}\n"
DISK = r"""$k=@($v.HardDrives|Where-Object{"$($_.ControllerType) $($_.ControllerNumber):$($_.ControllerLocation)" -eq $a.key -and "$($_.Path)" -eq $a.path});if(-not $k.Count){throw 'That disk no longer exists.'};$k=$k[0]
"""
NIC = r"""$k=@($v.NetworkAdapters|Where-Object{"$($_.Id)" -eq $a.nic});if(-not $k.Count){throw 'That network adapter no longer exists.'};$k=$k[0]
"""
LAN = r"""if($a.vlan){Set-VMNetworkAdapterVlan -VMNetworkAdapter $k -Access -VlanId $a.vlan}else{Set-VMNetworkAdapterVlan -VMNetworkAdapter $k -Untagged}
"""
# Who else has these files: another VM, or a disk that only keeps what changed from them.
OTHERS = r"""$q=@($v.HardDrives|Where-Object{$_.Path -and $null -eq $_.DiskNumber});$mine=@($q|Where-Object{-not $_.SupportPersistentReservations -and $_.Path -notlike '*.vhds'}|ForEach-Object{"$($_.Path)"});$left=@($v.HardDrives|Where-Object{"$($_.Path)" -notin $mine}|ForEach-Object{"$($_.Path)"})
foreach($o in @(Get-VM|Where-Object{"$($_.Id)" -ne $a.uid})){foreach($y in @($o.HardDrives|Where-Object{$_.Path -and $null -eq $_.DiskNumber})){$z="$($y.Path)";for($i=0;$z -and $i -lt 60;$i++){if($z -in $mine){throw "The VM $($o.Name) also uses $z. Remove it from one of them first."};try{$z="$((Get-VHD -Path $z -ErrorAction Stop).ParentPath)"}catch{$z=''}}}}
"""
CHANGE = {
    "edit": r"""if($a.cpus){Set-VMProcessor -VM $v -Count $a.cpus}
if($a.ram){$b=[long]$a.ram*1MB;$m=Get-VMMemory -VM $v;if($m.DynamicMemoryEnabled){Set-VMMemory -VM $v -StartupBytes $b -MinimumBytes ([Math]::Min([long]$m.Minimum,$b)) -MaximumBytes ([Math]::Max([long]$m.Maximum,$b))}else{Set-VMMemory -VM $v -StartupBytes $b}}
if($a.name){Rename-VM -VM $v -NewName $a.name}""",
    "nic_add": "$k=Add-VMNetworkAdapter -VM $v -SwitchName $a.network -Passthru\n" + LAN, "nic_network": NIC + "Connect-VMNetworkAdapter -VMNetworkAdapter $k -SwitchName $a.network\n" + LAN, "nic_remove": NIC + "Remove-VMNetworkAdapter -VMNetworkAdapter $k",
    "disk_add": r"""$p='';for($i=1;$i -lt 100;$i++){$p=Join-Path (Join-Path $a.folder $v.Name) "Virtual Hard Disks\$($v.Name)-$i.vhdx";if(-not (Test-Path -LiteralPath $p)){break}}
$null=New-VHD -Path $p -SizeBytes ([long]$a.gb*1GB) -Dynamic
try{if(-not @(Get-VMScsiController -VM $v).Count){Add-VMScsiController -VM $v};Add-VMHardDiskDrive -VM $v -ControllerType SCSI -Path $p}catch{$e=$_.Exception.Message;try{Remove-Item -LiteralPath $p -Force}catch{$e+=" The new disk, $p, could not be deleted."};throw $e}""",
    "disk_expand": DISK + "Resize-VHD -Path $k.Path -SizeBytes ([long]$a.gb*1GB)", "disk_remove": DISK + "Remove-VMHardDiskDrive -VMHardDiskDrive $k",
    "cd_set": r"""$k=@(Get-VMDvdDrive -VM $v);if($k.Count){if($a.iso){Set-VMDvdDrive -VMDvdDrive $k[0] -Path $a.iso}else{$k|ForEach-Object{Set-VMDvdDrive -VMDvdDrive $_ -Path $null}}}elseif($a.iso){Add-VMDvdDrive -VM $v -Path $a.iso}""",
    "delete": OTHERS + r"""$s=@(Get-VMSnapshot -VM $v|Where-Object{-not "$($_.ParentSnapshotId)"});foreach($x in $s){Remove-VMSnapshot -VMSnapshot $x -IncludeAllChildSnapshots -Confirm:$false}
if($s.Count){for($i=0;;$i++){$v=@(Get-VM|Where-Object{"$($_.Id)" -eq $a.uid})[0];if(-not @(Get-VMSnapshot -VM $v).Count -and -not @($v.HardDrives|Where-Object{$_.Path -like '*.avhd*'}).Count){break};if($i -gt 900){throw 'Its checkpoints are still being merged. The VM was not deleted: try again later.'};Start-Sleep -Seconds 2}}
$mine=@($v.HardDrives|Where-Object{$_.Path -and $null -eq $_.DiskNumber -and "$($_.Path)" -notin $left}|ForEach-Object{"$($_.Path)"})
Remove-VM -VM $v -Force -Confirm:$false
$w=@();foreach($p in $mine){try{Remove-Item -LiteralPath $p -Force -ErrorAction Stop}catch{$w+=$p}}
if($w.Count){Say @{note="The VM was deleted, but these files could not be: $($w -join ', ')"};return}""",
}


def options(conn, secret, node=""):
    i = winrm.run(conn, secret, OPTIONS, limit=120)
    return dict(nodes=[], node="", networks=[dict(name=n) for n in sorted(i["switches"])], storages=[dict(name=x["name"], type=x["kind"], free_space=x["free"], total=x["total"], folder=i["folders"][x["name"]]) for x in sorted(i["volumes"], key=lambda x: x["name"])],
                isos=sorted(i["isos"], key=lambda x: x["name"]), threads=i["threads"], ram_mb=i["memory"] // 2**20, iso_help="They are looked for in the folders of Hyper-V, and in those called ISO at the root of each disk.")


def deleting(conn, secret, e):
    try:
        left = winrm.run(conn, secret, FIND + OTHERS + "Say @{left=@($left)}", dict(uid=e["uid"], snapshot=""), 120)["left"]
    except ConnectionFailure as x:
        raise NotPossible(str(x)) if "Remove it from one of them first" in str(x) else x
    return [f"These disks are physical or shared, so they are not deleted: {', '.join(left)}."] if left else []


def cannot(e):
    return "This VM belongs to a Windows failover cluster, which keeps its own note of what it has. Change it from Failover Cluster Manager for now." if e["_clustered"] else ""


def _configure(e, op, d):
    """-> (text, what to do, equivalent command)"""
    n, vm = d.get("network"), f"Get-VM -Id {e['uid']} | " if e else ""
    lan = dict(network=n["name"], vlan=d["vlan"]) if n else dict(network="", vlan=0)
    tail = f" -SwitchName {_q(n['name'])}" + (f", VLAN {d['vlan']}" if d["vlan"] else "") if n else ""
    if op == "vm_create":
        a = d["storage"]
        return f"Create it in {a['folder']}, with a {d['disk_gb']} GB disk", dict(do="create", name=d["name"], so=d["so"], efi=d["efi"], cpus=d["cpus"], ram=d["ram_mb"], gb=d["disk_gb"], folder=a["folder"], iso=d["iso"]["id"] if d["iso"] else "", **lan), f"New-VM -Name {_q(d['name'])} -Generation {2 if d['efi'] else 1} -MemoryStartupBytes {d['ram_mb']}MB -NewVHDSizeBytes {d['disk_gb']}GB{tail}"
    if op == "vm_edit":
        return "Save the configuration", dict(do="edit", name=d.get("name", ""), cpus=d.get("cpus", 0), ram=d.get("ram_mb", 0)), " ; ".join(vm + x for x in ([f"Set-VMProcessor -Count {d['cpus']}"] if "cpus" in d else []) + ([f"Set-VMMemory -StartupBytes {d['ram_mb']}MB"] if "ram_mb" in d else []) + ([f"Rename-VM -NewName {_q(d['name'])}"] if "name" in d else []))
    if op == "nic_add":
        if e["state"] != "powered_off" and e["firmware"] == "bios":
            raise NotPossible("It is a generation 1 VM: adapters can only be added to it while it is powered off.")
        return f"Add it, on {n['name']}", dict(do=op, **lan), f"{vm}Add-VMNetworkAdapter{tail}"
    if op == "nic_network":
        return f"Move {d['nic']['key']} to {n['name']}", dict(do=op, nic=d["nic"]["_id"], **lan), f"{vm}Get-VMNetworkAdapter | Connect-VMNetworkAdapter{tail}"
    if op == "nic_remove":
        return f"Remove {d['nic']['key']}" + (f", which is on {d['nic']['network']}" if d["nic"]["network"] else ""), dict(do=op, nic=d["nic"]["_id"]), f"{vm}Remove-VMNetworkAdapter -Name {_q(d['nic']['key'])}"
    if op == "disk_add":
        return f"Create it in {d['storage']['folder']}, {d['disk_gb']} GB", dict(do=op, folder=d["storage"]["folder"], gb=d["disk_gb"]), f"New-VHD -SizeBytes {d['disk_gb']}GB -Dynamic ; {vm}Add-VMHardDiskDrive -ControllerType SCSI"
    if op == "disk_expand":
        x = d["disk"]
        if e["snapshots"] or ".avhd" in x["path"].lower():
            raise NotPossible("The VM has checkpoints, and Hyper-V does not expand its disks until they are deleted.")
        if e["state"] != "powered_off" and not (x["key"].startswith("SCSI") and x["path"].lower().endswith(".vhdx")):
            raise NotPossible("That disk can only be expanded while the VM is powered off.")
        return f"Expand {x['key']}", dict(do=op, key=x["key"], path=x["path"], gb=d["disk_gb"]), f"Resize-VHD -Path {_q(x['path'])} -SizeBytes {d['disk_gb']}GB"
    if op == "disk_remove":
        return f"Disconnect {d['disk']['key']}", dict(do=op, key=d["disk"]["key"], path=d["disk"]["path"]), f"{vm}Remove-VMHardDiskDrive"
    if op == "cd_set":
        if not e["cd"] and e["state"] != "powered_off" and e["firmware"] == "bios":
            raise NotPossible("The VM has no CD drive, and it can only be added with the VM powered off.")
        return f"Connect {d['iso']['name']}" if d["iso"] else "Leave the CD empty", dict(do=op, iso=d["iso"]["id"] if d["iso"] else ""), f"{vm}Set-VMDvdDrive -Path " + (_q(d["iso"]["id"]) if d["iso"] else "$null")
    return "Delete the VM, its checkpoints and its disks", dict(do="delete"), f"{vm}Remove-VM -Force ; Remove-Item …"


# ---------- networks ----------
# A NIC is offered only if the server does not use it: turning the one it is reached through into a switch would cut everything off.
SWITCHES = r"""$w=@(Get-VMSwitch);$busy=@($w|ForEach-Object{"$($_.NetAdapterInterfaceDescription)";@($_.NetAdapterInterfaceDescriptions)|ForEach-Object{"$_"}})
$n=@(Get-NetAdapter -Physical|Where-Object{"$($_.InterfaceDescription)" -notin $busy -and "$($_.Status)" -ne 'Disabled'}|Where-Object{$i=$_.ifIndex;-not @(Get-NetIPAddress -InterfaceIndex $i -ErrorAction SilentlyContinue|Where-Object{"$($_.IPAddress)" -notlike '169.254.*' -and "$($_.IPAddress)" -notlike 'fe80*'}).Count -and -not @(Get-NetAdapterBinding -Name $_.Name -ErrorAction SilentlyContinue|Where-Object{$_.ComponentID -eq 'ms_implat' -and $_.Enabled}).Count})
"""
SWITCH = {
    "read": "Say @{switches=@($w|ForEach-Object{@{id=\"$($_.Id)\";name=$_.Name;kind=\"$($_.SwitchType)\";own=[bool]$_.AllowManagementOS;nic=\"$($_.NetAdapterInterfaceDescription)\"}});nics=@($n|ForEach-Object{@{name=$_.Name;what=\"$($_.InterfaceDescription)\";up=(\"$($_.Status)\" -eq 'Up')}})}",
    "net_create": "if($a.nic){if(-not @($n|Where-Object{$_.Name -eq $a.nic}).Count){throw 'That NIC is no longer free.'};$null=New-VMSwitch -Name $a.name -NetAdapterName $a.nic -AllowManagementOS $false}else{$null=New-VMSwitch -Name $a.name -SwitchType $a.kind}",
    "net_delete": "$k=@($w|Where-Object{\"$($_.Id)\" -eq $a.uid});if(-not $k.Count){throw 'That network no longer exists.'};$n=$k[0].Name;$q=@(Get-VM|Where-Object{$n -in @($_.NetworkAdapters|ForEach-Object{\"$($_.SwitchName)\"})});if($q.Count){throw \"These VMs use it: $(@($q|ForEach-Object{$_.Name}) -join ', ').\"};Remove-VMSwitch -VMSwitch $k[0] -Force -Confirm:$false",
}


def networks(conn, secret):
    i = winrm.run(conn, secret, SWITCHES + SWITCH["read"], limit=90)
    where = {"Internal": "The VMs and the server", "Private": "Only between the VMs"}
    return dict(on=[dict(id="nic:" + x["name"], name=f"The NIC {x['name']} ({x['what']})" + ("" if x["up"] else ", without cable")) for x in sorted(i["nics"], key=lambda x: x["name"])] + [dict(id="Internal", name="Only between the VMs and the server"), dict(id="Private", name="Only between the VMs of this server")],
                networks=[dict(id=x["id"], name=x["name"], vlan=0, on=where.get(x["kind"], x["nic"]), keep="Windows makes it by itself" if x["id"].lower() == "c08cb7b8-9b3c-408e-8e30-5e16a3aeb444" else "the server itself uses that NIC through it" if x["own"] and x["kind"] == "External" else "") for x in i["switches"]],
                name=(r"[^\s\x00-\x1f][^\x00-\x1f]{0,63}", "The name has up to 64 characters."), note="The NICs that the server uses itself are not offered: it could be cut off. On Hyper-V, the VLAN is chosen in each VM.")


def network_order(op, d):
    if op == "net_delete":
        return "Delete the switch", dict(uid=d["network"]["id"]), f"Get-VMSwitch -Id {d['network']['id']} | Remove-VMSwitch -Force", []
    k = d["on"]["id"]
    nic = k[4:] if k.startswith("nic:") else ""
    return f"Create the switch on {'the NIC ' + nic if nic else d['on']['name'][0].lower() + d['on']['name'][1:]}" if nic else f"Create the switch: {d['on']['name'].lower()}", dict(name=d["name"], nic=nic, kind="" if nic else k), f"New-VMSwitch -Name {_q(d['name'])} " + (f"-NetAdapterName {_q(nic)} -AllowManagementOS $false" if nic else f"-SwitchType {k}"), ["If this server is in a failover cluster, create it with the same name on all of its nodes."] if nic else []


def network_perform(conn, secret, o, limit):
    try:
        winrm.run(conn, secret, SWITCHES + SWITCH[o["lan"]] + "\nSay @{done=$true}", o, limit)
    except winrm.NoAnswer:
        raise
    except ConnectionFailure as e:
        raise ConnectionFailure(f"Hyper-V did not do it: {e}")
    return ""


def order(e, op, d, o=None):
    if op in machines.OPS:
        text, x, show = _configure(e, op, d)
        return text, dict(x, uid=e["uid"] if e else "", raw=e["_raw"] if e else "", snapshot=""), show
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
    if op == "disk_remove":
        yield f"The data is not deleted: it stays in {d['disk']['path']}."
    if op == "vm_suspend":
        yield "It stops serving until you resume it. Its memory stays in use on the server."
    if op == "snap_create" and e["state"] == "powered_on":
        yield "It is a standard checkpoint: it also keeps the memory, and the system inside does not know about it." if e["_checkpoints"] == "Standard" else "By its settings it is a production checkpoint: the disks are left consistent, and the memory is not kept."
    if op == "snap_revert":
        yield "If that checkpoint kept the memory, the VM comes back running or saved. If not, it comes back powered off." if d["snapshot"]["memory"] else "It will come back powered off, because that checkpoint did not keep the memory."


def perform(conn, secret, o, limit):
    try:
        r = winrm.run(conn, secret, (CREATE if o["do"] == "create" else FIND + (OFF + CHANGE[o["do"]] if "raw" in o else DO[o["do"]][1])) + "\nSay @{done=$true}", o, limit)
    except winrm.NoAnswer:
        raise
    except ConnectionFailure as e:
        raise ConnectionFailure(f"Hyper-V did not do it: {e}")
    return r.get("note", "")
