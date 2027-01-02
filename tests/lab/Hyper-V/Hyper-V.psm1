# A stand-in for Microsoft's module: the same cmdlets, parameters and rules, with its VMs in a JSON file.
# Its states and types are enumerations, like the real ones: ConvertTo-Json turns them into numbers if nobody takes care.
enum VMState {Other=1; Running=2; Off=3; Saved=6; Paused=9; Starting=10}
enum SnapshotType {Standard=0; Recovery=1}
enum CheckpointType {Disabled=2; Production=3; ProductionOnly=4; Standard=5}
$F = $env:FAKE_HYPERV
function Load { Get-Content -Raw $F | ConvertFrom-Json }
function Save($d) { ConvertTo-Json $d -Depth 10 | Set-Content "$F.new"; Move-Item -Force "$F.new" $F }
function Note($t) { Add-Content "$F.log" $t }
class VirtualMachine { $Id; $Name; [VMState]$State; $ProcessorCount; $MemoryStartup; $MemoryAssigned; $Generation; $IsClustered; $Path; $HardDrives; $NetworkAdapters; $DVDDrives; $VMIntegrationService; [CheckpointType]$CheckpointType; $ParentSnapshotId }
class VMSnapshot { $Id; $Name; [VMState]$State; [SnapshotType]$SnapshotType; $ParentSnapshotId; $CreationTime; $Notes; $VMId }
function Get-VM { [CmdletBinding()] param([string[]]$Name)
  foreach ($v in (Load).vms) {
    [VirtualMachine]@{Id=[guid]$v.id; Name=$v.name; State=$v.state; ProcessorCount=$v.cpus; MemoryStartup=$v.memory; MemoryAssigned=$(if ($v.state -eq 'Running') {$v.memory} else {0}); Generation=$v.generation; IsClustered=$v.clustered; Path='D:\VMs';
      HardDrives=@($v.disks | ForEach-Object -Begin {$i=0} -Process {[pscustomobject]@{Path=$_; ControllerType='SCSI'; ControllerNumber=0; ControllerLocation=$i++; DiskNumber=$null; SupportPersistentReservations=$false; VMId=$v.id}}); DVDDrives=@($(if ($v.dvd -ne 'none') {[pscustomobject]@{Path=$v.dvd; VMId=$v.id}}));
      NetworkAdapters=@($v.nics | ForEach-Object {[pscustomobject]@{Id=$_.id; Name='Network Adapter'; SwitchName=$_.switch; MacAddress='00155D010203'; IsLegacy=$false; IPAddresses=@('10.0.0.9', 'fe80::1'); VMId=$v.id; VlanSetting=[pscustomobject]@{AccessVlanId=$_.vlan}}});
      VMIntegrationService=@([pscustomobject]@{Id="Microsoft:$($v.id)\9F8233AC-BE49-4C79-8EE3-E7E1985B2077"; Enabled=$true; PrimaryOperationalStatus=$(if ($v.tools) {'Ok'} else {'NoContact'}); PrimaryStatusDescription='?'});
      CheckpointType=$v.checkpoints; ParentSnapshotId=$(if ($v.current) {[guid]$v.current})} } }
function Get-VMHost { [pscustomobject]@{LogicalProcessorCount=16; MemoryCapacity=68719476736; VirtualMachinePath='D:\VMs\'; VirtualHardDiskPath='D:\VMs'} }
enum VMSwitchType {Private=0; Internal=1; External=2}
class VMSwitch { $Id; $Name; [VMSwitchType]$SwitchType; $AllowManagementOS; $NetAdapterInterfaceDescription; $NetAdapterInterfaceDescriptions }
function Get-VMSwitch { [VMSwitch]@{Id=[guid]'11111111-0000-0000-0000-000000000001'; Name='External ñ'; SwitchType='External'; AllowManagementOS=$true; NetAdapterInterfaceDescription='Intel 1'; NetAdapterInterfaceDescriptions=@('Intel 1')}; [VMSwitch]@{Id=[guid]'11111111-0000-0000-0000-000000000002'; Name='Inside'; SwitchType='Internal'; AllowManagementOS=$true}
  foreach ($x in @((Load).switches | Where-Object {$_})) { [VMSwitch]@{Id=[guid]$x.id; Name=$x.name; SwitchType=$x.kind; AllowManagementOS=$false; NetAdapterInterfaceDescription=$x.nic; NetAdapterInterfaceDescriptions=@($x.nic)} } }
function New-VMSwitch { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][string]$Name, [string]$NetAdapterName, [Nullable[bool]]$AllowManagementOS, [string]$SwitchType)
  if ($NetAdapterName -and $SwitchType) { throw 'Parameter set cannot be resolved.' }; $d = Load; if (-not $d.PSObject.Properties['switches']) { $d | Add-Member switches @() }
  $d.switches = @($d.switches) + [pscustomobject]@{id="$([guid]::NewGuid())"; name=$Name; kind=$(if ($NetAdapterName) {'External'} else {$SwitchType}); nic=$(if ($NetAdapterName) {(Get-NetAdapter -Physical | Where-Object Name -eq $NetAdapterName).InterfaceDescription} else {''})}; Save $d; Note "switch $Name" }
function Remove-VMSwitch { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][VMSwitch]$VMSwitch, [switch]$Force) $d = Load; $d.switches = @($d.switches | Where-Object id -ne "$($VMSwitch.Id)"); Save $d; Note "unswitch $($VMSwitch.Name)" }
function Get-NetAdapter { [CmdletBinding()] param([switch]$Physical) 1..4 | ForEach-Object { [pscustomobject]@{Name="NIC $_"; InterfaceDescription="Intel $_"; ifIndex=$_; Status=$(if ($_ -eq 4) {'Disconnected'} else {'Up'})} } }
function Get-NetIPAddress { [CmdletBinding()] param($InterfaceIndex) if ($InterfaceIndex -eq 2) { [pscustomobject]@{IPAddress='10.0.0.2'} } elseif ($InterfaceIndex -eq 3) { [pscustomobject]@{IPAddress='169.254.3.3'}; [pscustomobject]@{IPAddress='fe80::3%3'} } else { Write-Error 'No matching objects found.' } }
function Get-NetAdapterBinding { [CmdletBinding()] param($Name) [pscustomobject]@{ComponentID='ms_implat'; Enabled=$false} }
function Get-VHD { [CmdletBinding()] param([Parameter(Mandatory)]$Path) if ($Path -like '*missing*') { throw 'not found' }; $x = (Load).files.$Path; [pscustomobject]@{Size=$(if ($x) {$x.size} else {42949672960}); ParentPath=$(if ($x) {$x.parent} else {''})} }
function Get-CimInstance { param($ClassName, $Filter)
  switch ($ClassName) { 'Win32_OperatingSystem' {[pscustomobject]@{Caption='Microsoft Windows Server 2025 Standard'; Version='10.0.26100'}} 'Win32_ComputerSystem' {[pscustomobject]@{Name='HV1'; Manufacturer='Dell Inc.'; Model='R650'}}
    'Win32_Processor' {[pscustomobject]@{Name='Xeon'}; [pscustomobject]@{Name='Xeon'}} 'Win32_LogicalDisk' {[pscustomobject]@{DeviceID='C:'; FileSystem='NTFS'; FreeSpace=[uint64]50gb; Size=[uint64]100gb}; [pscustomobject]@{DeviceID='D:'; FileSystem='ReFS'; FreeSpace=[uint64]500gb; Size=[uint64]1000gb}} } }
function Get-ClusterSharedVolume { [CmdletBinding()] param() Write-Error 'The cluster service is not running.' }
function Get-VMSnapshot { [CmdletBinding()] param([Parameter(Mandatory)][VirtualMachine]$VM)
  foreach ($s in ((Load).vms | Where-Object id -eq "$($VM.Id)").snapshots) { [VMSnapshot]@{Id=[guid]$s.id; Name=$s.name; State=$s.state; SnapshotType=$s.type; ParentSnapshotId=$(if ($s.parent) {[guid]$s.parent}); CreationTime=([datetime]'2026-12-30T10:00:00Z').ToLocalTime(); VMId="$($VM.Id)"} } }
function Change($vm, [string[]]$from, $to, $what) {
  $d = Load; $v = $d.vms | Where-Object id -eq "$($vm.Id)"
  if ($v.fails) { throw $v.fails }
  if ($v.state -notin $from) { throw "'$($v.name)' failed to change state. The operation cannot be performed while the virtual machine is in its current state." }
  $v.state = $to; Save $d; Note "$what $($v.name)" }
function Start-VM { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][VirtualMachine]$VM) if ((Load).vms | Where-Object {$_.id -eq "$($VM.Id)" -and $_.nostart}) { throw 'Not enough memory in the system.' }; Change $VM Off,Saved Running start }
function Resume-VM { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][VirtualMachine]$VM) Change $VM Paused Running resume }
function Suspend-VM { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][VirtualMachine]$VM) Change $VM Running Paused suspend }
function Stop-VM { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][VirtualMachine]$VM, [switch]$TurnOff, [switch]$Force) if ($TurnOff) { Change $VM Running,Paused Off turnoff } else { Change $VM Running Off shutdown } }
function Restart-VM { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][VirtualMachine]$VM, [switch]$Force) if (-not $Force) { throw 'needs a confirmation' }; Change $VM Running Running reset }
function Remove-VMSavedState { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][VirtualMachine]$VM) Change $VM Saved Off discard }
function Checkpoint-VM { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][VirtualMachine]$VM, [string]$SnapshotName)
  $d = Load; $v = $d.vms | Where-Object id -eq "$($VM.Id)"; $i = "$([guid]::NewGuid())"
  $v.snapshots = @($v.snapshots) + @([pscustomobject]@{id=$i; name=$SnapshotName; state=$(if ($v.state -eq 'Running' -and $v.checkpoints -eq 'Standard') {'Running'} else {'Off'}); type='Standard'; parent=$v.current}); $v.current = $i; Save $d; Note "checkpoint $($v.name)" }
function Restore-VMSnapshot { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][VMSnapshot]$VMSnapshot)
  $d = Load; $v = $d.vms | Where-Object id -eq $VMSnapshot.VMId; $v.state = "$($VMSnapshot.State)"; $v.current = "$($VMSnapshot.Id)"; Save $d; Note "restore $($VMSnapshot.Name)" }
function Remove-VMSnapshot { [CmdletBinding(SupportsShouldProcess)] param([Parameter(Mandatory)][VMSnapshot]$VMSnapshot, [switch]$IncludeAllChildSnapshots)
  if ($IncludeAllChildSnapshots) { $d = Load; $v = $d.vms | Where-Object id -eq $VMSnapshot.VMId; $v.snapshots = @(); $v.current = $null; Save $d; Note "remove all $($v.name)"; return }
  $d = Load; $v = $d.vms | Where-Object id -eq $VMSnapshot.VMId; $p = ($v.snapshots | Where-Object id -eq "$($VMSnapshot.Id)").parent
  $v.snapshots = @($v.snapshots | Where-Object id -ne "$($VMSnapshot.Id)"); foreach ($s in $v.snapshots) { if ($s.parent -eq "$($VMSnapshot.Id)") { $s.parent = $p } }; if ($v.current -eq "$($VMSnapshot.Id)") { $v.current = $p }; Save $d; Note "remove $($VMSnapshot.Name)" }

# ---------- creating and changing ----------
function Alter($id, $what, [scriptblock]$do) { $d = Load; $v = $d.vms | Where-Object id -eq "$id"; if ($v.fails) { throw $v.fails }; . $do; Save $d; Note "$what $($v.name)" }
function Off($v) { if ($v.state -ne 'Off') { throw 'The operation cannot be performed while the virtual machine is in its current state.' } }
function File($d, $path, $size) { if ($d.files.$path) { throw 'The file exists.' }; $d.files | Add-Member -NotePropertyName $path -NotePropertyValue ([pscustomobject]@{size=[long]$size; parent=''}) }
function Ours($p) { $p -match '^([A-Za-z]:|\\\\)' }
function Join-Path { param([Parameter(Position=0)]$Path, [Parameter(Position=1)]$ChildPath) $Path.TrimEnd('\') + '\' + $ChildPath }
function Test-Path { param([Parameter(Position=0)]$Path, $LiteralPath) $p = "$Path$LiteralPath"; if (Ours $p) { [bool](Load).files.$p } else { Microsoft.PowerShell.Management\Test-Path -LiteralPath $p } }
function Remove-Item { [CmdletBinding()] param([Parameter(Position=0)]$Path, $LiteralPath, [switch]$Force) if (Ours $LiteralPath) { $d = Load; if (-not $d.files.$LiteralPath) { throw 'not found' }; $d.files.PSObject.Properties.Remove($LiteralPath); Save $d; Note "delete $LiteralPath" } else { Microsoft.PowerShell.Management\Remove-Item -LiteralPath "$Path$LiteralPath" -Force } }
function Get-ChildItem { [CmdletBinding()] param($Path, $Filter, [switch]$Directory, [switch]$File, [switch]$Recurse, $Depth)
  if ($Directory) { if ($Path -eq 'D:\') { [pscustomobject]@{Name='ISO'; FullName='D:\ISO'} } } elseif ($Path -eq 'D:\ISO') { [pscustomobject]@{Name='debian ñ.iso'; FullName='D:\ISO\debian ñ.iso'} } }
function New-VM { [CmdletBinding()] param($Name, $Generation, [long]$MemoryStartupBytes, $Path, $NewVHDPath, [long]$NewVHDSizeBytes, $SwitchName)
  $d = Load; File $d $NewVHDPath $NewVHDSizeBytes; $i = "$([guid]::NewGuid())"; if ($SwitchName -and $SwitchName -notin (Get-VMSwitch).Name) { throw 'no such switch' }
  $d.vms = @($d.vms) + [pscustomobject]@{id=$i; name=$Name; state='Off'; cpus=1; memory=$MemoryStartupBytes; generation=$Generation; clustered=$false; disks=@($NewVHDPath); nics=@([pscustomobject]@{id="Microsoft:$i\1"; switch=$SwitchName; vlan=0}); dvd=$(if ($Generation -eq 2) {'none'} else {$null}); tools=$false; checkpoints='Production'; current=$null; snapshots=@(); nostart=$false; fails=$null; firmware=@{}}
  Save $d; Note "new $Name"; Get-VM | Where-Object {"$($_.Id)" -eq $i} }
function Set-VM { [CmdletBinding()] param($VM, [bool]$AutomaticCheckpointsEnabled) }
function Set-VMProcessor { [CmdletBinding()] param($VM, $Count) Alter $VM.Id cpu { Off $v; $v.cpus = $Count } }
function Get-VMMemory { [CmdletBinding()] param($VM) [pscustomobject]@{DynamicMemoryEnabled=$true; Minimum=[long]512mb; Maximum=[long]8gb} }
function Set-VMMemory { [CmdletBinding()] param($VM, $DynamicMemoryEnabled, [long]$StartupBytes, [long]$MinimumBytes, [long]$MaximumBytes) if ($StartupBytes) { if ($MaximumBytes -and ($StartupBytes -gt $MaximumBytes -or $StartupBytes -lt $MinimumBytes)) { throw 'bad memory' }; Alter $VM.Id memory { Off $v; $v.memory = $StartupBytes } } }
function Rename-VM { [CmdletBinding()] param($VM, $NewName) Alter $VM.Id rename { $v.name = $NewName } }
function Get-VMNetworkAdapter { [CmdletBinding()] param($VM) (Get-VM | Where-Object {"$($_.Id)" -eq "$($VM.Id)"}).NetworkAdapters }
function Add-VMNetworkAdapter { [CmdletBinding()] param($VM, $SwitchName, [switch]$Passthru) $n = "Microsoft:$($VM.Id)\$(Get-Random)"; Alter $VM.Id nic { $v.nics = @($v.nics) + [pscustomobject]@{id=$n; switch=$SwitchName; vlan=0} }; if ($Passthru) { Get-VMNetworkAdapter -VM $VM | Where-Object Id -eq $n } }
function Connect-VMNetworkAdapter { [CmdletBinding()] param($VMNetworkAdapter, $SwitchName) Alter $VMNetworkAdapter.VMId connect { ($v.nics | Where-Object id -eq $VMNetworkAdapter.Id).switch = $SwitchName } }
function Set-VMNetworkAdapterVlan { [CmdletBinding()] param($VMNetworkAdapter, [switch]$Access, [switch]$Untagged, $VlanId) Alter $VMNetworkAdapter.VMId vlan { ($v.nics | Where-Object id -eq $VMNetworkAdapter.Id).vlan = $(if ($Access) {$VlanId} else {0}) } }
function Remove-VMNetworkAdapter { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$VMNetworkAdapter) process { Alter $VMNetworkAdapter.VMId unplug { Off $v; $v.nics = @($v.nics | Where-Object id -ne $VMNetworkAdapter.Id) } } }
function Get-VMHardDiskDrive { [CmdletBinding()] param($VM) (Get-VM | Where-Object {"$($_.Id)" -eq "$($VM.Id)"}).HardDrives }
function Get-VMDvdDrive { [CmdletBinding()] param($VM) (Get-VM | Where-Object {"$($_.Id)" -eq "$($VM.Id)"}).DVDDrives }
function Add-VMDvdDrive { [CmdletBinding()] param($VM, $Path) Alter $VM.Id dvd { $v.dvd = $Path } }
function Set-VMDvdDrive { [CmdletBinding()] param($VMDvdDrive, $Path) Alter $VMDvdDrive.VMId dvd { $v.dvd = $Path } }
function Set-VMFirmware { [CmdletBinding()] param($VM, $EnableSecureBoot, $SecureBootTemplate, $BootOrder) Alter $VM.Id firmware { if ($v.generation -ne 2) { throw 'generation 1' }; if ($SecureBootTemplate) { $v.firmware | Add-Member template $SecureBootTemplate }; if ($BootOrder) { $v.firmware | Add-Member order @($BootOrder).Count } } }
function Set-VMKeyProtector { [CmdletBinding()] param($VM, [switch]$NewLocalKeyProtector) Alter $VM.Id key { $v.firmware | Add-Member key $true } }
function Enable-VMTPM { [CmdletBinding()] param($VM) if ((Load).notpm) { throw 'no TPM here' }; Alter $VM.Id tpm { if (-not $v.firmware.key) { throw 'no key' }; $v.firmware | Add-Member tpm $true } }
function New-VHD { [CmdletBinding()] param($Path, [long]$SizeBytes, [switch]$Dynamic) $d = Load; File $d $Path $SizeBytes; Save $d }
function Resize-VHD { [CmdletBinding()] param($Path, [long]$SizeBytes) $d = Load; $d.files.$Path.size = $SizeBytes; Save $d }
function Get-VMScsiController { [CmdletBinding()] param($VM) 1 }
function Add-VMScsiController { [CmdletBinding()] param($VM) }
function Add-VMHardDiskDrive { [CmdletBinding()] param($VM, $ControllerType, $Path) Alter $VM.Id disk { $v.disks = @($v.disks) + $Path } }
function Remove-VMHardDiskDrive { [CmdletBinding()] param($VMHardDiskDrive) Alter $VMHardDiskDrive.VMId undisk { Off $v; $v.disks = @($v.disks | Where-Object {$_ -ne $VMHardDiskDrive.Path}) } }
function Remove-VM { [CmdletBinding(SupportsShouldProcess)] param($VM, [switch]$Force) $d = Load; $v = $d.vms | Where-Object id -eq "$($VM.Id)"; Off $v; $d.vms = @($d.vms | Where-Object id -ne "$($VM.Id)"); Save $d; Note "removed $($v.name)" }
