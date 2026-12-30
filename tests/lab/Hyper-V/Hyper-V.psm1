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
      HardDrives=@($v.disks | ForEach-Object {[pscustomobject]@{Path=$_; ControllerType='SCSI'; ControllerNumber=0; ControllerLocation=0; DiskNumber=$null}}); DVDDrives=@([pscustomobject]@{Path=$null});
      NetworkAdapters=@($v.switches | ForEach-Object {[pscustomobject]@{Name='Network Adapter'; SwitchName=$_; MacAddress='00155D010203'; IsLegacy=$false; IPAddresses=@('10.0.0.9', 'fe80::1'); VlanSetting=[pscustomobject]@{AccessVlanId=30}}});
      VMIntegrationService=@([pscustomobject]@{Id="Microsoft:$($v.id)\9F8233AC-BE49-4C79-8EE3-E7E1985B2077"; Enabled=$true; PrimaryOperationalStatus=$(if ($v.tools) {'Ok'} else {'NoContact'}); PrimaryStatusDescription='?'});
      CheckpointType=$v.checkpoints; ParentSnapshotId=$(if ($v.current) {[guid]$v.current})} } }
function Get-VMHost { [pscustomobject]@{LogicalProcessorCount=16; MemoryCapacity=68719476736} }
function Get-VMSwitch { [pscustomobject]@{Name='External ñ'; SwitchType='External'} }
function Get-VHD { [CmdletBinding()] param([Parameter(Mandatory)]$Path) if ($Path -like '*missing*') { throw 'not found' }; [pscustomobject]@{Size=42949672960} }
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
  $d = Load; $v = $d.vms | Where-Object id -eq $VMSnapshot.VMId; $p = ($v.snapshots | Where-Object id -eq "$($VMSnapshot.Id)").parent
  $v.snapshots = @($v.snapshots | Where-Object id -ne "$($VMSnapshot.Id)"); foreach ($s in $v.snapshots) { if ($s.parent -eq "$($VMSnapshot.Id)") { $s.parent = $p } }; if ($v.current -eq "$($VMSnapshot.Id)") { $v.current = $p }; Save $d; Note "remove $($VMSnapshot.Name)" }
