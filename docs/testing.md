# What has been tested

Almost everything that changes a server has been tested only against simulated servers. Start with something you can afford to lose, and keep backups.

| Function | Status |
|---|---|
| Accounts, roles, passkeys, code apps, recovery codes, activity log | Tested |
| Moving the data to PostgreSQL and back | Tested with PostgreSQL 16 |
| Docker | The image really starts, is recreated in the middle of a migration, loses its data and recovers it, with SQLite and PostgreSQL 17, on x86-64. The first start with one command, by IP address, too. On ARM only the start has been tested, emulated |
| Two copies at once behind a balancer | Tested with Apache 2.4, HAProxy and nginx, stopping and freezing copies in the middle of changes, migrations and restarts of VMs. Servers are simulated |
| LDAP and Active Directory | Tested with OpenLDAP. Active Directory not verified |
| Reading a Proxmox VE 9 | Used on a real one |
| Preparing access and reading an ESXi host | Used on a real one |
| Networks, storage, NICs, VMs, snapshots and screen, on ESXi and Proxmox | Simulated servers only |
| KVM: reading, power, snapshots, creating and changing VMs, networks, and moving a running VM to another server | Tested with a real libvirt 10 and QEMU 8.2, and on every change of the code with libvirt 12, over SSH as root, without hardware acceleration. Not tested: other versions, a user in the `libvirt` group, moving a VM whose disks are in a shared storage, servers with SELinux, VMs in Ceph, LVM or iSCSI |
| Hyper-V: reading, power, snapshots, creating and changing VMs, and networks | Simulated. The sign-in is real NTLM and the scripts run in PowerShell 7, but against a stand-in for Microsoft's module. **Not yet verified:** a real Windows Server, Windows PowerShell 5.1, domain accounts, the state a VM is left in after reverting, and creating a switch on a real network card |
| XCP-ng and XenServer: reading, power, snapshots, creating and changing VMs, networks, moving VMs and high availability | Tested with a real XCP-ng 8.3, on one emulated server: signing in, reading, networks with and without VLAN, creating, changing and deleting VMs, disks, CDs, snapshots, and why a VM cannot start or move. Starting a VM worked, but in that emulated server no VM keeps running. The rest, only against a simulated API with the rules of its published source code. **Not yet verified:** a pool, a running VM (shutting down, suspending, moving), high availability turned on, and XenServer |
| vCenter: reading, power, snapshots, creating and changing VMs, networks, moving VMs and high availability | Against vcsim, the simulator of VMware's govmomi project. **Not yet verified** on a real vCenter |
| KubeVirt: reading, power, snapshots, and creating and changing VMs | Tested with a real KubeVirt 1.6 on Kubernetes 1.32 (k3s), with one node, emulated VMs and the CSI hostpath driver. The account was made with the command of the form. When a VM cannot be moved, too. Its networks and moving a VM to another node, only against a simulated API. **Not yet verified:** OpenShift, Harvester, several nodes, CDI, and expanding a disk |
| Nutanix and oVirt: reading, power, snapshots, creating and changing VMs, networks, moving VMs, and high availability on oVirt | Simulated APIs, written from their published definitions. **Not yet verified** on real ones |
| Linux ready to use | All the systems of the list really start in QEMU, with their user, fixed IP and disks. Hosts are simulated |
| AI assistants | Tested, also with Claude Code and with two copies behind a balancer. Servers are simulated |
| Moving a running VM between two ESXi hosts | Simulated servers only |
| High availability between ESXi hosts | Simulated servers and controllers only |
| S3 buckets as storage | The gateway VM really boots in QEMU, with a local S3. Hosts are simulated |
| Linux | All the automated tests pass |
| macOS | The automated tests that apply to it pass, on an Intel Mac |
| Windows | Tested with Python 3.13: starting the panel, accounts, second factor, passkeys, roles, certificates and importing the data of an earlier panel. **Not yet verified:** `start.cmd`, connecting to servers and migrations |
| Starting with the computer, as a service | Written for the three systems, **not yet verified** |

It has not been audited by anyone outside the project.

## Run the tests

```
python -m pip install -r requirements.txt pytest httpx
python -m pytest tests
```

Some need Linux with root, `slapd`, QEMU, libvirt, PowerShell or [vcsim](https://github.com/vmware/govmomi/releases), and are skipped without them. To run them on PostgreSQL, and the ones with several copies: `export ALLVISOR_TEST_PG="$(tests/lab/postgres.sh /var/tmp/pg 5544)"`.
