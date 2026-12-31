# Using AllVisor

[Connect your servers](#connect-your-servers) · [Inventory](#inventory) · [Virtual machines](#virtual-machines) · [Networks and storage](#networks-and-storage) · [Move a running VM](#move-a-running-vm) · [S3 buckets](#s3-buckets) · [High availability](#high-availability) · [Your data](#your-data)

## Connect your servers

**Connections > Add server.** In **Automatic** mode the panel prepares the host with its root password. First you see the identity of the server and the list of changes.

| Server | What changes on it |
|---|---|
| ESXi | Adds the panel's public key to root's SSH keys. The others are not touched |
| Proxmox | Creates the user `panel@pve` without a password, gives it `PVEAuditor` on `/` and creates a read-only token |

- **The root password** is used once. It is not stored and does not appear in logs, processes or errors.
- **Proxmox second factor:** the panel asks for the code. Hardware keys and Duo do not work here; use the manual mode.
- **SSH off on ESXi:** the panel tries to turn it on. If the host does not allow it, do it on its web page: Host > Actions > Services > Enable Secure Shell (SSH).
- **Prepare access** repeats the preparation. On Proxmox it makes a new token, so grant the write permissions again.
- **Remove** can also withdraw the key or the token from the server.
- **Manual:** the panel gives you the command for ESXi, or asks for a Proxmox token you created.

The Proxmox token only reads until you extend it. **Grant write permissions** shows exactly which ones are needed, and **Permissions** withdraws them.

### vCenter, Hyper-V, XCP-ng, XenServer, KVM, Nutanix, oVirt and KubeVirt

The form tells you what to do on the server. The panel changes nothing there to get in, and checks the access before saving it.

| Server | What it needs |
|---|---|
| vCenter | Version 6.7 or newer. Nothing to install. A user such as `administrator@vsphere.local`, or one with the permissions you choose |
| Hyper-V | WinRM over HTTPS, port 5986. The form gives you the PowerShell commands that turn it on, with a certificate made there. An administrator, or a user in Hyper-V Administrators and Remote Management Users |
| XCP-ng, XenServer | Nothing. Give the address of the master of the pool, and `root` or a user with the role Pool Operator or higher. VM Power Admin is enough without creating or deleting networks |
| KVM | `virsh` on the server, and the panel's key in the SSH keys of `root` or of a user in the `libvirt` group. The form gives you the command |
| Nutanix AHV | The address of Prism Central, version 2024.3 or newer. Not the one of Prism Element |
| oVirt, OLVM, Red Hat Virtualization | The address of the engine, and a user with its domain, such as `admin@internal` |
| KubeVirt, OpenShift, Harvester | The address of the Kubernetes API and a token. The form gives you the `kubectl` command that creates an account with only the permissions it needs |

What they can do for now: see the servers and their VMs, start, shut down, suspend and reset them, snapshots, create, change and delete VMs, create and delete networks for them, move them while they run, and say what happens to them if their server fails. Good to know:

- **The same VM on two servers**, as with a replica or a copy: the panel does not start it if the other server is running it, nor if the other one does not respond. It only knows about the servers that are in the panel.
- **vCenter and ESXi:** add each host only once, through its vCenter or on its own. The panel does not compare one with the other.
- **Hyper-V failover clusters:** their VMs are shown, but not started nor stopped from here. The cluster could start them again by itself.
- **Hyper-V snapshots:** the settings of each VM decide whether the memory is saved. By default, it is not.
- **KVM snapshots:** only with qcow2 disks. If the VM is running, its memory is saved too, and it stops while that lasts.
- **Going back to a snapshot** needs the VM powered off on Nutanix, oVirt and KubeVirt. oVirt also deletes the snapshots taken after it.
- **Nutanix:** its recovery points are the snapshots here. One that also keeps other VMs is not deleted from the panel.
- **KubeVirt:** it gives the system some seconds to shut down, a setting of each VM, and then cuts its power. A suspended VM keeps its memory in the node, not on disk.
- **Creating a VM** asks for the same as on the others: system, processors, memory, disk, network and an ISO that is already on the server. It stays powered off. On vCenter it goes to the host you choose; on Nutanix and oVirt, to a cluster; on KubeVirt, to a namespace.
- **Changing a VM that is running:** the panel only offers what that platform can do without stopping it. The rest needs it powered off.
- **Removing a disk** leaves its data where it was, except on Nutanix, which deletes it. The review says so, and there the panel asks for the name of the VM.
- **Deleting a VM** deletes its disks and snapshots for ever. Disks that are shared, physical or used by another VM are not deleted, and the review says which ones.
- **Networks** are in the tab of that name of each server. The panel does not delete one that has VMs or that the server uses itself. On Hyper-V it only offers the network cards that Windows does not use, so as not to cut the server off. On KVM and KubeVirt, a network of your own switch needs a bridge that is already made on the server or the nodes.
- **KubeVirt accounts made with an older AllVisor** can only see VMs, power them and take snapshots. To create VMs, run the command of the form again: the token stays the same.
- **If you change the password** on the server, use **Change the password** in Connections.
- **When you remove a KVM server**, delete the panel's key from it. Its line ends in `allvisor`.

AllVisor does not go around any licence of your hypervisor. Free editions of ESXi keep the limits set by their maker.

## Inventory

A tree of datacenter, cluster, server and VM, with other views for VMs, storage and networks. Datacenters and clusters belong to the panel: moving a server changes nothing on it. A cluster does not mix platforms.

## Virtual machines

| What | Who |
|---|---|
| Power on, shut down, restart, suspend, take snapshots, open the screen | Operator |
| Cut the power, hard reset | Operator, with second factor |
| Create, delete and change VMs, go back to a snapshot or delete it | Administrator, with second factor |

- **Shut down** asks the VM: it needs VMware Tools or the QEMU agent.
- **On ESXi the VM must be off** to change its settings. The panel keeps a copy of its `.vmx` file next to it. Creating VMs needs ESXi 7 or later.
- **Removing a disk** keeps its file. **Deleting a VM** deletes its disks: there is no bin, and you must type its name.
- **The screen** always goes through the panel. Your browser never receives the server's credentials.

### Linux, ready to use

**New VM > Linux, ready to use** creates a VM with the system already installed: no ISO, no questions. You choose CPU, memory, disks, network, fixed IP or DHCP, user, and password or SSH key.

- **Systems:** Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, Rocky Linux 9 and 10, AlmaLinux 9 and 10, CentOS Stream 9 and 10, Fedora 45 and openSUSE Leap 16.1, for x86-64. All of them can be used without buying a license.
- **Processor:** the ones numbered 10 need AVX2 (Intel from 2013, AMD from 2015).
- **The image** is downloaded from its maker the first time and compared with its published checksum. The panel needs internet for that. The images are kept in `images`, in the data folder.
- **How it works.** The VM starts once with a CD that holds its configuration, powers itself off, the panel deletes the CD, and it starts again.
- **The password** is stored nowhere in the panel. The CD carries only its hash. If the panel makes it up, it is shown once.
- **Extra disks** are formatted and mounted in the folder you say. Only new disks.
- **On Proxmox** it needs version 8.4 or later. If you granted the write permissions with an earlier AllVisor, grant them again.

The IP and the user are set while creating the VM. The panel cannot change them later: do it inside the VM. Systems that need a license, like Windows or Red Hat Enterprise Linux, are installed by hand from their ISO, on the screen.

Not available: changing a running ESXi VM, cloning, templates, uploading ISO files, creating containers, device passthrough.

## Networks and storage

Only an administrator with a second factor can change them. Before applying, you see the steps and the exact commands.

| | ESXi | Proxmox |
|---|---|---|
| Network | NICs, standard switches, active and standby NICs, MTU, port groups, VLAN, host interfaces | Bridges, bonds, VLAN, NICs |
| Storage | iSCSI and Fibre Channel LUNs, local disks, NFS 3 and 4.1 | iSCSI LUNs with LVM, local disks (LVM-Thin or folder), NFS |

- **Before formatting**, the panel reads the disk. It refuses boot disks, disks in use and disks with partitions or data, and asks you to type the end of its identifier. On ESXi it reads samples, not the whole disk: check the identifier on the array too.
- **If a network change cuts an ESXi host off**, the host undoes it by itself in a minute, unless it restarts just then.
- **On Proxmox** the network that carries the management IP cannot be touched.
- **With high availability on**, turn it off before changing anything that may cut the network or remove a datastore.

Not available: creating LUNs inside the array, distributed switches, iSCSI port binding, CHAP on Proxmox, growing datastores, changing the management IP.

## Move a running VM

Between two ESXi hosts, with a pause of seconds. Almost everything is copied beforehand; if both see the same datastore, the disk is not copied. If it fails, the VM goes back to the source. The target CPU must be compatible. With local disks the data goes through the panel's computer, so use a cable or install the panel near the hosts.

ESXi to Proxmox is not available.

### On the newer platforms

On vCenter, XCP-ng, XenServer, KVM, Nutanix, oVirt and KubeVirt it is the platform that moves the VM, and it makes sure that it never runs in two places. In the VM: **More actions**, **Move to another server**. The panel says where it can go and, for the others, why not.

- **Where to:** inside the same vCenter, pool or cluster. On KVM, to any other KVM server of the panel.
- **The disks** stay where they are if the other server sees them too. If not, on vCenter, XCP-ng, XenServer and KVM you choose the storage they are copied to. That can take hours, and the VM keeps running where it was until it ends. On KVM the old disks are not deleted, so that you can check that everything works first.
- **KVM:** nothing has to be prepared between the two servers, and neither gets a key of the other. The data goes through the panel, encrypted. If the panel is far from them, choose that it goes straight from one to the other: it is faster, but it is not encrypted and needs the ports 49152 to 49215 open between them. A VM with snapshots cannot be moved, and the networks must have the same names on both. Servers whose key was added with an older line need `restrict,port-forwarding` at the beginning of it.
- **KubeVirt** only moves VMs whose volumes are shared (ReadWriteMany). If no node has room, the panel withdraws the order and the VM stays where it was.
- **If the panel loses contact** in the middle, the change ends as unconfirmed. Look at where the VM is before starting it anywhere.
- **Hyper-V** is not available yet.

**If its server fails**, also in **More actions**, says whether vCenter, XCP-ng, XenServer or oVirt have to start the VM on another server. It is their own high availability, which has to be on in the cluster or the pool: the panel warns if it is not. Nutanix and KubeVirt do it by themselves with every VM.

## S3 buckets

The panel creates a small VM (2 vCPU, 1 GB of RAM) that publishes a bucket from Amazon S3, MinIO or another compatible service over NFS, only for the hosts you choose.

- **For** ISO files, templates and backups. **Not** for disks of running VMs.
- **What you copy is saved first on the VM's disk and uploaded later.** If you delete the VM before that, it is lost: the panel refuses while something is pending unless you accept it.
- **The secret key** stays inside that VM, unencrypted. Use one limited to that bucket; the wizard shows the smallest policy.
- **Only one gateway should write** in each folder of the bucket.

## High availability

If an ESXi host fails, its VMs are restarted on another one of the same cluster. They start from zero: what was in memory is lost. It is off until you turn it on in **Inventory > your cluster > High availability**.

| Mode | What it does |
|---|---|
| Warn and ask | Detects the failure and prepares the distribution. You decide |
| Automatic | Powers the failed host off through its management controller and, once that is confirmed, starts its VMs |

It needs two or more ESXi hosts and a datastore they all see. Automatic mode also needs a Redfish controller (iDRAC, iLO or similar) on each server.

**So that a VM never runs in two places,** losing sight of a host is not taken as proof that it failed. The panel also asks the other hosts and looks at a heartbeat each host writes on the shared datastore, in the `.panel-ha` folder. If anything says it is still on, nothing is touched. If power-off cannot be confirmed, a person decides.

- It only watches while the panel is running. Install it on an always-on computer that is not a VM of that same cluster, and the same goes for PostgreSQL if you use it. Several copies of the panel [cover each other](postgresql-and-copies.md).
- A server without any power has no controller either, so the panel asks even in automatic mode.
- Alerts appear only inside the panel.
- Do not use it on a cluster that already has vSphere HA. Between Proxmox nodes, use Proxmox's own.
- Put a server in **Maintenance** before restarting it yourself.

## Your data

Everything is in `~/.allvisor` (Windows: `%USERPROFILE%\.allvisor`): the database, the certificate, the logs and `master-key`, which encrypts the saved credentials. Whoever can read that folder can decrypt them, so encrypt the computer's disk and do not put the folder in a synced drive. Include `master-key` in your backups: without it the credentials cannot be recovered.

If you moved the data to PostgreSQL, the database is there, but `master-key` is still only in this folder. Keep its backup apart from the ones of the database.
