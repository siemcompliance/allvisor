# AllVisor

One web panel for your ESXi hosts and your Proxmox nodes: virtual machines, networks, storage, snapshots, screens, migration and high availability. It runs on your own computer or server and talks to your hosts directly. Nothing goes through a cloud service and there is no telemetry.

Free to use, also at work. The source code is visible, but this is **not** open source software: you may not change it or sell it. See [License](#license).

> **Read this before using it on real servers.** Almost everything that changes a server has been tested only against simulated servers. Look at [What has been tested](#what-has-been-tested), start with something you can afford to lose, and keep backups.

![Overview](docs/overview.png)

## Install

You need Python 3.11 or later, the OpenSSH client and a current browser. AllVisor installs its own libraries the first time, in its data folder.

| System | How to start it |
|---|---|
| macOS | Double-click `start.command`. If macOS blocks it, open Terminal, type `bash `, drag the file into the window and press Return |
| Windows 10, 11, Server 2019 or later | Install [Python](https://www.python.org/downloads/), then double-click `start.cmd` |
| Linux | `./start.sh`. On Debian or Ubuntu, first `sudo apt install python3-venv openssh-client` |

Then:

1. Accept the certificate if your system asks. It is valid only for `localhost` on that computer. On Linux the browser shows a warning the first time.
2. The browser opens. On a computer without one, open the link shown in the window.
3. Create the administrator account and add a second factor: a passkey (fingerprint, face, PIN) or a code app. Save the recovery codes.
4. Try it without any server: **Try it with the demo** creates simulated hosts. The demo needs Linux, macOS or WSL.

The panel listens only on your computer, at `https://localhost:8701`.

### Keep it always on

High availability and the gateway alerts only work while the panel runs. To start it with the computer:

```
./start.sh service install        (Windows: start.cmd service install)
./start.sh service remove
```

Start it once by hand first, to create your account. It uses systemd on Linux, launchd on macOS and the task scheduler on Windows. On macOS and Windows it starts when you sign in.

### With Docker

There is an image for servers with x86-64 or ARM: [siemcompliance/allvisor](https://hub.docker.com/r/siemcompliance/allvisor). It runs without privileges, and the database is decided by a YAML file of yours that AllVisor only reads. How to install it, open it to your network, update it and bring an existing installation: [AllVisor with Docker](docs/docker.md).

### Update

Close the panel, put the new files in the same folder and start it again. Your data is in another folder and is kept. If it runs as a service: `service remove`, replace the files, `service install`. After updating you cannot go back to the earlier version with the same data, so copy the data folder first. With several copies, close them all before updating: 1.2.0 changes the tables.

### Open it to your network

Use the certificate of your own domain. Write this in `~/.allvisor/allvisor.env`, one per line:

```
ALLVISOR_CERT=/etc/allvisor/cert.pem
ALLVISOR_TLS_KEY=/etc/allvisor/key.pem
ALLVISOR_ORIGIN=https://panel.example.com
ALLVISOR_LISTEN=0.0.0.0
ALLVISOR_PORT=443
ALLVISOR_HTTP_PORT=80
```

`ALLVISOR_CERT` holds the certificate and its intermediates, in PEM. The key goes without a password. Restart the panel after renewing the certificate. Passkeys belong to the name of the site, so those registered on `localhost` do not work on another name.

### PostgreSQL and high availability of the panel itself

The data is kept in a file, with nothing else to install. If you prefer, it can be moved to PostgreSQL, and back, from **Database**. With PostgreSQL, several copies of the panel can work at the same time behind Apache, HAProxy, nginx or another balancer: if one fails, people go on in another without signing in again, and only one at a time acts on each server.

How to do it, with sample configurations: [PostgreSQL and several copies](docs/postgresql-and-copies.md). The connection can also be [written in a YAML file](docs/postgresql-and-copies.md#set-the-database-from-a-file).

### Other settings

`ALLVISOR_DATA` (environment only) chooses another data folder. `./start.sh busy` says if something is under way, before stopping the panel.

If someone loses the second factor and the recovery codes: `./start.sh reset-2fa USER`.

## What has been tested

| Function | Status |
|---|---|
| Accounts, roles, passkeys, code apps, recovery codes, activity log | Tested |
| Moving the data to PostgreSQL and back | Tested with PostgreSQL 16 |
| Docker | The image really starts, is recreated in the middle of a migration, loses its data and recovers it, with SQLite and PostgreSQL 17, on x86-64. On ARM only the start has been tested, emulated |
| Two copies at once behind a balancer | Tested with Apache 2.4, HAProxy and nginx, stopping and freezing copies in the middle of changes, migrations and restarts of VMs. Servers are simulated |
| LDAP and Active Directory | Tested with OpenLDAP. Active Directory not verified |
| Reading a Proxmox VE 9 | Used on a real one |
| Preparing access and reading an ESXi host | Used on a real one |
| Networks, storage, NICs, VMs, snapshots and screen, on ESXi and Proxmox | Simulated servers only |
| Linux ready to use | All the systems of the list really start in QEMU, with their user, fixed IP and disks. Hosts are simulated |
| AI assistants | Tested, also with Claude Code and with two copies behind a balancer. Servers are simulated |
| Moving a running VM between two ESXi hosts | Simulated servers only |
| High availability between ESXi hosts | Simulated servers and controllers only |
| S3 buckets as storage | The gateway VM really boots in QEMU, with a local S3. Hosts are simulated |
| Linux | All the automated tests pass |
| macOS | The automated tests that apply to it pass, on an Intel Mac |
| Windows | Written for it, **not yet verified** |
| Starting with the computer, as a service | Written for the three systems, **not yet verified** |

It has not been audited by anyone outside the project.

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

AllVisor does not go around any licence of your hypervisor. Free editions of ESXi keep the limits set by their maker.

## Inventory

A tree of datacenter, cluster, server and VM, with other views for VMs, storage and networks. Datacenters and clusters belong to the panel: moving a server changes nothing on it. A cluster does not mix ESXi and Proxmox.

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

- It only watches while the panel is running. Install it on an always-on computer that is not a VM of that same cluster, and the same goes for PostgreSQL if you use it. Several copies of the panel [cover each other](docs/postgresql-and-copies.md).
- A server without any power has no controller either, so the panel asks even in automatic mode.
- Alerts appear only inside the panel.
- Do not use it on a cluster that already has vSphere HA. Between Proxmox nodes, use Proxmox's own.
- Put a server in **Maintenance** before restarting it yourself.

## AI assistants

An assistant that speaks MCP can ask the panel for anything the panel can do, in your words. It reads and proposes; a person approves the exact plan in the panel. Off until an administrator turns it on. See [AI assistants](docs/ai-assistants.md).

## Your data

Everything is in `~/.allvisor` (Windows: `%USERPROFILE%\.allvisor`): the database, the certificate, the logs and `master-key`, which encrypts the saved credentials. Whoever can read that folder can decrypt them, so encrypt the computer's disk and do not put the folder in a synced drive. Include `master-key` in your backups: without it the credentials cannot be recovered.

If you moved the data to PostgreSQL, the database is there, but `master-key` is still only in this folder. Keep its backup apart from the ones of the database.

See [SECURITY.md](SECURITY.md) for how it is protected and how to report a problem.

## Tests

```
python -m pip install -r requirements.txt pytest httpx
python -m pytest tests
```

Some need Linux with root, `slapd` or QEMU, and are skipped without them. To run them on PostgreSQL, and the ones with several copies: `export ALLVISOR_TEST_PG="$(tests/lab/postgres.sh /var/tmp/pg 5544)"`.

## License

AllVisor is free for people and companies. You may not sell it, offer it as a paid service or distribute changed versions. The exact terms are in [LICENSE](LICENSE). Copyright © 2026 NUTRADELIS S.L., [siemcompliance.com](https://siemcompliance.com).

Third-party components keep their own licences, listed in [THIRD-PARTY.md](THIRD-PARTY.md).

AllVisor is an independent product. It is not affiliated with, sponsored or endorsed by Broadcom, Proxmox Server Solutions, Amazon, Microsoft or Apple. VMware, ESXi, vSphere and VMware Tools are trademarks of Broadcom. Proxmox is a registered trademark of Proxmox Server Solutions GmbH. Other names belong to their owners and are used only to say what AllVisor works with.
