<div align="center">

<img src="web/icon.svg" width="88" alt="">

# AllVisor

**One web panel for your hypervisors: ESXi, vCenter, Proxmox, Hyper-V, XCP-ng, XenServer, KVM, Nutanix, oVirt and KubeVirt.**<br>
Virtual machines, networks, storage, migration and high availability, on your own server.

<a href="#license"><img src="docs/images/badge-license.svg" height="28" alt="License: free, source visible"></a>
<a href="#supported-platforms"><img src="docs/images/badge-platforms.svg" height="28" alt="Works with ESXi, Proxmox VE, Hyper-V, KVM and more"></a>
<a href="#quick-start"><img src="docs/images/badge-runs-on.svg" height="28" alt="Runs on Linux, macOS and Docker"></a>
<a href="SECURITY.md"><img src="docs/images/badge-telemetry.svg" height="28" alt="Telemetry: none"></a>

[Quick start](#quick-start) · [Features](#features) · [Platforms](#supported-platforms) · [Project status](#project-status) · [Documentation](#documentation)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.webp">
  <img src="docs/images/overview-light.webp" width="900" alt="AllVisor overview: servers connected, running VMs, memory, storage and the latest migration">
</picture>

<sub>All the pictures on this page show the built-in demo, with simulated servers.</sub>

</div>

> [!WARNING]
> **Almost everything that changes a server has been tested only against simulated servers.** See the [project status](#project-status) before using AllVisor on real ones, start with something you can afford to lose, and keep backups.

## Features

| Feature | What it does |
|:---|:---|
| **Virtual machines** | Create, change, start and stop them, take snapshots and open their screen in the browser |
| **Linux, ready to use** | A new VM with Ubuntu, Debian, Rocky, AlmaLinux, CentOS Stream, Fedora or openSUSE already installed, with its user, IP and disks |
| **Migration** | Move a running VM between two ESXi hosts with a pause of seconds, and see the expected pause first. On the newer platforms, with their own live migration |
| **High availability** | If an ESXi host fails, restart its VMs on another one of the cluster. You approve it, or it is automatic |
| **Networks and storage** | Switches, bridges, VLANs, bonds, iSCSI, Fibre Channel, NFS and local disks. You see every step and command before it is applied |
| **S3 buckets** | Use a bucket as NFS storage for ISO files, templates and backups |
| **AI assistants** | An MCP server for Claude Code and other clients. The assistant proposes; a person approves the exact plan |
| **Access control** | Passkeys and code apps, three roles, LDAP and Active Directory, and a log of everything that is done |
| **Your infrastructure** | No cloud service and no telemetry. SQLite by default, or PostgreSQL with several copies of the panel at once |

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/inventory-dark.webp">
        <img src="docs/images/inventory-light.webp" alt="Inventory tree with datacenter, cluster, servers and VMs">
      </picture>
      <p><b>Inventory.</b> ESXi and Proxmox in a single tree.</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/migration-dark.webp">
        <img src="docs/images/migration-light.webp" alt="Finished migration with its measured downtime">
      </picture>
      <p><b>Migration.</b> The pause, measured step by step.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/ha-dark.webp">
        <img src="docs/images/ha-light.webp" alt="High availability of a cluster with its requirements checked">
      </picture>
      <p><b>High availability.</b> What it needs, checked all the time.</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/ai-dark.webp">
        <img src="docs/images/ai-light.webp" alt="Plan proposed by an AI assistant, waiting for approval">
      </picture>
      <p><b>AI assistants.</b> By default, nothing is done until you approve the plan.</p>
    </td>
  </tr>
</table>

## Quick start

You can try all of this without any server: after creating your account, choose **Try the demonstration**.

### With Docker

There is nothing to prepare:

```sh
docker run -d --name allvisor --restart unless-stopped --stop-timeout 86400 -p 8701:8701 -v allvisor-data:/data siemcompliance/allvisor
docker logs allvisor
```

Open `https://IP-OF-THE-SERVER:8701` and create your account with the setup code that the second command shows. The browser warns because AllVisor makes its own certificate.

To use Compose, PostgreSQL or your own certificate, and to update it, see [AllVisor with Docker](docs/docker.md).

### Without Docker

You need Python 3.11 or later and the OpenSSH client. Download the repository and start it:

| System | How to start it |
|---|---|
| Linux | `./start.sh`. On Debian or Ubuntu, first `sudo apt install python3-venv openssh-client` |
| macOS | Double-click `start.command` |
| Windows | Install [Python](https://www.python.org/downloads/), then double-click `start.cmd`. Only [partly tested](docs/testing.md), and the demo needs WSL |

The browser opens at `https://localhost:8701`. More in [Install](docs/install.md).

## Supported platforms

| | VMware ESXi | Proxmox VE |
|---|:---:|:---:|
| Inventory, VMs, snapshots and screen | ✅ | ✅ |
| Linux, ready to use | ✅ | ✅ 8.4 or later |
| Networks and storage | ✅ | ✅ |
| Move a running VM | ✅ between ESXi hosts | Not from AllVisor |
| High availability | ✅ | Use Proxmox's own |

And on these, from version 1.4.0, everything except the screen of the VMs and changing the storage, which are still to come. **Only KVM, KubeVirt and XCP-ng have been tried on the real thing**, in a lab:

| | Tested with | How it connects | Start, shut down, suspend, reset | Snapshots | Create and change VMs | Networks | Move a running VM | High availability |
|---|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| vCenter | 🧪 Simulator only | Its API. One connection shows all its hosts | ✅ | ✅ | ✅ | ✅ standard and distributed | ✅ | ✅ of its cluster |
| Hyper-V | 🧪 Simulator only | WinRM over HTTPS | ✅ except in a failover cluster | ✅ | ✅ except in a failover cluster | ✅ | Not yet | Not yet |
| XCP-ng and XenServer | **Real** XCP-ng 8.3, one server. 🧪 Running VMs, moving them, high availability and XenServer | Their API. One connection shows the whole pool | ✅ | ✅ | ✅ | ✅ | ✅ inside the pool | ✅ of its pool |
| KVM (libvirt) | **Real** libvirt 10 and 12 | SSH, with the panel's key | ✅ | ✅ with qcow2 disks | ✅ | ✅ | ✅ between two servers | It has none |
| Nutanix AHV | 🧪 Simulator only | The v4 API of Prism Central | ✅ without suspend | ✅ | ✅ | ✅ | ✅ inside its cluster | Its cluster does it by itself |
| oVirt, OLVM and Red Hat Virtualization | 🧪 Simulator only | The API of the engine | ✅ | ✅ | ✅ | ✅ with a VLAN | ✅ inside its cluster | ✅ of the engine |
| KubeVirt, OpenShift Virtualization and Harvester | **Real** KubeVirt 1.6. 🧪 Networks, moving VMs, OpenShift and Harvester | The Kubernetes API, with a limited account | ✅ | ✅ if the storage can | ✅ | ✅ with Multus | ✅ if its volumes are shared | Its cluster does it by itself |

🧪 means only against a simulated server: start with something you can afford to lose. A tick means that the function exists, not that it has been tested on real servers. Free editions of ESXi keep the limits set by their maker.

## Project status

AllVisor is young. This is how far each part has been tested:

| Level | What |
|:---|:---|
| **Used on real servers** | Reading a Proxmox VE 9. Preparing access to an ESXi host and reading it |
| **Tested** | Accounts, passkeys and roles, PostgreSQL, OpenLDAP and the Docker image on x86-64. On Windows, starting the panel and signing in |
| **Tested on the real thing, in a lab** | KVM and KubeVirt: reading, power, snapshots, and creating and changing VMs, with real ones. On KVM, also networks and moving a running VM between two servers. XCP-ng 8.3: reading, networks, snapshots, and creating and changing VMs, on one server |
| **Simulated servers only** | On ESXi and Proxmox, every change to VMs, networks and storage. Everything on vCenter, Hyper-V, XenServer, Nutanix and oVirt. On XCP-ng, moving VMs and high availability. Migration between ESXi hosts, high availability, S3 buckets and what AI assistants ask for |
| **Not yet verified** | Active Directory, starting with the computer as a service, and managing servers from Windows |

Nobody outside the project has audited it. The full list is in [What has been tested](docs/testing.md).

## Documentation

| Guide | What it covers |
|:---|:---|
| [Install](docs/install.md) | Start it, keep it always on, update it and open it to your network |
| [Docker](docs/docker.md) | Compose, the database file, updates and several copies |
| [Using AllVisor](docs/guide.md) | Connect servers, VMs, networks, storage, migration, S3 and high availability |
| [PostgreSQL and several copies](docs/postgresql-and-copies.md) | Keep the panel available when one copy fails |
| [AI assistants](docs/ai-assistants.md) | Turn on MCP, choose the rules and connect a client |
| [Security](SECURITY.md) | How it is protected, what you should know and how to report a problem |

Something does not work? [Open an issue](https://github.com/siemcompliance/allvisor/issues). For security problems, [report them in private](SECURITY.md#report-a-problem).

## From the same makers

Separate products, not part of AllVisor:

- [BackupVM](https://www.backupcompliance.com/en/): backups of virtual machines, with automated restore tests.
- [HighAvailabilityData](https://www.highavailabilitydata.com/?lang=en): high availability for databases.
- [SIEM Compliance](https://www.siemcompliance.com/?lang=en): a SIEM on your own server.
- [SIEM Compliance PAM](https://www.siemcompliance.com/productos/pam/?lang=en): privileged access management.

## License

**AllVisor is free for people and companies, but it is not open source.** You can read the code and use it at work. You may not sell it, offer it as a paid service or distribute changed versions. The exact terms are in [LICENSE](LICENSE).

Copyright © 2026 NUTRADELIS S.L., [siemcompliance.com](https://siemcompliance.com). Third-party components keep their own licenses, listed in [THIRD-PARTY.md](THIRD-PARTY.md).

<sub>AllVisor is an independent product. It is not affiliated with, sponsored or endorsed by Broadcom, Proxmox Server Solutions, Amazon, Microsoft, Cloud Software Group, Vates, Nutanix, Red Hat, Oracle, SUSE or Apple. VMware, ESXi, vSphere and VMware Tools are trademarks of Broadcom. Proxmox is a registered trademark of Proxmox Server Solutions GmbH. Other names belong to their owners and are used only to say what AllVisor works with.</sub>
