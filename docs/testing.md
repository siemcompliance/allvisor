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

Some need Linux with root, `slapd` or QEMU, and are skipped without them. To run them on PostgreSQL, and the ones with several copies: `export ALLVISOR_TEST_PG="$(tests/lab/postgres.sh /var/tmp/pg 5544)"`.
