# PostgreSQL and several copies

AllVisor keeps its data in a file, SQLite, and nothing else has to be installed. That is enough for one computer.

You need PostgreSQL if you want **several copies of AllVisor working at once**, so that the panel stays available when one of them fails. You can also use it with a single copy, if you prefer your data there.

## Move to PostgreSQL

You need PostgreSQL 12 or later, with `ssl = on` ([or without it](#without-ssl)), and an empty database with its own user:

```
CREATE ROLE allvisor LOGIN PASSWORD '...';
CREATE DATABASE allvisor OWNER allvisor ENCODING 'UTF8';
```

Then, in the panel: **Database > Move to PostgreSQL**. Or with the panel closed:

```
./start.sh database postgresql postgresql://allvisor@db.example.com:5432/allvisor --ca ca.pem
```

It asks for the password. For a new installation do the same: start with the file and move before adding servers.

- **What happens.** Everything is copied, read back and compared row by row. Only if it is identical does the panel start using PostgreSQL. The original file is not modified and stays where it was. If anything fails, nothing changes.
- **While it moves**, the panel makes everybody wait a few seconds. It refuses if a migration, a change or a restart of VMs is under way.
- **The certificate.** If a public authority signed it, nothing else is needed. If not, give the authority's file, or accept the fingerprint after comparing it with the one of the server. On the same computer nothing of this is needed.
- **The password** is stored encrypted, in `database.json`.
- **Keep `master-key` apart.** The saved credentials are encrypted in PostgreSQL and the key is **not** there. A backup of the database is useless without the key, and a backup with both together protects nothing: keep them in different places.

To go back: **Database > Back to a file**, which brings today's data, or `./start.sh database sqlite`. With `--original` it returns to the file as it was on the day of the move, and what was done since stays only in PostgreSQL.

### Without ssl

If your PostgreSQL has no `ssl`, AllVisor refuses to connect over a network until you ask for it. End the address with `?sslmode=disable`, with everything between quotes:

```
./start.sh database postgresql 'postgresql://allvisor@db.example.com:5432/allvisor?sslmode=disable'
```

In the panel it is a box, under **It does not have "ssl" turned on**. In a YAML file, the line `sslmode: disable`.

Whoever can see the network between AllVisor and PostgreSQL can then read the data of the panel, and perhaps the password of the database, and could change what travels until becoming administrator of the panel, which controls your servers. The passwords of your servers are still encrypted. Use it only on a closed network. AllVisor reminds you when it starts and in **Database**.

To turn on `ssl` later in PostgreSQL does not affect the applications that connect without it. Then bring the data back to a file and move it again without `sslmode`, or remove the line from the YAML file and restart.

### Set the database from a file

If you prefer that nobody changes the database from the panel, write it in a YAML file and give its path in `ALLVISOR_DATABASE_FILE`, as a variable or in `allvisor.env`. With Docker, it is enough to put it in `config/database.yaml`.

```yaml
type: postgresql
host: db.example.com
port: 5432
database: allvisor
user: allvisor
password_file: /path/to/the/password
ca_file: postgres-ca.pem
```

- **AllVisor reads it when it starts and never writes in it.** It rules over anything saved before, and the panel shows the database without letting anyone change it.
- `type: sqlite`, alone, keeps the data in a file, in the data folder.
- `host` accepts several: `[db1.example.com, "db2.example.com:5433"]`.
- The password can be in its own file (`password_file`) or here (`password`, between single quotes).
- For the certificate: nothing if a public authority signed it, `ca_file` (or `ca`, with the PEM), or `fingerprint`, its SHA-256. If it is missing, AllVisor does not start and tells you the fingerprint it found.
- `sslmode: disable` connects [without encryption](#without-ssl).
- Paths are relative to the folder of the YAML.

**A mistake never opens an empty panel.** The data folder remembers where its data is. If the file points to another database, or to an empty one, AllVisor does not start and says what it expected. To take the data to the database that the file says, with the panel closed: `./start.sh database move`. The same if you change from PostgreSQL to `sqlite`, except when the panel already works with the file: then run `./start.sh database sqlite` first, and change the file afterwards.

### Where to put PostgreSQL

**Not in a VM of the servers AllVisor protects.** If that host fails, the panel loses its database at the worst moment and cannot restart anything. The panel warns you if it finds it there before turning on high availability.

Without its database, the panel starts nothing and changes nothing. What was already under way on a server finishes there, and the panel looks at the result when the database returns. Your VMs are not affected.

## Several copies

```
            people
               |
      balancer (public address)
          /          \
     copy 1          copy 2
          \          /
          PostgreSQL
               |
        ESXi and Proxmox
```

All the copies serve people at the same time. A person stays on the same copy while it works; if it fails, the balancer sends them to another and they go on **without signing in again**. An open VM screen is cut and has to be opened again.

What acts on your servers is done by one copy at a time:

- **High availability** is watched by one copy. If it stops, another takes over in less than a minute.
- **A change on a server** is applied by the copy that received it. If that copy fails, another one follows it to the end on ESXi. On Proxmox it is left as unconfirmed, with the last step known. It is never repeated by itself.
- **A migration** runs on the computer that started it. If that computer goes down, the others show the last known step and ask a person to look. If only the panel closed, the migration goes on, and its result appears when that copy opens again. If it had not begun the pause, it is cancelled and the VM stays where it was.
- **A frozen copy** that comes back finds that the others struck it off. It cannot start anything until it signs in again, without its old work. Orders to ESXi also carry a time limit that the host itself checks. While a computer is frozen, not switched off, whoever was on that copy may wait up to a minute with Apache, and a few seconds with HAProxy or nginx, until the balancer sets it aside.

### Set it up

1. **First copy.** Move it to PostgreSQL. Then **Database > Add a copy** gives you a file and a phrase. The file carries the connection and the key, encrypted with the phrase. It works for 24 hours. Send them by different routes and delete the file afterwards.
2. **Each other computer.** Install the same version and, before opening it, run `./start.sh join FILE`.
3. **On every copy**, in `~/.allvisor/allvisor.env`:

   ```
   ALLVISOR_ORIGIN=https://allvisor.example.com
   ALLVISOR_PROXIES=192.0.2.10
   ALLVISOR_LISTEN=0.0.0.0
   ALLVISOR_NAME=allvisor-1.example.com
   ```

   | | |
   |---|---|
   | `ALLVISOR_ORIGIN` | The public address, the one of the balancer. The same on all of them |
   | `ALLVISOR_PROXIES` | Addresses or networks of the balancer, separated by commas. Only they are believed when they say where a person comes from |
   | `ALLVISOR_NAME` | The name of this copy, different on each one, with which the balancer reaches it |

4. **The balancer.** Start from one of these: [Apache](../deploy/apache.conf), [HAProxy](../deploy/haproxy.cfg) or [nginx](../deploy/nginx.conf). Put the public certificate there. Between the balancer and the copies there is TLS too: copy `~/.allvisor/tls/balancer-ca.pem` from any copy to the balancer, once. It is the same for all of them.
5. **Start them as a service**, and check them in **Database**: name, version, which one is watching and whether their clocks agree.

Another balancer works if it keeps each person on the same copy, lets WebSocket through, asks `GET /api/health` (200 if that copy can work, 503 if not), sends the original `Host`, **replaces** `X-Forwarded-For` with the real address, and does not repeat by itself requests that change something.

Only the balancer should be able to reach the port of the copies.

### What is still a single point

Two copies do not protect you from losing what they share:

- **PostgreSQL needs its own redundancy**, for example with Patroni or a managed service. Use **synchronous** replication: with an asynchronous one, a failover may lose the last seconds, and with them what a copy noted down before acting. You can give several addresses separated by commas; the one that accepts writes is used. With PgBouncer, use only session mode.
- **The balancer needs its own too**, for example two with keepalived and a shared address.
- **The computers' clocks** must be synchronized (NTP).

### Update

If the tables do not change, which is the usual case and the release notes say so, update the copies one by one. If they do, close them all, update them and open them: the new version refuses to start while an old one is still open, and an old one refuses to open a newer database.

Before closing a copy, check that it is not in the middle of a migration: `./start.sh busy`. In a container, the copy waits for it by itself.

### Limits

- The demonstration works only with a single copy.
- With SQLite there is only one copy. Do not make two separate installations watch the same servers: neither knows about the other.
- Passkeys belong to the public name. If you registered them on `localhost`, register them again.
