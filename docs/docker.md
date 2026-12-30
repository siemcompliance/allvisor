# AllVisor with Docker

You need Docker Engine 24 or later with Compose, or Docker Desktop. The image is for x86-64 and ARM.

## Install

**1. Copy the files.** Take the folder [`deploy/docker`](../deploy/docker) to the server and close it to other users:

```
git clone --depth 1 https://github.com/siemcompliance/allvisor.git
cp -r allvisor/deploy/docker ~/allvisor-docker && cd ~/allvisor-docker
chmod 700 .
cp env.example .env
```

**2. Create the volume of the data.** It is created by hand so that `docker compose down -v` cannot delete it:

```
docker volume create allvisor-data
```

**3. Write the database file**, `config/database.yaml`:

```
cp database.example.yaml config/database.yaml
```

| You want | What to write |
|---|---|
| Your own PostgreSQL 12 or later | Its address, database and user in `config/database.yaml`, and the password in `secrets/database_password`. It must have an empty database that belongs to that user, and `ssl` on. [Without `ssl`](postgresql-and-copies.md#without-ssl), add the line `sslmode: disable` |
| A PostgreSQL that comes with it | See [below](#a-postgresql-that-comes-with-it) |
| No PostgreSQL, a single copy | Only the line `type: sqlite`. Leave `secrets/database_password` empty, but it must exist |

For `sqlite`: `touch secrets/database_password`. To write a password without leaving it in the history of the terminal:

```
read -rs P && printf '%s' "$P" > secrets/database_password; unset P
chmod 644 config/database.yaml secrets/database_password
```

The container runs as a user of its own, number 10001, and has to be able to read those files. That is why they are readable, and what protects them is the folder above, closed with `chmod 700`.

**4. Start it** and open the link it shows, to create your account:

```
docker compose up -d
docker compose logs allvisor
```

It answers only on that same computer, at `https://localhost:8701`. The browser warns about the certificate the first time. To avoid it, add this authority, valid only for `localhost`, to the trusted ones: `docker compose cp allvisor:/data/tls/ca.pem allvisor-ca.pem`.

**5. Keep a copy of the key in another place:**

```
docker compose cp allvisor:/data/master-key .
```

It decrypts the saved credentials of your servers. It is not in PostgreSQL. If the volume and this copy are lost, those credentials cannot be recovered. Do not keep it next to the backups of the database.

## The database file

AllVisor reads `config/database.yaml` when it starts. The folder is mounted read-only, so it cannot change it, and the panel does not let anybody choose another database. To change something, edit the file and run `docker compose restart allvisor`.

If the file is wrong, or points to a different or empty database, AllVisor does not start, changes nothing and says why in `docker compose logs allvisor`. All the settings: [Set the database from a file](postgresql-and-copies.md#set-the-database-from-a-file).

If PostgreSQL runs on the same computer as Docker, its address is `host.docker.internal`. `localhost` would be the container itself.

### A PostgreSQL that comes with it

It is a single server, encrypted, that only AllVisor can reach. If you need it to survive a failure, use your own.

```
docker volume create allvisor-postgres
openssl rand -base64 24 > secrets/database_password
chmod 644 secrets/database_password
```

In `.env`: `COMPOSE_FILE=compose.yaml:compose.postgres.yaml` (on Windows, with `;` instead of `:`)

In `config/database.yaml`:

```yaml
type: postgresql
host: postgres
database: allvisor
user: allvisor
password_file: /run/secrets/database_password
ca_file: /certificate/server.crt
```

The password of the file is set only the first time. To change it later, change it in PostgreSQL too.

Backup: `docker compose exec postgres pg_dump -U allvisor -Fc allvisor > allvisor.dump`.

## Open it to your network

Put your certificate with its intermediates and its key, in PEM and without a password, in `config/tls.crt` and `config/tls.key`, readable like the others. In `.env`:

```
ALLVISOR_ORIGIN=https://allvisor.example.com
ALLVISOR_PUBLISH=0.0.0.0:443
ALLVISOR_CERT=/etc/allvisor/tls.crt
ALLVISOR_TLS_KEY=/etc/allvisor/tls.key
```

`ALLVISOR_ORIGIN` is exactly what people type in the browser. Then `docker compose up -d`. After renewing the certificate, `docker compose restart allvisor`. Ports published by Docker usually skip the firewall of the computer (`ufw`, `firewalld`): limit who can reach it somewhere else.

Passkeys belong to the name of the site: those registered on `localhost` do not work on another name.

## Stop, update and migrations

A migration of a VM runs inside the container. If the container disappeared halfway, the migration would be cut. So when Docker asks AllVisor to stop, with `stop`, `restart`, `down` or `up` with a new version:

- It accepts nothing new, and the panel says so.
- It waits for the migrations and changes that are under way, and closes when they end. The command waits too. A big VM can take hours; the limit is 24.

To know it beforehand: `docker compose exec allvisor python -m app busy`.

What it cannot avoid is `docker kill`, a power cut or restarting the computer: the system gives Docker about a minute and a half. If that happens:

| When | What happens to the VM |
|---|---|
| Copying, before the pause | It keeps running where it was. A half-made copy stays on the target, and `mig-` snapshots on the source |
| During the pause | It may be left suspended, or registered on only one of the two hosts |

In both cases the panel shows the last known step when it opens again, repeats nothing, and asks a person to look before migrating that VM again.

To update, read the release notes, write the new version in `.env` (`ALLVISOR_IMAGE=siemcompliance/allvisor:1.3.1`), make a backup and run:

```
docker compose pull && docker compose up -d
```

## Several copies

One on each computer, each with its own volume, all with your PostgreSQL. The explanation of how they share the work, and the balancer, is in [PostgreSQL and several copies](postgresql-and-copies.md#several-copies).

1. On every computer, in `.env`, with a different `ALLVISOR_NAME`:

   ```
   ALLVISOR_ORIGIN=https://allvisor.example.com
   ALLVISOR_PUBLISH=0.0.0.0:8701
   ALLVISOR_PROXIES=192.0.2.10
   ALLVISOR_NAME=allvisor-1.example.com
   ```

2. Start the first one and create your account. In **Database > Add a copy** you get a file and a phrase.
3. On each of the others, with the same `database.yaml` and password, before starting it:

   ```
   docker compose run --rm -v ./allvisor-join.json:/join.json:ro allvisor join /join.json
   docker compose up -d
   ```

   It asks for the phrase. This gives it the key; the database is still the one of its YAML file. Delete the invitation afterwards.
4. For the balancer: `docker compose cp allvisor:/data/tls/balancer-ca.pem .`

If the balancer runs on the same computer as the container, AllVisor sees it come from Docker's network: put that network in `ALLVISOR_PROXIES` (`docker network inspect allvisor_default`). The clock is the computer's: keep it synchronized.

## Bring an installation you already have

Your accounts, servers, clusters and log go with it. **Close the old panel first** and do not open it again: two panels must not watch the same servers.

1. Do steps 1 to 3 of the installation. In `config/database.yaml`, write the database the installation uses **today**: `type: sqlite`, or its PostgreSQL if you had already moved it.
2. Copy the data folder to the volume, on the computer where it is:

   ```
   docker run --rm -u 0 -v ~/.allvisor:/from:ro -v allvisor-data:/to --entrypoint sh siemcompliance/allvisor:1.3.1 \
     -c 'cd /from && tar c --exclude=./venv --exclude=./allvisor.env . | tar x -C /to && chown -R 10001:10001 /to'
   ```

   To take it to another computer, first pack the folder there and unpack it on the server. It has the key: send it by a safe route and delete it afterwards.
3. If you had an `allvisor.env`, its settings go in `.env` now, with the paths of the container.
4. `docker compose up -d`, and check that everything is there. Keep the old folder until then.

**From SQLite to PostgreSQL**, once it works: stop it, write PostgreSQL in the YAML file, and move the data. It is copied, read back and compared row by row, and the original is kept.

```
docker compose stop allvisor
docker compose run --rm allvisor database move
docker compose up -d
```

## Other things

- **Someone lost the second factor:** `docker compose exec allvisor python -m app reset-2fa USER`
- **Names.** The container uses the DNS of the computer, but not names like `server.local` that are only announced on the local network. Use the address, or the DNS.
- **Space.** The images of Linux to create VMs are kept in the data volume, about 0.5 GB each.
- **Behind a proxy.** The container does not take the proxy of the computer by itself. It is needed only to download those images and for S3: add `HTTPS_PROXY` and `NO_PROXY` to a `compose.override.yaml`.
- **Do not put AllVisor on a VM of a cluster it protects:** if that server fails, nobody restarts the others.
- **Build the image yourself:** `docker build -t allvisor:local .` in the root of the repository, and `ALLVISOR_IMAGE=allvisor:local` in `.env`. If a proxy of your company opens HTTPS, add `--secret id=ca,src=company-ca.pem`.
