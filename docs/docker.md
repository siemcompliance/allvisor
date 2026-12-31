# AllVisor with Docker

You need Docker Engine 24 or later with Compose, or Docker Desktop. The image is for x86-64 and ARM.

## Install

One command. There is nothing to prepare:

```
docker run -d --name allvisor --restart unless-stopped --stop-timeout 86400 -p 8701:8701 -v allvisor-data:/data siemcompliance/allvisor
docker logs allvisor
```

1. Open `https://IP-OF-THE-SERVER:8701`, with the `https://`. The browser warns because AllVisor makes its own certificate: go on. [How to avoid the warning](#your-name-and-your-certificate).
2. Type the **setup code** that `docker logs allvisor` shows and create your administrator account. Without that code nobody else on the network can create it first.
3. Keep a copy of the key in another place: `docker cp allvisor:/data/master-key .` It decrypts the saved credentials of your servers. If the volume and this copy are lost, they cannot be recovered. Do not keep it next to the backups of the database.

The accounts, the key and the certificate are in the volume `allvisor-data`, so the container can be deleted and created again.

Ports published by Docker usually skip the firewall of the computer (`ufw`, `firewalld`). For this same computer only, use `-p 127.0.0.1:8701:8701`.

**With your own database file:** if there is a `database.yaml` in the folder you mount, that is the one used. If not, the data goes to a file in the volume.

```
docker run -d --name allvisor --restart unless-stopped --stop-timeout 86400 -p 8701:8701 -v allvisor-data:/data -v ./config:/etc/allvisor:ro siemcompliance/allvisor
```

## Install with Compose

It does the same, with the settings in files:

```
git clone --depth 1 https://github.com/siemcompliance/allvisor.git
cd allvisor/deploy/docker
./start.sh
```

A container cannot write the `.env` file that Compose reads before creating it, so `start.sh` does it. It creates what is missing (`.env`, the volume, an empty password file), starts AllVisor and shows the setup code. **It never changes a file that you have written**, and you can run it as many times as you want. The volume is created apart so that `docker compose down -v` cannot delete it.

| You want | What to do before `./start.sh` |
|---|---|
| No PostgreSQL | Nothing |
| Your own PostgreSQL 12 or later | `cp database.example.yaml config/database.yaml`, write its address, database and user there, and the password in `secrets/database_password`. It must be an empty database that belongs to that user, with `ssl` on. [Without `ssl`](postgresql-and-copies.md#without-ssl), add the line `sslmode: disable` |
| A PostgreSQL that comes with it | Nothing: use `./start.sh --postgres` the first time |

To write a password without leaving it in the history of the terminal: `read -rs P && printf '%s' "$P" > secrets/database_password; unset P`

The container runs as a user of its own, number 10001, and has to be able to read those files. `start.sh` makes them readable and closes the folder to other users.

On Windows, or to do it by hand: copy `env.example` to `.env`, create an empty `secrets/database_password`, and run `docker volume create allvisor-data` and `docker compose up -d`. The code is in `docker compose logs allvisor`.

The rest of this page uses Compose. With `docker run`, use `docker exec allvisor` instead of `docker compose exec allvisor`.

## The database file

It is optional. If `config/database.yaml` exists, AllVisor reads it when it starts and it is the one that rules. The folder is mounted read-only, so it cannot change it, and the panel does not let anybody choose another database. To change something, edit the file and run `docker compose restart allvisor`.

If the file is wrong, disappears after having used PostgreSQL, or points to a different or empty database, AllVisor does not start, changes nothing and says why in `docker compose logs allvisor`. All the settings: [Set the database from a file](postgresql-and-copies.md#set-the-database-from-a-file).

If PostgreSQL runs on the same computer as Docker, its address is `host.docker.internal`. `localhost` would be the container itself.

### A PostgreSQL that comes with it

It is a single server, encrypted, that only AllVisor can reach. If you need it to survive a failure, use your own.

`./start.sh --postgres` creates its volume and a random password, writes `config/database.yaml` and adds this line to `.env`: `COMPOSE_FILE=compose.yaml:compose.postgres.yaml` (on Windows, with `;` instead of `:`). If you already have a `config/database.yaml`, it changes nothing.

If you started without PostgreSQL and already have an account, see [how to move the data](#bring-an-installation-you-already-have).

The password of the file is set only the first time. To change it later, change it in PostgreSQL too.

Backup: `docker compose exec postgres pg_dump -U allvisor -Fc allvisor > allvisor.dump`.

## Your name and your certificate

AllVisor answers at the IP addresses of the server and at the name with which the first account was created. Passkeys do not work on an IP address, because browsers do not allow it: there the second factor is an app of codes.

**To use a name, or to have passkeys,** write in `.env` exactly what people type in the browser. AllVisor makes a certificate for it, and answers only there:

```
ALLVISOR_ORIGIN=https://allvisor.example.com:8701
```

The browser still warns until the computers trust its authority, which is valid only for that name: `docker compose cp allvisor:/data/tls/ca.pem allvisor-ca.pem`.

**With your own certificate** there is no warning. Put your certificate with its intermediates and its key, in PEM and without a password, in `config/tls.crt` and `config/tls.key`, readable like the others. In `.env`:

```
ALLVISOR_ORIGIN=https://allvisor.example.com
ALLVISOR_PUBLISH=443
ALLVISOR_CERT=/etc/allvisor/tls.crt
ALLVISOR_TLS_KEY=/etc/allvisor/tls.key
```

Then `docker compose up -d`. After renewing the certificate, `docker compose restart allvisor`. With `docker run`, the same settings go as `-e ALLVISOR_ORIGIN=...`.

Passkeys belong to the name of the site: those registered on one name do not work on another.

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

With `docker run`: `docker pull siemcompliance/allvisor`, `docker stop allvisor`, `docker rm allvisor` and the same `docker run` as the first time. The data stays in the volume.

## Several copies

One on each computer, each with its own volume, all with your PostgreSQL. The explanation of how they share the work, and the balancer, is in [PostgreSQL and several copies](postgresql-and-copies.md#several-copies).

1. On every computer, in `.env`, with a different `ALLVISOR_NAME`:

   ```
   ALLVISOR_ORIGIN=https://allvisor.example.com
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

1. Download the files as in [Install with Compose](#install-with-compose), but do not start it yet. Run `docker volume create allvisor-data`. In `config/database.yaml`, write the database the installation uses **today**: `type: sqlite`, or its PostgreSQL if you had already moved it.
2. Copy the data folder to the volume, on the computer where it is:

   ```
   docker run --rm -u 0 -v ~/.allvisor:/from:ro -v allvisor-data:/to --entrypoint sh siemcompliance/allvisor:1.3.1 \
     -c 'cd /from && tar c --exclude=./venv --exclude=./allvisor.env . | tar x -C /to && chown -R 10001:10001 /to'
   ```

   To take it to another computer, first pack the folder there and unpack it on the server. It has the key: send it by a safe route and delete it afterwards.
3. If you had an `allvisor.env`, its settings go in `.env` now, with the paths of the container.
4. `./start.sh`, and check that everything is there. Keep the old folder until then.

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
