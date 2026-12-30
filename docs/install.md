# Install AllVisor

On a server with Docker, see [AllVisor with Docker](docker.md). This page is for running it directly on a computer.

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
4. Try it without any server: **Try the demonstration** creates simulated hosts. The demo needs Linux, macOS or WSL.

The panel listens only on your computer, at `https://localhost:8701`.

## Keep it always on

High availability and the gateway alerts only work while the panel runs. To start it with the computer:

```
./start.sh service install        (Windows: start.cmd service install)
./start.sh service remove
```

Start it once by hand first, to create your account. It uses systemd on Linux, launchd on macOS and the task scheduler on Windows. On macOS and Windows it starts when you sign in.

## Update

Close the panel, put the new files in the same folder and start it again. Your data is in another folder and is kept. If it runs as a service: `service remove`, replace the files, `service install`. After updating you cannot go back to the earlier version with the same data, so copy the data folder first. With several copies, close them all before updating: 1.2.0 changes the tables.

## Open it to your network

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

## PostgreSQL and high availability of the panel itself

The data is kept in a file, with nothing else to install. If you prefer, it can be moved to PostgreSQL, and back, from **Database**. With PostgreSQL, several copies of the panel can work at the same time behind Apache, HAProxy, nginx or another balancer: if one fails, people go on in another without signing in again, and only one at a time acts on each server.

How to do it, with sample configurations: [PostgreSQL and several copies](postgresql-and-copies.md). The connection can also be [written in a YAML file](postgresql-and-copies.md#set-the-database-from-a-file).

## Other settings

`ALLVISOR_DATA` (environment only) chooses another data folder. `./start.sh busy` says if something is under way, before stopping the panel.

If someone loses the second factor and the recovery codes: `./start.sh reset-2fa USER`.
