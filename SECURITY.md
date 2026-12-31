# Security

## Report a problem

Please do not open a public issue. Use **Security > Report a vulnerability** in this repository, or write through [siemcompliance.com](https://siemcompliance.com). Say which version you use and how to reproduce it. Do not send passwords, keys or your database.

Only the latest version receives corrections.

## How it is protected

- **Network.** It listens on `localhost`. Opening it to the network requires a certificate. HTTPS only.
- **Sign-in.** Passwords with Argon2id, a mandatory second factor and limited attempts. Sessions last 8 hours, or 30 minutes without use. Sensitive actions ask for the second factor again.
- **Roles.** Viewer, operator and administrator, checked on the server for every request.
- **Browser.** Strict content policy without external resources, checks against requests from other websites, and cookies that scripts cannot read.
- **Credentials.** Encrypted with AES-256-GCM. The key is `master-key`, in the data folder, readable only by the user who runs the panel.
- **PostgreSQL**, if you use it. Over TLS, except on the same computer, checking its authority or the certificate you accepted. Without encryption only if you ask for it with `sslmode=disable`: then whoever controls that network could make themselves administrator of the panel. The credentials are encrypted before they get there, and the key never does.
- **Docker.** The image runs as a user without privileges, on a read-only system and without capabilities. It has no secrets inside. It answers on the network from the first start: until there is an account, creating it needs the setup code of the log. It answers at IP addresses and at one name, to stop DNS rebinding.
- **Several copies.** The key reaches another computer only inside an invitation encrypted with a phrase, valid for 24 hours. The address of a person is taken from the balancer only if it is one of `ALLVISOR_PROXIES`.
- **Servers.** You confirm the identity of each server the first time. If it changes, the panel refuses to connect and sends nothing.
- **Root password.** Used once, in memory. It is not stored or logged.
- **Changes.** Each one shows its steps and commands first, is checked again when applied, and is recorded in the activity log.
- **AI assistants.** Off until an administrator turns them on. Each access has an owner, a role that never exceeds theirs, and an expiry date. Only its hash is stored. An access cannot approve, sign in, create other accesses or read secrets. What it may do without a person is decided by the administrator and enforced by the panel.
- **Images of Linux.** Downloaded over HTTPS from their maker and compared with the checksum published there. The signature of that checksum is not verified.

## What you should know

- What an assistant reads from your panel (names, addresses, configuration) goes to the service behind it. Give a read-only access, or none, if that is a problem for you.
- Anybody with an access token can read your inventory until it expires. Treat it as a password, and revoke it if in doubt.
- **Whoever controls the panel controls your servers.** It holds a key with root access to your ESXi hosts and your KVM servers, and the passwords and tokens you gave it for the other platforms, encrypted. Run it on a trusted computer, with an encrypted disk, and do not expose it to the internet.
- Whoever can read the data folder as your user, or as administrator of that computer, can decrypt the credentials.
- On Linux and macOS the private SSH key is lent to `ssh` through an agent and does not touch the disk. Windows has no such agent, so while a connection lasts the key is in a temporary file of your user, deleted at the end. If the computer shuts down suddenly, that file may remain.
- The first sign-in after installing uses a single-use link, shown in the window and stored in the data folder.
- With Docker, whoever can use Docker on that computer can read the data volume and the passwords: it is like being its administrator. The files with secrets are readable inside the container, so protect the folder that holds them.
- The S3 gateway stores its S3 key unencrypted on its own disk. NFS 3 does not encrypt or authenticate: it is limited by IP, so use a storage network you trust.
- An unencrypted directory (`ldap://` without StartTLS) sends passwords in clear text. The panel allows it only for tests.
- With several copies, each one can do everything: protect all those computers, and let only the balancer reach their port. Whoever can write in the PostgreSQL database could make themselves administrator of the panel.
- The activity log is in the same database: an administrator of the computer could alter it.
- It has not been audited by a third party.
