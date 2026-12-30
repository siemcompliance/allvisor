# AI assistants (MCP)

An assistant that speaks MCP, the Model Context Protocol, can ask this panel for what the panel itself can do: list servers and VMs, create a VM with Linux ready to use, add disks and network adapters, change CPU and memory, take snapshots, migrate, and so on.

**It proposes, a person approves.** The assistant gets the same steps you would see. Nothing is done until somebody with permission reads the exact plan in **AI assistants** and approves it, with their second factor. Your administrator can let some things through without asking.

## Turn it on

It is off until an administrator turns it on in **AI assistants > Rules**. There you also choose what needs no approval. As it comes, everything needs it.

| Can be allowed without asking | Always waits for a person |
|---|---|
| Power on, take snapshots | Cut the power, hard reset |
| Shut down, restart and suspend in order | Delete VMs, remove disks or network adapters, go back to a snapshot |
| Create VMs, add and expand disks, add network adapters | Migrate, high availability, maintenance |
| Change CPU, memory, name, network and CD | Network and storage of the servers |
| Organize datacenters and clusters | S3 buckets, and anything that needs a secret |

An assistant reads names, notes and messages that other people wrote, and those may try to give it orders. That is why the limits are in the panel and not in the assistant. Think about it before allowing anything.

## Give it access

**AI assistants > New access.** Each access belongs to the user who creates it.

- **What it can do:** only read, operate or administer. Never more than its user, and if they lose the role, so does the access.
- **It expires**, in 30 days unless you choose otherwise, and can be revoked at any moment.
- **The token is shown once.** Whoever has it can read your inventory and ask for things in your name. They cannot approve them.

Nobody can approve through MCP: approving needs the web page, your session and your second factor.

## Connect the assistant

Any client that follows the MCP standard works. Nothing depends on a particular one: approvals happen in the panel, so the client needs no function of its own for them. The page shows these lines already filled in.

There are two ways:

| | Over HTTP | With the connector |
|---|---|---|
| What it is | The client talks to the panel | The client starts a small program, one file, that passes the messages on |
| Needs | A client that accepts a fixed header, and trusts the certificate | Python 3.8 or later on that computer |
| Choose it if | The panel has a certificate from a public authority | The panel has its own certificate or one of an internal authority, or the client only starts programs |

### Claude Code

```
claude mcp add --transport http allvisor https://panel.example.com/mcp --header "Authorization: Bearer avm_..."
```

With the connector:

```
claude mcp add allvisor -e ALLVISOR_MCP_TOKEN=avm_... -- python3 /path/to/allvisor-mcp.py https://localhost:8701/mcp --ca /path/to/allvisor-ca.pem
```

`claude mcp list` says if it connects.

### Any other client

**Over HTTP:** transport *Streamable HTTP*, address `https://panel.example.com/mcp`, header `Authorization: Bearer avm_...`, without OAuth.

**With the connector:** many clients, like Claude Desktop, read their settings in this form. For the others, give the same command, arguments and variable.

```json
{"mcpServers": {"allvisor": {
  "command": "python3",
  "args": ["/path/to/allvisor-mcp.py", "https://localhost:8701/mcp", "--ca", "/path/to/allvisor-ca.pem"],
  "env": {"ALLVISOR_MCP_TOKEN": "avm_..."}}}}
```

### If it does not connect

- **The certificate is not trusted.** Usual with the panel's own certificate and with internal authorities, even if the browser accepts them: many clients do not look at the authorities of the system. Use the connector with `--ca` and the file of the authority. In clients made with Node, like Claude Code, `NODE_EXTRA_CA_CERTS` with that path also works. The authority of the panel is downloaded in **AI assistants**.
- **401:** the token is wrong, has expired or was revoked. **403:** the administrator has not turned on the assistants, or the user has lost access.
- **Assistants that run in the cloud** cannot reach a panel inside your network, and it is not worth exposing it to the internet for that. Use one that runs on your computer.
- **Behind a balancer** nothing changes: the request may arrive at one copy and be approved in another.

## Ask

> Create a VM called web-05 on esxi-01 with Ubuntu 24.04, 2 CPUs, 4 GB, a 40 GB disk and another of 100 GB in /data, IP 10.0.0.65/24 with gateway 10.0.0.1, user ana.

The assistant answers with a link to approve it. It can wait for the result and go on.

- A request waits 24 hours. If the server has changed when you open it, you see the new plan.
- If the assistant repeats the same request, it gets the one it already made. It is not done twice.
- **Passwords.** Do not write them in the chat: they would go through the service of the assistant. The panel makes one up and shows it only to you, or you type it when you approve, or you use an SSH key. The tools do not accept passwords or return them.
- Everything is recorded in the activity log, with the name of the user and of the access.

## Protocol

Revision 2026-07-28, and the earlier 2025-11-25, 2025-06-18 and 2025-03-26. Streamable HTTP with plain JSON answers, only tools. Checked with Claude Code and with the official Python and TypeScript libraries, in the current revision and in the earlier one. The access uses a fixed token in `Authorization`, not OAuth. Up to 20 requests of each access can be waiting.
