<p align="center">
  <img src="https://eight.ly/octopus-192.webp" alt="Eight.ly" width="120">
</p>

<h1 align="center">Eight.ly Backup Server</h1>

**Back up everything you run. Get it back the way you left it.**

Windows, macOS and Linux machines, Docker volumes and Eight.ly OS back up to one server you own. A restore brings back folders, links and permissions, not just files. With the datastore's recovery key and administrator rights, owners and access lists come back too. When something cannot be put back, the restore says so plainly. The server stores each piece once and encrypts it. Add the optional Object Lock copy in the cloud, or a second server, and you have a copy ransomware cannot rewrite. Free with every [Eight.ly](https://eight.ly) license.

[![Release](https://img.shields.io/github/v/release/imogenlabs/eightly-backup-server?style=flat-square&label=release&color=18181b)](https://github.com/imogenlabs/eightly-backup-server/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/imogenlabs/eightly-backup-server/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/imogenlabs/eightly-backup-server/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-AGPL--3.0-18181b?style=flat-square)](LICENSE)

**[Docs](docs/README.md)** · **[Install](docs/installation.md)** · **[Agent](docs/agent.md)** · **[Releases](https://github.com/imogenlabs/eightly-backup-server/releases)** · **[Security](SECURITY.md)** · **[Eight.ly](https://eight.ly)**

## How it fits together

```mermaid
flowchart LR
  subgraph hosts["Your machines"]
    A1["Linux, macOS, Windows<br/>ebs-agent"]
    A2["Docker volumes<br/>ebs-agent"]
    A3["Eight.ly OS<br/>VMs, containers, NAS config"]
  end
  S["Backup server<br/>dedup, encrypt, verify, prune"]
  D[("Datastores<br/>on your disks")]
  C[("S3, Backblaze B2, Cloudflare R2<br/>Object Lock copy")]
  R["Another backup server"]
  A1 -- "TLS" --> S
  A2 -- "TLS" --> S
  A3 -- "TLS" --> S
  S --> D
  S -. "immutable copy" .-> C
  S <-. "sync" .-> R
```

## Quick start

You need a machine for the server (Docker is the easiest way) and one or more machines to back up. The whole thing takes about ten minutes. Longer walkthroughs are in [Install](docs/installation.md) and [The agent](docs/agent.md).

**1. Start the server.**

```bash
docker run -d --restart unless-stopped --name eightly-backup -p 8007:8007 \
  -v ebs-data:/var/lib/eightly-backup \
  -v ebs-config:/etc/eightly-backup \
  ghcr.io/imogenlabs/eightly-backup-server:latest
```

Open `https://your-server:8007` and create the admin account. The server makes its own self-signed certificate on first start, so your browser will warn once. Plain `http://your-server:8007` answers on the same port.

**2. Create a datastore.** In the dashboard open **Datastore, Add Datastore**. Name it `main` and set the backing directory to `/var/lib/eightly-backup/main`.

**3. Install the agent** on the machine you want to back up. On macOS or Linux:

```bash
brew install imogenlabs/tap/ebs-agent
```

The commands below need agent 0.2.0 or later. Check with `ebs-agent version`; if it is older, or says `version` is an unknown command, use a binary from the [latest release](https://github.com/imogenlabs/eightly-backup-server/releases/latest) instead. Other platforms and manual downloads are in [Install](docs/installation.md#the-agent).

**4. Connect the machine.** In the dashboard open **Security, Agents, Add agent**, give the machine a name and copy the command it shows. Run it on that machine, changing the last part to save the token in your own folder (the dashboard's version writes to `/etc`, which needs root):

```bash
ebs-agent enroll -server your-server -port 8007 -fingerprint SERVER_FINGERPRINT \
  -token ENROLLMENT_TOKEN -out "$HOME/.ebs-agent.token"
```

**5. Back up** a folder.

```bash
EBS_AGENT_TOKEN="$(cat "$HOME/.ebs-agent.token")" ebs-agent backup -server your-server -port 8007 \
  -datastore main -id "$(hostname)" "$HOME/Documents"
```

**6. Restore.**

```bash
EBS_AGENT_TOKEN="$(cat "$HOME/.ebs-agent.token")" ebs-agent restore -server your-server -port 8007 \
  -datastore main -id "$(hostname)" -keyfile recovery-key.txt -dest "$HOME/restore"
```

Files come back in a folder named after the one they were backed up from (`~/restore/Documents/...`), with their folders, links, permissions and times. `recovery-key.txt` is the datastore's recovery key, from **Download recovery key** on the datastore's page; without it owners, setuid bits and access lists are left off. A restore never writes over what is already there unless you pass `-overwrite`. Its last line says whether everything came back (exit code 0) or what was left off (exit code 3). Run all three commands as the same user: the agent remembers the server's certificate per user.

## Install

| | Where | |
|:--|:--|:--|
| **Docker** | Linux, macOS, Windows | `ghcr.io/imogenlabs/eightly-backup-server`, for amd64 and arm64 · [guide](docs/installation.md#docker) |
| **Docker Compose** | Anywhere Docker runs | `docker compose up -d` with the file in this repo · [guide](docs/installation.md#docker-compose) |
| **Debian, Ubuntu** | amd64 | `.deb` on [Releases](https://github.com/imogenlabs/eightly-backup-server/releases/latest), with a hardened service · [guide](docs/installation.md#debian-and-ubuntu) |
| **Agent** | Linux, macOS, Windows | `brew install imogenlabs/tap/ebs-agent`, or a binary from Releases · [guide](docs/installation.md#the-agent) |

Upgrade the server before the agents. A newer agent refuses to back up to an older server. See [Upgrading](docs/installation.md#upgrading).

## What it does

| | |
|:--|:--|
| **Deduplication** | Cuts files into content-defined chunks and stores each chunk once. A second backup of the same data sends almost nothing. |
| **Encryption at rest** | Every chunk is compressed, then encrypted with AES-256-GCM under a key unique to the datastore. The server encrypts what it stores; Eight.ly OS can also seal a backup with the owner's password before sending it, and the agent sends over TLS. |
| **Any machine** | The agent backs up Linux, macOS and Windows hosts and Docker volumes, and runs your own commands before and after (a database dump, say). |
| **Eight.ly OS** | VMs, containers, Docker stacks and NAS configuration back up straight from Eight.ly OS. |
| **Keep what you choose** | Retention by last, hourly, daily, weekly, monthly and yearly, with a preview of what a prune would remove before it runs. |
| **Verify and heal** | Checks every chunk, and a scheduled verify reads only backups it has not checked yet. Corrupt chunks can be fetched again from a remote server and repaired. |
| **Alerts and jobs** | Scheduled verify, prune and sync jobs, a second server to replicate to, and a warning when a machine has not backed up lately. |
| **Immutable cloud copy** | Pushes a datastore to S3, Backblaze B2 or Cloudflare R2 with Object Lock, so ransomware cannot rewrite it. Backups on a disk that ransomware can write to are not safe from it on their own: this copy, or a second server, is the protection. A new server can be restored from that copy with a saved recovery key. |

Each of these is explained in [Features](docs/features.md).

## What this repo adds

Eight.ly Backup Server is built from scratch in Go. It stores backups as content-addressed chunks with snapshots, and runs prune and verify jobs.

What it adds:

- **Every kind of machine.** A cross-platform agent for Linux, macOS and Windows, Docker volumes, and hooks for application-consistent backups.
- **Immutable cloud copies** on any S3-compatible store with Object Lock, and restoring a whole new server from that copy.
- **Self-healing verify** that repairs a bad chunk from a remote copy instead of only reporting it.
- **Eight.ly OS built in**, so backing up a VM or container is a button in the dashboard you already use.


## How it works

```mermaid
sequenceDiagram
  participant Agent as ebs-agent
  participant Server as Backup server
  participant Store as Datastore
  Agent->>Server: open a backup session
  Agent->>Agent: cut files into chunks, hash each one
  Agent->>Server: which of these chunks do you already have?
  Server-->>Agent: the ones you are missing
  Agent->>Server: send only the missing chunks (TLS)
  Server->>Store: compress, encrypt, write
  Agent->>Server: finish
  Server->>Store: sign and write the snapshot manifest
```

More diagrams, covering restore, enrollment and the cloud copy, are in [Architecture](docs/architecture.md).

## Security

Admin and user roles with a deny-by-default policy table, signed and revocable sessions, request forgery protection, an outbound-request guard against server-side request forgery, pinned certificates between servers and agents, signed backup manifests, and a tamper-evident audit log. The threat model, incident runbook and a self-assessment against CIS Docker, OWASP ASVS and NIST CSF are in this repository. They are self-assessed and internally tested, not audited by an outside firm.

To report a vulnerability, see [SECURITY.md](SECURITY.md). Write to security@eight.ly and please do not open a public issue.

## Reference

| | |
|:--|:--|
| [Install](docs/installation.md) | Server, agent, upgrades and the settings that matter |
| [The agent](docs/agent.md) | Every command and flag, hooks, Docker volumes, Windows snapshots |
| [Features](docs/features.md) | Retention, verify, cloud copies, sync, jobs and alerts |
| [Architecture](docs/architecture.md) | Components, on-disk layout and the main flows |
| [Restore from the cloud](docs/restore-from-cloud.md) | Rebuild a server from its Object Lock copy |
| [Troubleshooting](docs/troubleshooting.md) | Symptoms, causes and fixes |
| [Security](SECURITY.md) | Reporting, supported versions and the security model |
| [Threat model](docs/threat-model/README.md) | Assets, trust boundaries, attack trees and residual risk |
| [Incident response](docs/INCIDENT-RESPONSE.md) | What to do on a suspected incident |
| [Compliance](compliance/README.md) | Evidence and self-assessment against CIS, ASVS and NIST CSF |
| [Build from source](docs/building.md) | Build, test and contribute |

## Build from source

```bash
git clone https://github.com/imogenlabs/eightly-backup-server.git
cd eightly-backup-server
(cd web/ebs-dashboard && npm ci && npm run build)
CGO_ENABLED=0 go build -o eightly-backup ./cmd/eightly-backup/
CGO_ENABLED=0 go build -o ebs-agent ./cmd/ebs-agent/
```

Go and Node versions, tests and cross-compiling are in [Build from source](docs/building.md).

## Related repositories

| Repository | What it is |
|:--|:--|
| [Eight.ly](https://eight.ly) | Eight.ly OS, the NAS operating system this server backs up |
| [imogenlabs/eightly-agent](https://github.com/imogenlabs/eightly-agent) | The agent that manages Docker on remote hosts from Eight.ly OS |

## License

[GNU Affero General Public License v3.0](LICENSE). You may use, study, modify and self-host this server. If you run a modified version as a network service, you must publish your changes. Copyright (C) 2026 Imogen Labs.

Contributions are accepted under the [CLA](CLA.md). See [CONTRIBUTING.md](CONTRIBUTING.md).

<div align="center"><sub>Built by <a href="https://imogenlabs.ai">Imogen Labs</a> for <a href="https://eight.ly">Eight.ly</a></sub></div>
