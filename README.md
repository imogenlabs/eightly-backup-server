<p align="center">
  <img src="https://eight.ly/octopus-192.webp" alt="Eight.ly" width="120">
</p>

<h1 align="center">Eight.ly Backup Server (EBS)</h1>
<p align="center"><strong>Deduplicating backup server, built in Go.</strong></p>
<p align="center">
  Single binary + React frontend. Back up VMs, containers, Docker volumes, and NAS configs from Eight.ly OS. Free with every Eight.ly license.
</p>

<p align="center">
  <a href="https://eight.ly">Website</a> &bull;
  <a href="https://backup-dev.eight.ly">Dev</a> &bull;
  <a href="https://discord.gg/Y9jbyrnTTj">Discord</a>
</p>

---

## What EBS does

Content-addressed and deduplicating, content-addressed chunk store, fixed/dynamic indexes 

**Core engine**

- **Buzhash content-defined chunking** — deduplicates across snapshots; only changed data is stored
- **AES-256-GCM encryption at rest** — chunks are encrypted on the server by default with a per-datastore key (random 32-byte master, HKDF-derived sub-keys for chunk encryption and manifest HMAC); fresh nonce per chunk
- **Zstd compression** — applied before encryption, so stored chunks are both smaller and opaque
- **Incremental backups** — already-stored chunks are skipped
- **Retention policies** — keep_last, hourly, daily, weekly, monthly, yearly, with a visual prune preview
- **Integrity verification** — every chunk's SHA256 validated against its digest

**Beyond a basic backup server**

- **Cross-platform agent** — back up Linux, macOS, and Windows hosts (Windows uses VSS shadow-copy snapshots), Docker volumes, and run pre/post hooks for app-consistent dumps (pg_dump, mysqldump)
- **Database-indexed reference-count GC** — garbage collection uses a SQLite refcount index, not filesystem access times, so there's no atime dependency or SSD/relatime assumption
- **Self-healing verify** — corrupt chunks are detected and automatically re-fetched and repaired from a configured remote
- **Immutable cloud offsite** — push a datastore to S3 / Backblaze B2 / Cloudflare R2 with Object-Lock retention, for ransomware-resistant write-once copies
- **Restore from the cloud copy** — save each datastore's recovery key, and a new server can bring every backup back from the bucket ([how](docs/restore-from-cloud.md))
- **Datastore sync** — pull from or push to a remote EBS server; a raw-chunk reader lets encrypted datastores replicate without decryption
- **Scheduled maintenance** — verify, prune-GC, and sync jobs on a cron schedule
- **Zero-config alerting + missed-backup watchdog** — webhook / Gotify / SMTP; alerts when a backup group goes stale
- **Operator UX** — datastore pre-flight guard, GC/restore/verify progress with ETA, removable-disk auto-run
- **Web UI** — React dashboard for datastores, jobs, dedup stats, remotes, and everything above

## What you can back up

- Any **Linux, macOS, or Windows host** — files + Docker volumes, via the cross-platform agent
- KVM/QEMU virtual machines (disk images + config)
- LXC containers
- Docker volumes and Compose stacks (compose files, env, port mappings)
- NAS configuration (SnapRAID, MergerFS, SMB/NFS shares)
- System configuration


EBS is a Go implementation with its own formats (content-addressed chunk store, `.fidx`/`.didx` indexes), and licensed AGPLv3.





- A full web UI for remotes/sync, bandwidth limits, and prune scheduling
- Progress bars and ETA on GC, restore, and verify
- Visual prune/retention preview before you run it
- Zero-config failure alerting and a missed-backup watchdog
- Datastore pre-flight guard and removable-disk auto-run

**Parity** (matched, not better): deduplication, client-side encryption, incremental backups, verify, prune/retention, scheduling.


## Environments

| Env | URL | Host | IP |
|-----|-----|------|----|
| **Dev** | https://backup-dev.eight.ly | eightly-backup-dev | 192.0.2.35 |
| **Prod** | https://backup.eight.ly | eightly-backup-prod | 192.0.2.36 |

## Install

EBS has two parts: the **server** (stores and dedups your backups) and the
**agent** (runs on each machine you want to back up). Install the server once,
then put the agent on every host.

> **Repo status:** the `eightly-backup-server` source repo is currently
> private (a public release is planned but not yet flipped). The GHCR image
> below is unaffected — the container registry package is public on its own
> and pulls today. Everything else on this page that fetches from GitHub
> (the `.deb` install script, manual binary downloads, and the Homebrew tap
> formula) resolves to a 404 for anonymous users until the repo goes public.
> Use Docker in the meantime.

### Server

#### Docker (recommended)

```bash
docker run -d --restart unless-stopped --name eightly-backup -p 8007:8007 \
  -v ebs-data:/var/lib/eightly-backup \
  -v ebs-config:/etc/eightly-backup \
  ghcr.io/imogenlabs/eightly-backup-server:latest
```

Or with Compose (a `docker-compose.yml` is in the repo root):

```bash
docker compose up -d
```

#### Debian / Ubuntu (.deb)

```bash
curl -fsSL https://raw.githubusercontent.com/imogenlabs/eightly-backup-server/main/install.sh | sh
```

This pulls the latest `.deb` from GitHub Releases, installs the binary to
`/usr/bin/eightly-backup`, drops the `eightly-backup` systemd unit, and starts it.
To do it by hand, download `eightly-backup_<version>_amd64.deb` from the
[latest release](https://github.com/imogenlabs/eightly-backup-server/releases/latest)
and `sudo apt install ./eightly-backup_<version>_amd64.deb`.

Then open `http://your-server:8007` and create the admin account on first run.

> The Docker image and the `.deb` are the complete server deliverables — they
> bundle the binary, the web UI, and (for the `.deb`) the systemd unit. The bare
> `eightly-backup` binary on the releases page is for custom setups only: it
> serves the UI from `./web/static`, so you must place the built frontend next to
> it. Most people should use the image or the `.deb`.

### Backup agent (Linux / macOS / Windows hosts)

Install the agent on each machine you want to back up.

**Homebrew (macOS / Linux, recommended):**

```bash
brew install imogenlabs/tap/ebs-agent
```

Homebrew puts `ebs-agent` on your PATH and handles the macOS Gatekeeper
quarantine for you.

**Manual download** — grab the binary for your platform from the
[latest release](https://github.com/imogenlabs/eightly-backup-server/releases/latest):

| Platform | Asset |
|----------|-------|
| Linux x86-64 | `ebs-agent-linux-amd64` |
| Linux ARM64 | `ebs-agent-linux-arm64` |
| macOS (Apple Silicon) | `ebs-agent-darwin-arm64` |
| macOS (Intel) | `ebs-agent-darwin-amd64` |
| Windows | `ebs-agent-windows-amd64.exe` |

```bash
chmod +x ebs-agent-linux-amd64 && sudo mv ebs-agent-linux-amd64 /usr/local/bin/ebs-agent
```

On macOS, a manually-downloaded binary is quarantined by Gatekeeper — clear it
with `xattr -d com.apple.quarantine ebs-agent-darwin-arm64` (or just use Homebrew).

**Enroll the host** — open Security → Agents in the EBS UI, choose Add agent,
and run the command shown there. It includes the server address, port, certificate
fingerprint, and a single-use enrollment token. For a server reached directly:

```bash
ebs-agent enroll -server backup.eight.ly -port 8007 -fingerprint SHA256 \
  -token ENROLLMENT_TOKEN -out /etc/ebs-agent.token
```

Replace the host, fingerprint and enrollment token with the values from the UI.
The server serves HTTPS on port `8007`, using an uploaded certificate or creating
and keeping its own self-signed certificate on first start. Plain HTTP continues
to work on the same port for existing clients. `EBS_TLS=off` keeps the port
plain-only when a proxy terminates TLS.

The agent pins the certificate on first connect if `-fingerprint` is omitted and
saves the pin in its user config directory (`ebs-agent/pins`). Later connections
refuse a different certificate; verify an expected change in Security → Agents
before updating the saved pin named in the error.

**Back up** files and/or Docker volumes:

```bash
ebs-agent backup -server backup.eight.ly -port 8007 -token "$(cat /etc/ebs-agent.token)" \
  -datastore main -id "$(hostname)" /etc /home/me/data --volume myapp_db
```

Use `-snapshot` to enable point-in-time snapshots (VSS on Windows).
`-pre`/`-post` run app-consistent hooks (e.g. `pg_dump`, `mysqldump`) around the
backup. Flags may follow paths; use `--` before paths that start with a dash.

**Restore** (latest snapshot, or a specific one with `-ts`):

```bash
ebs-agent restore -server backup.eight.ly -port 8007 -token "$(cat /etc/ebs-agent.token)" \
  -datastore main -id "$(hostname)" -dest /restore
```

Files come back under the name of the folder they were backed up from: backing
up `/etc` and `/home/me/data` restores to `/restore/etc/...` and
`/restore/data/...`, with every file name exactly as it was. If two sources share
a folder name and both hold a file at the same path, the backup is refused before
anything is sent; back them up in separate runs or with different `-id`s. Upgrade the server before the agents: a newer agent refuses to
back up to an older server rather than store names it would restore wrongly.

When restoring on another machine, use the original backup host's `-id`.
The token can also be supplied via the `EBS_AGENT_TOKEN` environment variable.
The agent's default port remains `443` for HTTPS proxies; use `-port 8007` when
connecting directly to the server. `ebs-agent version` (or `--version`) prints
the installed agent version.

## Build

```bash
# Backend
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-X main.buildVersion=v0.1.0" -o eightly-backup ./cmd/eightly-backup/

# Frontend
cd web/ebs-dashboard && npm install && npm run build
```

## Deploying (maintainers)

CI/CD (`.github/workflows/`) runs on our own runners while the repository is
private; a public repository and pull requests from forks use GitHub-hosted
runners. Deploys and the pentest run only from this repository's own branches
and tags, and remove their SSH key when the job ends. The deploy triggers are
deliberate — **a merge to `main` deploys nothing**:

| Target | How to deploy |
|--------|---------------|
| **dev** (`backup-dev.eight.ly`) | Push to the `dev` branch (auto; skipped for docs-only changes) |
| **prod** (`backup.eight.ly`) | Push a `v*` tag, **or** Actions → **Deploy EBS** → Run workflow → `target=prod` |

A `v*` tag also runs `release.yml` (publishes the GHCR image + `.deb` to a GitHub
Release). Prod deploys are intentionally decoupled from `main` so a routine merge
can never touch production. (Set under EBS-137.)

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Go (single binary) |
| Frontend | React 19 + TypeScript + Vite + shadcn/ui + Tailwind CSS |
| Auth | HMAC-SHA256 signed cookies (revocable), bcrypt user store, per-endpoint RBAC (default-deny), CSRF + login throttling |
| Database | SQLite (WAL mode) |
| Shell | WebSocket PTY with xterm.js (admin only) |
| Themes | 14 themes (Obsidian default) |

## Architecture

155 Go files, ~26,600 lines, 450+ test functions; `go test -short ./...` green tree-wide.

```
cmd/eightly-backup/main.go     — entry point, HTTP mux, security-header + auth middleware
cmd/ebs-agent/                 — cross-platform backup agent
internal/backup/               — backup engine: chunk store, dedup, restore, GC, verify, prune
internal/chunkfmt/             — on-disk format: chunker, AES-256-GCM crypto + per-datastore keys, manifest HMAC
internal/config/               — JSON config CRUD (remotes, notifications, certs, ACLs, tokens; secrets encrypted at rest)
internal/datastore/            — datastore management (owner-scoped), status, content listing, jobs
internal/netguard/             — SSRF egress guard (deny loopback/RFC1918/metadata)
internal/tlspin/               — TLS trust-on-first-use cert pinning
internal/{agent,cloud,syncengine,session,scheduler,node,shell,...} — agent, offsite, sync, sessions, jobs, system, PTY
pkg/api/                       — HTTP handlers + central RBAC policy (auth, backup, config, datastore, acl, agents, node, reader, health)
web/ebs-dashboard/             — React frontend (50+ components)
```

## EOS Integration

EBS integrates natively with Eight.ly OS:

1. EOS has a built-in EBS client library (`internal/ebsclient/`)
2. Configure the connection in EOS: Settings > Backup > EBS Server
3. Create backup jobs from the EOS Backup page
4. VM and LXC backup tabs show both local and EBS backups with location badges
5. TLS TOFU cert pinning secures the connection

## Frontend

- 14 of the 16 planned pages (only Subscription and Tape Backup are not built yet)
- 14 themes with per-theme Google Fonts typography
- Skeleton loading on all pages
- WelcomePage, LoginModal, SetupScreen
- iconsax-react icons (EOS sidebar pattern)

## Releases in Jira

Whoever cuts a release records it in Jira with `keen release sync --repo-path . --project EBS --tag <tag> --head origin/main` (EOS-2718).

## Security

- **RBAC** — per-endpoint role enforcement with datastore-owner isolation (one tenant cannot reach another's backups)
- **Encryption at rest** — AES-256-GCM; cloud/remote secrets encrypted, never stored in plaintext
- **Session & request hardening** — CSRF protection, security headers, login throttle, revocable sessions
- **SSRF egress guard** — outbound dials validated with dial-time DNS-rebind defense; TLS TOFU cert pinning
- **Signed manifests** — backup manifests are HMAC-verified; a strict mode rejects unsigned legacy manifests on read
- **Non-root** — hardened systemd unit running as an unprivileged `eightly-backup` user
- **Detection, not just prevention** — denials, forged/revoked sessions, and probe attempts emit structured `[SECURITY]` events; a honeytoken datastore trips a high-severity alert
- **Tamper-evident audit log** — hash-chained `audit_log` with an admin verification endpoint; editing or deleting history breaks the chain
- **Supply chain** — `govulncheck` and a `gosec` baseline gate the CI build
- **Audited** — taken through an 11-phase enterprise security gauntlet (prevention, detection, threat model + residual-risk register, CIS/OWASP-ASVS/NIST compliance binder, coordinated-disclosure surface)

## Pricing

**Free with every Eight.ly license.** EBS is a companion product — install it on a separate server and point your Eight.ly OS instance at it.

## Related Repos

| Repo | Purpose |
|------|---------|
| [imogenlabs/eightly](https://github.com/imogenlabs/eightly) | Eight.ly OS — the NAS operating system EBS backs up (same repo also ships the Standard and Professional editions; edition is chosen at build/deploy time) |
| [imogenlabs/eightly-os-mobile](https://github.com/imogenlabs/eightly-os-mobile) | Eight.ly tablet companion app |

## License

GNU Affero General Public License v3.0 (AGPLv3) - see [LICENSE](LICENSE). You may use, study, modify, and self-host EBS; if you run a modified version as a network service you must publish your changes. Copyright (C) 2026 Imogen Labs.

Contributions are accepted under the [CLA](CLA.md) - see [CONTRIBUTING.md](CONTRIBUTING.md).
