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

- **Buzhash content-defined chunking** for deduplication — only changed data is stored
- **AES-256-GCM encryption** with PBKDF2 key derivation (600K iterations) — client-side, before transmission
- **Zstd compression** — configurable compression level
- **Incremental backups** — skip already-stored chunks
- **Retention policies** — keep_last, hourly, daily, weekly, monthly, yearly
- **Garbage collection** — scan index files, delete orphan chunks, report bytes freed
- **Integrity verification** — validate every chunk's SHA256 against filename
- **Web UI** — React dashboard for monitoring backup jobs, dedup stats, datastore management

## What you can back up

- KVM/QEMU virtual machines (disk images + config)
- LXC containers
- Docker volumes and Compose stacks (compose files, env, port mappings)
- NAS configuration (SnapRAID, MergerFS, SMB/NFS shares)
- System configuration

## Environments

| Env | URL | Host | IP |
|-----|-----|------|----|
| **Dev** | https://backup-dev.eight.ly | eightly-backup-dev | 192.0.2.35 |
| **Prod** | https://backup.eight.ly | eightly-backup-prod | 192.0.2.36 |

## Install

```bash
# Download the binary
wget https://github.com/imogenlabs/eightly-backup-server/releases/latest/download/eightly-backup-linux-amd64
sudo mv eightly-backup-linux-amd64 /usr/bin/eightly-backup && sudo chmod +x /usr/bin/eightly-backup

# Start
sudo systemctl enable --now eightly-backup
```

Open `https://your-server:8007`. Default login: set during first run.

## Build

```bash
# Backend
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-X main.buildVersion=v0.1.0" -o eightly-backup ./cmd/eightly-backup/

# Frontend
cd web/ebs-dashboard && npm install && npm run build
```

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Go (single binary) |
| Frontend | React 19 + TypeScript + Vite + shadcn/ui + Tailwind CSS |
| Auth | HMAC-SHA256 signed cookies, bcrypt user store, RBAC |
| Database | SQLite (WAL mode) |
| Shell | WebSocket PTY with xterm.js (admin only) |
| Themes | 13 themes (Obsidian default) |

## Architecture

67 Go files, 6,300+ lines, 260 test functions across 24 test files.

```
cmd/eightly-backup/main.go     — entry point, HTTP mux
internal/backup/               — backup engine: chunk store, dedup, restore, GC, verify, prune
internal/config/               — JSON config CRUD (remotes, notifications, certs, ACLs, tokens)
internal/datastore/            — datastore management, status, content listing, jobs
internal/node/                 — system stats, disk listing, ZFS, notes
internal/platform/             — atomic writes, path helpers
internal/shell/                — WebSocket PTY (xterm.js, admin-only, audit logged)
pkg/api/                       — HTTP handlers (auth, backup, config, datastore, health, node)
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

- 16 pages
- 13 themes with per-theme Google Fonts typography
- Skeleton loading on all pages
- WelcomePage, LoginModal, SetupScreen
- iconsax-react icons (EOS sidebar pattern)

## Pricing

**Free with every Eight.ly license.** EBS is a companion product — install it on a separate server and point your Eight.ly OS instance at it.

## Related Repos

| Repo | Purpose |
|------|---------|
| [imogenlabs/eightly-os](https://github.com/imogenlabs/eightly-os) | Eight.ly OS — the NAS operating system EBS backs up |
| [imogenlabs/eightly](https://github.com/imogenlabs/eightly) | Eight.ly Container Edition |
| [imogenlabs/eightly-os-mobile](https://github.com/imogenlabs/eightly-os-mobile) | Eight.ly tablet companion app |

## License

Proprietary. All rights reserved.
