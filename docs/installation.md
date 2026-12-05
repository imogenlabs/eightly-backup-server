# Install

Eight.ly Backup Server has two parts. The **server** stores and deduplicates your backups. The **agent** runs on each machine you want to back up. Install the server once, then put the agent on every machine.

## The server

The server listens on port 8007. One port serves the dashboard, the API and the agents. It speaks HTTPS and plain HTTP on that same port.

### Docker

```bash
docker run -d --restart unless-stopped --name eightly-backup -p 8007:8007 \
  -v ebs-data:/var/lib/eightly-backup \
  -v ebs-config:/etc/eightly-backup \
  ghcr.io/imogenlabs/eightly-backup-server:latest
```

The image is built for amd64 and arm64 and runs as an unprivileged user. Two volumes hold everything worth keeping:

| Volume | Holds |
|:--|:--|
| `/var/lib/eightly-backup` | Datastores, their keys, the audit log and the server settings |
| `/etc/eightly-backup` | The user list, the session secret and certificates |

To store backups on a bigger disk, mount it and put the datastore there instead (see [Datastores](features.md#datastores)). Use the same mount on every start.

### Docker Compose

A `docker-compose.yml` is in the root of this repository.

```bash
docker compose up -d
```

### Debian and Ubuntu

```bash
curl -fsSL https://raw.githubusercontent.com/imogenlabs/eightly-backup-server/main/install.sh | sh
```

This downloads the latest `.deb` from [Releases](https://github.com/imogenlabs/eightly-backup-server/releases/latest), installs the binary and the dashboard, creates an unprivileged `eightly-backup` user, and starts the `eightly-backup` service. To do it by hand, download `eightly-backup_<version>_amd64.deb` and run:

```bash
sudo apt install ./eightly-backup_<version>_amd64.deb
```

The service runs hardened (no new privileges, a read-only system, its own data directories). Logs are in the journal: `journalctl -u eightly-backup`.

**A datastore outside `/var/lib/eightly-backup`.** The service runs as the `eightly-backup` user with the system mounted read-only, and only `/var/lib/eightly-backup` and `/etc/eightly-backup` are writable. To use another disk, such as `/mnt/backups`, give the user ownership and open the path to the service:

```bash
sudo chown eightly-backup:eightly-backup /mnt/backups
sudo systemctl edit eightly-backup
```

In the editor add the following, save, then restart:

```ini
[Service]
ReadWritePaths=/mnt/backups
```

```bash
sudo systemctl restart eightly-backup
```

(`ReadWritePaths` in a drop-in adds to the unit's own list.)

The bare `eightly-backup` binary on the releases page is for custom setups. It serves the dashboard from `./web/static`, so the built dashboard must sit next to it. Most people should use the image or the `.deb`.

### First run

Open `https://your-server:8007`. The first visit asks you to create the admin account; there is no default password. Then add a datastore under **Datastore, Add Datastore**.

### HTTPS

On first start the server creates its own self-signed certificate and keeps it. Your browser warns once. Agents do not rely on the browser: they pin the certificate (see [The agent](agent.md#how-the-agent-trusts-the-server)).

- To use your own certificate, upload it under **Configuration, Certificates**.
- If a reverse proxy already terminates HTTPS, set `EBS_TLS=off` and the server will speak plain HTTP only.
- Plain HTTP on the same port keeps working for clients that do not use HTTPS.

### Settings

The server is configured with environment variables. Everything else is in the dashboard.

| Variable | Default | What it does |
|:--|:--|:--|
| `EBS_PORT` | `8007` | The port to listen on |
| `EBS_TLS` | on | Set to `off` when a proxy handles HTTPS |
| `EBS_USERS_PATH` | `/etc/eightly-backup/users.json` | Where the user list is kept |
| `EBS_AUTH_SECRET_PATH` | `/etc/eightly-backup/auth-secret` | A file holding the secret that signs login sessions. It is created if missing |
| `EBS_AUDIT_DB_PATH` | `/var/lib/eightly-backup/audit.db` | The audit log |
| `EBS_REQUIRE_SIGNED_MANIFESTS` | off | Refuse snapshots whose manifest is not signed |

## The agent

The agent is one small program, `ebs-agent`. It has no dependencies.

### Homebrew (macOS and Linux)

```bash
brew install imogenlabs/tap/ebs-agent
```

Homebrew puts `ebs-agent` on your path and handles the macOS Gatekeeper warning for you.

### Download a binary

Get the file for your platform from the [latest release](https://github.com/imogenlabs/eightly-backup-server/releases/latest).

| Platform | File |
|:--|:--|
| Linux, x86-64 | `ebs-agent-linux-amd64` |
| Linux, ARM64 | `ebs-agent-linux-arm64` |
| macOS, Apple Silicon | `ebs-agent-darwin-arm64` |
| macOS, Intel | `ebs-agent-darwin-amd64` |
| Windows | `ebs-agent-windows-amd64.exe` |

On Linux (use `linux-arm64` instead of `linux-amd64` on an ARM64 machine):

```bash
chmod +x ebs-agent-linux-amd64
sudo mv ebs-agent-linux-amd64 /usr/local/bin/ebs-agent
```

On macOS (use `darwin-amd64` instead of `darwin-arm64` on an Intel Mac):

```bash
chmod +x ebs-agent-darwin-arm64
xattr -d com.apple.quarantine ebs-agent-darwin-arm64   # a downloaded file is quarantined
sudo mv ebs-agent-darwin-arm64 /usr/local/bin/ebs-agent
```

Or use Homebrew, which does all of this for you.

On Windows, in PowerShell as an administrator:

```powershell
New-Item -ItemType Directory -Force "C:\Program Files\ebs-agent"
Move-Item .\ebs-agent-windows-amd64.exe "C:\Program Files\ebs-agent\ebs-agent.exe"
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
[Environment]::SetEnvironmentVariable("Path", $machinePath + ";C:\Program Files\ebs-agent", "Machine")
```

Open a new terminal so the path change takes effect. Run the agent from an administrator prompt when you want point-in-time snapshots.

Check the install with `ebs-agent version`. Then continue with [The agent](agent.md).

## Upgrading

**Upgrade the server before the agents.** A newer agent refuses to back up to an older server, because it would store file names the older server cannot restore correctly.

- Docker: `docker pull ghcr.io/imogenlabs/eightly-backup-server:latest`, then recreate the container. The volumes keep your data.
- Debian and Ubuntu: run the install command again. The service restarts.
- Agent: `brew upgrade ebs-agent`, or replace the binary.

To go back, install the earlier version the same way. Pin an image tag (for example `:v0.1.15`) instead of `latest` if you want upgrades to be deliberate.

## Removing

- Docker: `docker rm -f eightly-backup`. Delete the volumes only if you want the backups gone.
- Debian and Ubuntu: `sudo apt remove eightly-backup`. Data in `/var/lib/eightly-backup` stays until you delete it.
- Agent: delete the binary, the token file you wrote with `-out`, and the saved certificate pins in the agent's config folder (`ebs-agent/pins`).

A datastore's key lives beside its data. Keep a copy of the key somewhere else: without it, the backups cannot be read.
