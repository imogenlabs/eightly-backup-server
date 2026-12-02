# The agent

`ebs-agent` runs on the machine you want to back up. It cuts files into chunks, asks the server which chunks it is missing, sends only those, and later brings files back. It works on Linux, macOS and Windows. [Install it](installation.md#the-agent) first.

Three commands do the work:

| Command | What it does |
|:--|:--|
| `ebs-agent enroll` | Trades a one-time enrollment token for a long-lived token for this machine |
| `ebs-agent backup` | Backs up files and Docker volumes |
| `ebs-agent restore` | Brings a backup back |
| `ebs-agent version` | Prints the version |

## Connect a machine

The server needs a datastore to receive backups. Create one first under **Datastore, Add Datastore**.

1. In the dashboard open **Security, Agents** and choose **Add agent**.
2. Give the machine a name and choose **Create token**. The server shows one command.
3. Run that command on the machine, as the user that will run the backups (usually root; the token file and the saved certificate are both per user). It looks like this:

```bash
ebs-agent enroll -server your-server -port 8007 -fingerprint SERVER_FINGERPRINT \
  -token ENROLLMENT_TOKEN -out /etc/ebs-agent.token
```

The enrollment token works once and expires after an hour. The command writes a long-lived token for this machine to the file named by `-out`, readable only by its owner. Keep it private: anyone holding it can back up to and restore from your datastores.

An enrolled agent acts as an ordinary (non-admin) user on behalf of the admin who created its token. Delete an enrollment token from the same page to withdraw it.

If a reverse proxy sits in front of the server, the dashboard shows the proxy's address and port instead. A machine on the same network can still connect straight to the server on port 8007 with `-fingerprint`.

## Back up

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent backup -server your-server -port 8007 \
  -datastore main -id "$(hostname)" /etc /home
```

Every run is a new snapshot, but only chunks the server does not already hold are sent. A second run of unchanged data sends almost nothing.

A snapshot holds only the paths named in that run. Back up all of a machine's folders in one command, or give each separate job its own `-id`: runs that share an `-id` share one list, a restore brings back the newest run, and retention counts every run in the list together, so a frequent job could push out the only copies of a folder backed up by another.

Put flags before the paths. Flags written after the paths also work, and `--` ends the flags if a path starts with a dash.

| Flag | Meaning |
|:--|:--|
| `-server` | Server host name or address. Required |
| `-port` | Server port. The default is 443, which suits a reverse proxy. Use `8007` to connect straight to the server |
| `-token` | The machine's token. Prefer the `EBS_AGENT_TOKEN` environment variable: a token on the command line shows up in the process list and shell history. Only `enroll` takes the one-time enrollment token as `-token` |
| `-datastore` | The datastore to write to. Required |
| `-id` | The name of this machine's backup group. The default is the host name. Use the same `-id` for the same set of sources every time, and a different `-id` for each source you back up in a separate run. An `-id` is not tied to a machine: two machines that use the same one in a datastore share a group, so keep the machine's name in it, as the examples below do |
| `-fingerprint` | The server certificate's SHA-256 fingerprint. See below |
| `-volume` | A Docker volume to back up. Repeat it for more than one |
| `-pre`, `-post` | Commands to run before and after the backup, separated by commas |
| `-snapshot` | Windows only: take a point-in-time snapshot first |

### Docker volumes

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent backup -server your-server -port 8007 \
  -datastore main -id "$(hostname)-volumes" -volume myapp_db -volume myapp_uploads
```

The agent runs on the Docker host and needs `docker` on its path and permission to use it: root, or a member of the `docker` group. As root it reads each volume's folder directly. Otherwise it reads the volume through Docker, with a stopped helper container that mounts it read-only (using an image a container already has for that volume, or busybox), and streams the files straight into the backup, so no extra disk space is needed. Volumes come back under `volume/<name>/`.

### Application-consistent backups

Run a dump before the backup and clean up after it:

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent backup -server your-server -port 8007 \
  -datastore main -id "$(hostname)-mydb" -pre "pg_dump mydb -f /var/backups/mydb.sql" /var/backups
```

Hooks are run by the local shell with the permissions of the agent. They come only from the command line you type, never from the server. If a `-pre` hook fails, nothing is backed up.

### Windows snapshots

On Windows, `-snapshot` takes a Volume Shadow Copy snapshot first, so open and changing files are read consistently. It is off unless you ask for it, and it needs an administrator prompt.

```powershell
$env:EBS_AGENT_TOKEN = Get-Content C:\ProgramData\ebs-agent\token
ebs-agent.exe backup -server your-server -port 8007 -datastore main -snapshot C:\Users
```

On Windows, enroll with `-out C:\ProgramData\ebs-agent\token` (create that folder first). The examples here read the token from that file.

On Linux and macOS `-snapshot` is refused. Use `-pre` and `-post` hooks there.

### What is and is not backed up

The agent backs up the contents of regular files. Symbolic links, sockets and device files are skipped, and file permissions, owners and timestamps are not stored. Restored files are written with default permissions. A run that skips anything says how many it skipped. A restore that fails part-way leaves no half-written new file behind; a file that already existed is written over in place, as before.

## Restore

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent restore -server your-server -port 8007 \
  -datastore main -id "$(hostname)" -dest /restore
```

This brings back the latest snapshot. Add `-ts` with a snapshot time to pick an older one; the times are listed in the dashboard under the datastore's **Content** tab.

Files come back under the name of the folder they were backed up from. Backing up `/etc` and `/home/me/data` restores to `/restore/etc/...` and `/restore/data/...`, with every file name exactly as it was. If two sources share a folder name and both hold a file at the same path, the backup is refused before anything is sent. If you back up sources in separate runs, give each its own `-id` and restore each `-id` on its own: a restore without `-ts` returns only the newest snapshot of one `-id`, so separate runs under one `-id` would leave the earlier source out of the default restore.

To restore on another machine, use the original machine's `-id`.

The restore never writes outside the folder you gave with `-dest`, even if a backup were tampered with. To also check the snapshot's signature on the machine, pass `-keyfile` with a copy of the datastore's master key (the file `.ebs-key` in the datastore folder).

## How the agent trusts the server

The agent always connects over HTTPS and checks the server's certificate against a fingerprint it remembers.

- If you pass `-fingerprint`, the certificate must match it. The dashboard shows the right value in the command it gives you, and the server writes it to its log at start.
- If you do not, the agent trusts the certificate it sees the first time and remembers it.
- The fingerprint is saved per server and port in the agent's configuration folder under `ebs-agent/pins` (set `EBS_AGENT_CONFIG_DIR` to move it). A later connection to a different certificate is refused.

If the server's certificate changes on purpose, check the new fingerprint under **Security, Agents**, then delete the saved pin file named in the error.

Because the pin is kept per user, run enrolling, backing up and restoring as the same user.

## Environment

| Variable | Meaning |
|:--|:--|
| `EBS_AGENT_TOKEN` | The machine's token. Used when `-token` is not given |
| `EBS_AGENT_CONFIG_DIR` | Where the agent keeps saved certificate pins |

Schedule backups with whatever you already use, such as cron, a systemd timer or Windows Task Scheduler. The server watches for machines that stop backing up and can send an alert.
