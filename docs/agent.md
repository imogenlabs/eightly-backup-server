# The agent

`ebs-agent` runs on the machine you want to back up. It cuts files into chunks, asks the server which chunks it is missing, sends only those, and later brings files back. It works on Linux, macOS and Windows. [Install it](installation.md#the-agent) first.

These commands do the work:

| Command | What it does |
|:--|:--|
| `ebs-agent enroll` | Trades a one-time enrollment token for a long-lived token for this machine |
| `ebs-agent seal-setup` | Sets up client-side sealing on this machine and writes a proven sealing recovery key |
| `ebs-agent backup` | Backs up files and Docker volumes |
| `ebs-agent list` | Lists the files inside a sealed backup |
| `ebs-agent restore` | Brings a backup back |
| `ebs-agent check` | Runs a real test restore into a temporary folder, verifies every file, and reports the result to the server |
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
| `-strict` | Restore only: treat anything left off as a failure (exit 1). The restore still finishes, so you see everything it could not put back |
| `-json` | Restore and list: on restore, print one result as JSON on standard output (what came back, what was left off and where, the agent's version and which backup; messages go to standard error); on list, print a JSON array of files |

### Docker volumes

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent backup -server your-server -port 8007 \
  -datastore main -id "$(hostname)-volumes" -volume myapp_db -volume myapp_uploads
```

The agent runs on the Docker host and needs `docker` on its path and permission to use it: root, or a member of the `docker` group. As root it reads each volume's folder directly when it can (if the folder cannot be found or read, it reads through Docker instead and says so). Otherwise it reads the volume through Docker, with a stopped helper container that mounts it read-only (using an image a container already has for that volume, or busybox), and streams the files straight into the backup, so no extra disk space is needed. Volumes come back under `volume/<name>/`.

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

A backup keeps each file's contents and, beside them, the folder tree as it was: every folder (empty ones too), every symbolic link and its target, and each item's permissions (setuid, setgid and sticky included), owner, modification time and extended attributes, which on Linux include POSIX access lists (ACLs). On macOS it also keeps each file's and folder's access list (the entries `ls -le` shows), exactly as the system writes it; a symbolic link's own list is not kept.

It does not keep:

- sockets and device files (skipped, and counted in the run's output);
- symbolic links on Windows (skipped, and counted in the run's output);
- extended attributes and access lists of a Docker volume read through Docker (always without root, and as root when the volume's folder cannot be read directly), because Docker does not pass them on. Run the agent as root so it can read the volume directly, and check the backup's output for "read through Docker", which means they were not kept.

A file with several names (hard links) is kept with all its names: the backup notes which names are one file, and a restore brings them back as one file with several names, so it takes the space of one file. Each name is still stored with its own contents, so an agent from before this change restores every name as a separate file, with the right contents. If a file changed while the backup read its names, those names are kept as separate files. This works on Linux, macOS and Windows (NTFS); on a volume that gives no stable file number, names are kept as separate files.

### Windows files and folders

On Windows a backup also keeps, for each file and folder, its owner, group and access list, its attributes (read-only, hidden, system, archive, not content indexed) and its creation time. The audit list is not kept. A file or folder the account may not read the permissions of is still backed up; the agent counts those and says how many in the run's output.

A restore puts attributes and creation times back always (unless `-ignore-permissions`). It puts back owners and access lists only when all of these hold: the backup was checked with `-keyfile`, the restore runs at an administrator prompt, the backup was made on Windows, it was made on this same computer, and neither `-ignore-ownership` nor `-ignore-acls` is given. A backup restored on another computer, or without the key or administrator rights, leaves owners and access lists off and says so; a new file or folder then gets the access of the folder it is restored into, so you can always read what you restored. With `-overwrite`, a file that already exists in that case is written in place and keeps its own owner and access list; only its attributes and creation time come back. Accounts are not mapped from one computer to another.

A folder the restore makes gets its details back; a folder that is already in the destination keeps its own, even with `-overwrite`. A file or folder whose saved access list will go back is created readable by the restoring account only until it gets that list, so nothing is more open than the original while the restore runs.

When owners and access lists would go back, a destination that cannot keep access lists (a FAT or exFAT drive, a share without them) is refused before anything from the backup is written. Restore onto an NTFS drive, or pass `-ignore-acls` to restore without the saved owners and access lists.

On Linux and macOS these Windows details are ignored: contents, folders and times come back.

A link inside a backed-up folder is stored as a link, never followed. A backup made by an agent before v0.2.0 holds file contents only and restores with default permissions.

## Restore

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent restore -server your-server -port 8007 \
  -datastore main -id "$(hostname)" -keyfile recovery-key.txt -dest /restore
```

This brings back the latest snapshot. Add `-ts` with a snapshot time to pick an older one; the times are listed in the dashboard under the datastore's **Content** tab.

Files come back under the name of the folder they were backed up from. Backing up `/etc` and `/home/me/data` restores to `/restore/etc/...` and `/restore/data/...`, with every file name exactly as it was. If two sources share a folder name and both hold a file at the same path, the backup is refused before anything is sent. If you back up sources in separate runs, give each its own `-id` and restore each `-id` on its own: a restore without `-ts` returns only the newest snapshot of one `-id`, so separate runs under one `-id` would leave the earlier source out of the default restore.

To restore on another machine, use the original machine's `-id`.

### Did everything come back?

The last line of a restore, and its exit code, say whether everything came back:

| Exit code | Last line starts with | Meaning |
|:--|:--|:--|
| 0 | `OK:` | Everything came back as the backup kept it. |
| 3 | `PARTIAL:` | Every file came back, but something was left off, and the line counts it by kind: owners, permissions, access lists, Windows owners and access lists, Windows attributes and creation times, extended attributes, hard links restored as separate files, symbolic links skipped, or read-only not put back. The messages before it say why (no `-keyfile`, not root or administrator, another computer, an `-ignore-*` option, or a drive that cannot hold them). |
| 1 | `restore failed:` or `FAILED (-strict):` | The restore failed, or `-strict` was given and something was left off. |
| 2 | (usage) | The command line could not be used. Every agent command uses 2 for this. |

An owner counts as left off only when the item really ended up with another one: restoring your own files without root leaves nothing off. Restoring a backup from another kind of system counts what that system kept and this one cannot hold (a Windows backup restored on a Mac leaves its Windows owners, access lists and attributes off). With `-strict`, a restore that leaves something off still finishes and then exits 1, so a recovery drill sees every omission in one run. With `-json`, standard output holds a single JSON object: `outcome` (`complete`, `partial` or `failed`), `exit_code`, `left_off` (a count for each kind), `left_off_paths` (up to 100 paths for each kind; the count is always exact), `agent_version` and `backup` (server, datastore, id and time).

### Pass the recovery key

`-keyfile` takes the datastore's recovery key: download it from the datastore's **Summary** page (**Download recovery key**) and keep a copy away from the server. With it, the agent checks the backup's signature before it writes anything, and is allowed to put back everything the backup kept. A recovery key proves the backup came from your datastore, not who made it: everyone who can write backups to that datastore (every agent token for it) can put files there. Restore as root with the key only from datastores whose writers you trust; `-ignore-ownership` leaves owners, setuid and setgid bits, access lists and file capabilities off.

What it can actually put back still depends on where you restore: owners, setuid bits, file capabilities and access lists need root (access lists name people by number, so they come back only with their owners, and `-ignore-ownership` leaves them off too); access lists and extended attributes come back only on the same kind of system they were backed up on (a Linux backup restored on a Mac, or a macOS backup restored on Linux, leaves them off); and the `-ignore-*` options leave out what they name.

A macOS access list names people by an id the system keeps with the account, so a list naming an account this Mac does not have (a restore onto a new Mac) is put back as it was: that entry matches nobody until the account exists. Only a saved list the Mac cannot read back at all is left off, for that item alone: the restore carries on and names every such item by path, and they are more open than they were. If the system library the agent loads at run time is not available, a backup counts the lists as not read and carries on, while a restore that has to set or clear a list stops with an error that names `-ignore-acls`, which then restores without lists. An item that had no access list comes back with none, even in a folder whose list would be inherited. A macOS agent loads the system's own library at run time to read and write these lists; if it cannot, the lists are counted as not read.

Without it, the agent cannot prove the backup is genuine, so it leaves off what a tampered backup could use to take over the machine: owners, setuid and setgid bits, access lists and system attributes. Files, folders, links, ordinary permissions and times still come back, and the agent says what it left off. Without the key, the group permissions a file comes back with apply to its actual group, which may not be the original one: a new file belongs to the user running the restore and to that user's group, or to the folder's group (on macOS, or in a folder with the setgid bit), and a file written over in place with `-overwrite` keeps the owner and group it already had. A file whose access list is left off gets no more group access than the list gave its own group. Restore without the key into a folder only you can open, then check what came back.

### Nothing is written over unless you ask

A restore never writes over anything already in `-dest`. Before it writes, it checks every path; if any file or link is already there, it stops, names the first few, and writes nothing. Restore into an empty folder, or pass `-overwrite` to replace them. Folders that already exist are used as they are, and keep their own permissions.

With `-overwrite`, each file is downloaded in full first and then put in place in one step, so a restore that stops part-way leaves the old file whole. The exception is a file the backup kept no permissions for (a backup made before v0.2.0, a Windows backup made before the agent kept Windows file details, a Windows file whose saved owner and access list are not put back (no `-keyfile`, not an administrator prompt, a backup from another computer, `-ignore-ownership` or `-ignore-acls`), or `-ignore-permissions`): it is written into the existing file, as restores always did, so it keeps its own permissions and access list, and a restore that stops part-way can leave it partly written. A folder is never replaced by a file or link, even with `-overwrite`: the restore stops first. Only what was there when the restore started is replaced: the agent records every name before it downloads any file, so something that appears at a name later (while that file or an earlier one downloads) is left as it is, except in the instant between the final check and the replacement, which no file system call can close.

Without `-overwrite`, a restore adds each file in a way that never replaces anything: with a hard link, or on a drive without hard links (FAT and exFAT drives, some network shares) with a rename that the file system refuses if the name is taken. A file system that offers neither (FAT and exFAT on macOS) is refused; restore into an empty folder there with `-overwrite`. With `-overwrite`, a name that was empty when the restore started is filled the same way, so a file that appears there meanwhile is left as it is; on a file system with neither, the name is checked just before the rename.

Names that were hard links in the backup are linked to the first name the restore wrote, never to a file that was already in `-dest`. With `-overwrite`, such a name that already exists in `-dest` as a separate file is replaced by a link to the first name, so it takes the first name's owner and access list, not its own, even when owners and access lists are not restored (`-ignore-acls`, no key). If the folder cannot hold the link (a file system without hard links, or the two names land on different file systems), each such name is restored as a separate file and the agent says how many. With `-overwrite`, names already linked to the first name are left as they are, and others are replaced by a link in one step. A folder restored with links cannot later be restored in place, with `-ignore-permissions`, from a backup that holds those names as separate files that are not marked as links: the restore stops rather than write through the shared file. Restore into a new folder, or remove those names first.

A restore never writes or changes anything outside `-dest`, even if a backup were tampered with or a link inside `-dest` points elsewhere.

| Option | What it does |
|--------|--------------|
| `-overwrite` | Replace files and links already in `-dest` |
| `-ignore-acls` | Do not put back access lists |
| `-ignore-xattrs` | Do not put back extended attributes |
| `-ignore-ownership` | Do not put back owners |
| `-ignore-permissions` | Do not put back permissions |

If the access list of a file cannot be set (a file system without them, such as some network shares), the restore stops at that file and names `-ignore-acls`.

## Test a restore (`ebs-agent check`)

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent check -server your-server -port 8007 \
  -datastore main -id "$(hostname)" -keyfile recovery-key.txt
```

`ebs-agent check` tests that your backup really restores on this machine:

1. It sizes the backup from its verified file indexes and refuses to start if the scratch disk has less free space than the backup size plus 10%, plus 4 KiB for each file and folder.
2. It runs a real restore into a fresh temporary folder (under the system temp directory, or inside `-scratch`), applying permissions and metadata just as `ebs-agent restore` does.
3. It hashes every restored file on disk against the backup's record and confirms every file, folder, and link in the metadata list exists with the recorded type.
4. It removes the scratch folder afterwards, including after a partial failure, unless you pass `-keep`. It removes the folder before it reports the result. If the folder cannot be removed, the check fails and names the folder so you can delete it.
5. It sends a recovery check report to the server so the dashboard shows the backup as verified by a real restore.

`-pre` and `-post` hooks are not part of `check`.

### Flags

`ebs-agent check` takes the same connection and metadata flags as `restore` (`-server`, `-port`, `-token`, `-fingerprint`, `-datastore`, `-id`, `-keyfile`, `-ignore-acls`, `-ignore-xattrs`, `-ignore-ownership`, `-ignore-permissions`), plus:

| Flag | Meaning |
|:--|:--|
| `-time` | Snapshot timestamp to check. Defaults to the newest backup for `-id` |
| `-scratch` | Folder to create the temporary restore folder inside. Defaults to the system temp directory |
| `-keep` | Keep the temporary restore folder after the check finishes so you can inspect it |

### Exit codes

`ebs-agent check` uses the same exit codes as `restore`:

| Exit code | Last line starts with | Meaning |
|:--|:--|:--|
| 0 | `OK:` | Every file came back, matched the backup's record, and the server recorded the check. |
| 3 | `PARTIAL:` | Every file came back and matched, but some permissions or details were left off, or the report could not be sent to the server. |
| 1 | `FAILED:` or `check failed:` | The check failed (for example a missing or damaged piece, a file mismatch, not enough free space on the scratch disk, or a scratch folder that could not be removed). |
| 2 | (usage) | The command line could not be used. |

### Scheduling regular recovery checks

Run `ebs-agent check` on a schedule (for example once a week) from the machine that owns the backup.

**Linux (cron)** — add a weekly entry to root's crontab (`crontab -e`):

```cron
0 4 * * 0 EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" /usr/local/bin/ebs-agent check -server your-server -port 8007 -datastore main -id "$(hostname)" -keyfile /etc/ebs-recovery.key >> /var/log/ebs-check.log 2>&1
```

**macOS (launchd)** — save a plist at `/Library/LaunchDaemons/com.eightly.ebs-check.plist` and load it with `sudo launchctl load -w /Library/LaunchDaemons/com.eightly.ebs-check.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.eightly.ebs-check</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" /usr/local/bin/ebs-agent check -server your-server -port 8007 -datastore main -id "$(hostname)" -keyfile /etc/ebs-recovery.key</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Weekday</key>
    <integer>0</integer>
    <key>Hour</key>
    <integer>4</integer>
    <key>Minute</key>
    <integer>0</integer>
  </dict>
  <key>StandardOutPath</key>
  <string>/var/log/ebs-check.log</string>
  <key>StandardErrorPath</key>
  <string>/var/log/ebs-check.log</string>
</dict>
</plist>
```

**Windows (Task Scheduler)** — create a weekly PowerShell script `C:\ProgramData\ebs-agent\check.ps1`:

```powershell
$env:EBS_AGENT_TOKEN = (Get-Content C:\ProgramData\ebs-agent\token -Raw).Trim()
& "C:\Program Files\ebs-agent\ebs-agent.exe" check -server your-server -port 8007 -datastore main -keyfile C:\ProgramData\ebs-agent\recovery.key
```

Then register a weekly scheduled task from an elevated PowerShell prompt:

```powershell
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\ebs-agent\check.ps1"
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 4am
Register-ScheduledTask -TaskName "EightlyBackupCheck" -Action $action -Trigger $trigger -User "SYSTEM" -RunLevel Highest
```

## Sealed backups

Sealing is opt-in and off by default. Turn it on when you back up to a server you do not fully control.

**What sealing protects.** Before anything leaves your machine, the agent seals your file contents, file names, folders, the size of each file, owners, and permissions with a key made from your password. The server stores and checks sealed pieces without being able to read them.

**What the server can still see.** The server still sees the total size of each backup, when it runs and how long it takes, how many pieces it has and how big each piece is, which pieces repeat between backups made with the same password, the backup's name (`-id`), the account that sent it, and the file counts in a test-restore report.

**What it costs.**

- The dashboard cannot list a sealed backup's files. Use `ebs-agent list` on a machine that holds the password or sealing recovery key.
- The server cannot run test restores on a sealed backup. Run `ebs-agent check` on a machine that holds the password or sealing recovery key.
- Agents older than this release refuse sealed backups and write nothing.
- If you lose both your password and your sealing recovery key, nobody can read the backups.
- The server holds what it needs to test password guesses offline, so use a long password that is used nowhere else (a passphrase of several random words); the 12-character minimum is a floor, not a goal.
- A sealed backup holds at most 1,000,000 entries and about 1 TB of data. Split larger sources into separate runs with their own `-id`.

### Set up sealing

Run `seal-setup` once on the machine before your first sealed backup:

```bash
ebs-agent seal-setup -recovery-key-out /root/seal-recovery-key.txt
```

1. The agent asks for a password twice (at least 12 characters). To read the password without a prompt, pass `-seal-password-file` or set `EBS_SEAL_PASSWORD`.
2. It writes a sealing recovery key to the path in `-recovery-key-out` as a new file readable only by its owner. The path must not already exist.
3. It reads that file back and proves the recovery key can open data sealed with your password.
4. Only after that proof passes does it save the machine's sealing settings (`seal.json` in the agent configuration folder, or `-seal-config`). That file holds the key setup and a local fingerprint so the agent can catch a mistyped password. It never stores the password or key.

`ebs-agent backup -seal` refuses to start until this proven setup is in place, so you cannot make a sealed backup without a working recovery key.

Move or copy the recovery key file somewhere safe: not on the backup server, and not only on this machine. A password manager, an offline drive, or a printed copy in a safe all work. Keep it private: anyone with the recovery key and your backups can read them.

To set up a new password on the machine later, run `seal-setup` again with `-replace` and a new `-recovery-key-out` path. Older sealed backups still need the old password or old recovery key.

### Back up sealed

Add `-seal` to `ebs-agent backup`, and supply the password with `-seal-password-file` or `EBS_SEAL_PASSWORD`:

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent backup -server your-server -port 8007 \
  -datastore main -id "$(hostname)" -seal -seal-password-file /etc/ebs-seal.password /etc /home
```

`-seal-password-file` reads the first line of the file and trims only a trailing newline. `backup -seal` uses your password (not `-seal-recovery-key`) and checks it against the local fingerprint before running hooks or contacting the server, so a mistyped password stops right away.

For a scheduled run, keep the password out of the command line and process list. Put the password on the first line of a file readable only by the backup user (`chmod 600 /etc/ebs-seal.password`), then point cron at that file:

```cron
0 2 * * * EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" /usr/local/bin/ebs-agent backup -server your-server -port 8007 -datastore main -id "$(hostname)" -seal -seal-password-file /etc/ebs-seal.password /etc /home >> /var/log/ebs-backup.log 2>&1
```

If your scheduler injects secrets as environment variables, you can set `EBS_SEAL_PASSWORD` instead of `-seal-password-file`.

### List and restore

List the files inside a sealed backup with `ebs-agent list`:

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent list -server your-server -port 8007 \
  -datastore main -id "$(hostname)" -seal-password-file /etc/ebs-seal.password
```

It prints each path and its size in bytes separated by a tab, one file per line; a newline, carriage return, tab, or backslash inside a path is escaped as `\n`, `\r`, `\t`, or `\\` (ordinary paths print unchanged). Pass `-ts` for an older snapshot, `-json` for a JSON array (paths that are not valid UTF-8 appear as base64 in `path_b` beside an empty `path`), or `-seal-recovery-key` instead of `-seal-password-file`.

Restore a sealed backup with your password:

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent restore -server your-server -port 8007 \
  -datastore main -id "$(hostname)" -seal-password-file /etc/ebs-seal.password -dest /restore
```

Or restore without the password using the sealing recovery key:

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent restore -server your-server -port 8007 \
  -datastore main -id "$(hostname)" -seal-recovery-key /path/to/seal-recovery-key.txt -dest /restore
```

To restore only specific files or folders from a sealed backup, repeat `-path` with paths from `ebs-agent list`:

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent restore -server your-server -port 8007 \
  -datastore main -id "$(hostname)" -seal-password-file /etc/ebs-seal.password \
  -path etc/hosts -path home/me/docs -dest /restore
```

If you give the wrong password or the wrong recovery key, the agent refuses before writing anything to `-dest` and exits 1.

Your sealing password or sealing recovery key authenticates the backup on its own, so owners, permissions, and access lists can come back without the datastore's `-keyfile`. The sealing recovery key is separate from the datastore's recovery key and cannot be used as one. Whenever you pass `-seal-password-file`, `-seal-recovery-key`, or `EBS_SEAL_PASSWORD`, `list`, `restore`, and `check` accept sealed backups only and refuse an unsealed backup.

### Test a sealed restore

Run `ebs-agent check` on a machine that holds the sealing password or sealing recovery key:

```bash
EBS_AGENT_TOKEN="$(cat /etc/ebs-agent.token)" ebs-agent check -server your-server -port 8007 \
  -datastore main -id "$(hostname)" -seal-password-file /etc/ebs-seal.password
```

You can also use `EBS_SEAL_PASSWORD` or `-seal-recovery-key`, along with `-time`, `-scratch`, and `-keep`. The agent restores into a temporary folder, checks every file's contents and every folder and link, removes the temporary folder (unless `-keep`), and sends a signed recovery check report to the server. That report includes counts only and never names a file.

The server's own storage check confirms only that the sealed pieces are present and unchanged. The server marks a sealed backup as recovery-verified only after `ebs-agent check` passes and reports back, never on its own storage check. A recovery check of a sealed backup proves that whoever holds the sealing key restored it; it does not prove the machine that made the backup was trustworthy.

### Sealing flags

| Flag | Meaning |
|:--|:--|
| `-seal` | `backup`: seal files, names, and metadata on this machine before sending them |
| `-seal-password-file` | File whose first line holds the sealing password (or set `EBS_SEAL_PASSWORD`) |
| `-seal-recovery-key` | Sealing recovery key file (for `list`, `restore`, or `check` without the password) |
| `-seal-config` | Path to the sealing settings file (default: `seal.json` in the agent configuration folder) |
| `-recovery-key-out` | `seal-setup`: path to write the new sealing recovery key file (required; must not exist) |
| `-replace` | `seal-setup`: replace existing sealing settings on this machine |
| `-path` | `restore`: restore only this file or folder from a sealed backup (repeatable) |

### Sealed refusals and exit codes

The exit codes keep the same meanings as [Did everything come back?](#did-everything-come-back) and [Exit codes](#exit-codes): `0` complete, `3` partial, `1` failed, and `2` when the command line or setup could not be used.

These sealed refusals exit `2` before the backup starts, without sending or writing data:

- `seal-setup`: missing or already-existing `-recovery-key-out`, `-recovery-key-out` pointing to the same file as `-seal-config` (or the default `seal.json`), sealing already set up without `-replace`, a password under 12 characters, mismatched passwords at the prompt, or a missing or empty password file or `EBS_SEAL_PASSWORD`.
- `backup -seal`: sealing not set up on this machine (or invalid or unproven settings), no password provided, a password that does not match this machine's sealing setup, or walked paths that exceed 1,000,000 entries or the size one sealed backup can hold (about 1 TB).
- `list`, `restore`, and `check`: opening a sealed backup without `-seal-password-file`, `-seal-recovery-key`, or `EBS_SEAL_PASSWORD`.

Limits reached while streaming (for example, a Docker volume streamed through Docker that crosses 1,000,000 entries or the size limit, or a source that grows past the piece limit while being read) stop the backup, cancel the upload session, and exit `2`; some pieces may already have been sent, and nothing is published.

A wrong password or wrong recovery key on `list`, `restore`, or `check` refuses before writing anything and exits `1`.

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
| `EBS_SEAL_PASSWORD` | The sealing password. Used when `-seal-password-file` is not given |
| `EBS_AGENT_CONFIG_DIR` | Where the agent keeps saved certificate pins and, by default, the `seal.json` sealing settings file |

Schedule backups with whatever you already use, such as cron, a systemd timer or Windows Task Scheduler. The server watches for machines that stop backing up and can send an alert.
