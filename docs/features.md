# Features

## Datastores

A datastore is a folder on a disk where backups live. Create one under **Datastore, Add Datastore** by giving it a name and a backing directory. Before it is created, the dashboard checks where the directory lives and warns about the usual traps: a network share (slow, and less reliable for a chunk store), a spinning disk (restores will be slower) and low free space. A disk array (Eight.ly's own array, any mergerfs pool, or an Unraid array share) is local disks behind one mount: it is named as an array, not as a network share, and nothing stops you putting a datastore there. If one of the array's disks is absent, the backups whose files are on it are out of sight; cleanup notices that and pauses, deleting nothing, until the disk is back (see Retention and prune below).

Each datastore has its own encryption key, created the first time it is used and stored in the datastore folder as `.ebs-key`. Keep a copy somewhere else. Without it, the backups cannot be read.

Datastores belong to the user who created them. Another user cannot see, list or read them, and a datastore that is not theirs looks the same as one that does not exist. Admins grant access under a datastore's **Permissions** tab.

A datastore's page has tabs for **Summary**, **Readiness** (can these backups be restored?), **Content** (every snapshot, with restore and delete), **Prune & GC**, **Sync Jobs**, **Verify Jobs**, **Options** and **Permissions**.

## What can be backed up

- Any **Linux, macOS or Windows** machine, files and Docker volumes, with the [agent](agent.md)
- **Eight.ly OS**: virtual machines (disk images and configuration), containers, Docker volumes and Compose stacks (compose files, environment and port mappings), and NAS configuration (SnapRAID, MergerFS, SMB and NFS shares)

To connect Eight.ly OS, open **Settings, Backup, EBS Server** in Eight.ly OS and enter the server's address. Backup jobs are created from the Eight.ly OS Backup page, and the VM and container backup tabs list both local and server backups.

## Deduplication and compression

Files are cut into variable-size chunks wherever the content says to, not at fixed offsets, so an insertion in the middle of a file does not change every chunk after it. Each chunk is named by the SHA-256 of its contents and stored once, however many snapshots use it. Chunks are compressed with Zstandard before they are encrypted.

## Encryption

Every chunk is encrypted with AES-256-GCM before it is written, with a fresh nonce each time. The key is per datastore. Two separate keys are derived from it, one for chunks and one for signing manifests, so no key does two jobs.

This is encryption at rest on the server. Anyone who can read both the datastore and its key file can read unsealed backups. Guard the key as you would the data. Remote and cloud passwords saved in the server's settings are encrypted too.

For backups to a server you do not fully control, both Eight.ly OS and the stand-alone agent can seal a backup with your password before sending it. On the agent, sealing is opt-in and off by default (`ebs-agent backup -seal`). Without it, the agent sends chunks over TLS and relies on the server's encryption. With sealing on, file contents, file names, folders, each file's size, owners, and permissions are sealed on your machine before anything leaves it. Anyone holding both the datastore and its key file still cannot read a sealed backup without your password or sealing recovery key. The server can still see each backup's total size, when it runs and how long it takes, how many pieces it has and how big each piece is, which pieces repeat across backups made with the same password, the backup's name (`-id`), the account that sent it, and the file counts in a test-restore report. There is a trade-off: the dashboard cannot list a sealed backup's files (use `ebs-agent list`), the server cannot run test restores on it (run `ebs-agent check` on a machine with the password or sealing recovery key), and older agents refuse sealed backups. Losing both the password and the sealing recovery key means nobody can read the backups. See [Sealed backups](agent.md#sealed-backups).

## Retention and prune

A datastore keeps whatever its retention policy says: the last N snapshots, and one per hour, day, week, month and year for as many periods as you choose. The policies add up: a snapshot is kept if any of them keeps it. Open **Prune & GC** to see exactly which snapshots a prune would remove before you run it, then schedule it hourly, daily, weekly or monthly.

Pruning removes snapshots. **Garbage collection** then removes chunks no snapshot uses any more. They are run together as one job. Garbage collection reads the snapshot indexes to see which chunks are in use, so it does not depend on file access times and mount options like `noatime` make no difference. A backup that is still running is never touched: its chunks are protected until it finishes.

The server also cleans up on its own, whether or not you schedule a job: it removes what each machine's own retention has expired, then collects the freed chunks. This runs once a day by default; an administrator can set **Cleanup schedule** on the datastore's **Options** tab to hourly, daily, weekly or monthly. When nothing has been backed up, removed, pulled or changed since the last cleanup, the next one is skipped without reading the datastore, so on a day with no backup the drives of a disk array are left alone. After a backup, the next cleanup reads the index files of every backup once. A skip is never trusted for more than a week: once the last full cleanup is that old, the next scheduled one runs in full whatever has or has not changed. Space from a removed backup comes back at a cleanup that follows it; run garbage collection by hand to get it back sooner. Either one keeps any unused chunk that a backup still uploading might need, so such a chunk may be reclaimed at a later cleanup, once no upload that was running needs it.

Cleanup never deletes on the strength of what it cannot see. The server keeps a list of the backups it has published and not removed. If a backup on that list is no longer there and the server did not remove it, or a backup is missing an index file it names, cleanup **pauses**: no chunk is deleted and nothing more is pruned (retention may already have removed expired backups earlier in the same pass, and the notice says so), an alert is sent once, and the datastore's **Summary** tab names what is missing. This is what happens when one disk of an array is absent: the backups on it are out of sight, and deleting their data from the other disks would ruin them. Bring the disk back and the next scheduled cleanup carries on by itself (or press **Run GC** to carry on at once). If the backups really are gone (you deleted the folder yourself), choose **They are gone, carry on** on the Summary tab; their data is then removed at the next cleanup. One limit: the list starts at the first cleanup after upgrading to this version, so a disk that is already absent on that day cannot be noticed by the list; it is noticed only through backups that are still listed but missing index files. The same holds on the day you return to this version after going back to an older one; and backups the older version pruned while it ran are shown as gone, because it did not take them off the list: choose **They are gone, carry on** for those.

## Verify and repair

A verify reads every chunk of a backup, checks its checksum and its encryption tag, and checks that the backup's signed manifest is intact. If a chunk is damaged and the datastore has a remote that holds a good copy, the chunk is fetched again and put back.

A scheduled verify job does not read everything every time. A backup that passed is not read again until the job's **Re-verify after** has passed since it was last checked (30 days unless you set another, written as a number of days such as `7d`). A backup that arrived since the last run, or that the server itself replaced (a pull, for example, which gives it a new manifest), is read as soon as the next run starts. A file changed behind the server's back, by a failing disk or by hand, is a different matter: nothing tells the server, so it is found when the backup reaches its re-verify age. When nothing has been backed up, removed, pulled or changed since a clean run, and no backup has reached its re-verify age, the next run finishes without opening a single file on the datastore, so on a day with no backup the drives of a disk array are left alone. That shortcut is never trusted for more than a week. Set **Re-verify after** to `0d` to make a job read everything on every run. A removable disk that is seen to leave and come back is read in full by the next verify. One pulled and put back within a minute, between two looks, is not seen to have left, so anything that happened to it meanwhile is found at the backups' re-verify age, not sooner; run **Verify** by hand after handling a disk that way.

The **Verify** button on a datastore's Summary tab always reads every chunk of every backup, and so does a removable disk that has just been plugged back in: a disk that has been away may have been damaged or swapped.

Skipping what has already passed has a cost. A backup that passed is not read again until its re-verify age, so if a chunk goes bad in the meantime, or a chunk or index file goes missing because an array disk failed, you find out at that re-check, not the next day. To catch the most common loss early, a run that skips a backup still looks (without reading it) for each of that backup's index files and reports one that is missing or the wrong size. And any run that finds a missing, corrupt or unrepairable chunk forgets everything it had marked as checked, because chunks are shared between backups, so the next run reads every backup.

What a run has checked is kept in a small file, `.ebs-verified.json`, in the datastore's folder. It is a hint that saves work, never proof: it is ignored when the datastore's key changes, and each entry is tied to the exact contents of the backup's index file. After the server restarts, the first scheduled verify lists the backups and reads each one's index file, and reads the chunks only of backups that are new, changed or due.

## Test restores and the readiness screen

A backup you have never restored is a hope, not a backup. The server answers one question for each datastore: if this server died tonight, could you get everything back?

It uses two kinds of check, and always says which one was done:

- A **storage check** is a verify (above): every piece of a backup is present and unchanged. It proves the pieces are intact, not that they make a backup you can restore.
- A **recovery check** puts the backup back together and compares it with what the backup recorded. Only a recovery check earns the word "verified".

**The server's weekly test restore.** Once a week, for each machine in a datastore, the server runs a recovery check of that machine's newest backup. It uses the same restore code an agent runs, reads every piece, opens it, rebuilds each file and compares it with the backup's record, and reads the list of folders, links and permissions and matches it with the files. It writes nothing to disk while it does this, so it cannot fill the disk or leave anything behind. It runs gently, one backup at a time with its reads limited so backups are not slowed, and it leaves a backup that is still arriving alone. Over 50 GiB it checks a sample of files, always including the largest, and says it was a sample. Each run samples a different spread of files, so over time the checks cover more of the backup. Change how often it runs, or turn it off, with **Test restore** on the datastore's **Options** tab. An admin can also start one at once with **Test restore now** on the **Readiness** tab, for example after a datastore's first backup.

What it does not prove: the server applies no permissions, because it runs without root and restores nothing to disk. Its result therefore reads "contents rebuilt and matched; folder and permission list read and matched", never "permissions restored". To prove that a restore puts permissions back on, run a recovery check on a machine of your own with the agent:

```
ebs-agent check -server your-server -port 8007 -datastore main -keyfile recovery-key.txt
```

It restores the newest backup into a scratch folder, compares everything, removes the folder and reports the result to the server, which shows it as "reported by <machine>". Schedule it with cron, launchd or Task Scheduler, the same way as backups (see [Test a restore](agent.md#test-a-restore-ebs-agent-check)). It refuses to start when the disk has too little room for the backup. Give it the recovery key with `-keyfile`: with the key it also proves that the backup's record was not changed on the server, and only then does a passing check make the machine ready.

**The readiness screen.** Each datastore's **Readiness** tab gives one answer at the top, such as "Yes: every machine's backups came back in a test in the last 8 days", or the first thing that is wrong. A machine counts as ready only when a recovery check passed recently enough and every backup it made since then passed its storage check. Recently enough follows the datastore's **Test restore** setting: the time between runs plus a day, and never less than 7 days, so a weekly check allows 8 days and a monthly one 31. A failed recovery check of a backup keeps the machine not ready until a full check of that backup passes, or a newer backup passes; a sampled pass of that backup, or a pass on an older one, does not clear it. Sealed backups show their storage check, and their row notes that a test restore of a sealed backup runs on the machine that holds its password. Run `ebs-agent check` there with the sealing password or sealing recovery key to record a recovery check and mark the machine ready; the report carries counts only and never names a file. Below the answer there is a row for each machine: its newest backup and size, the time and result of each kind of check, who ran the recovery check, whether it was the whole backup or a sample, the paths of anything that failed, and an estimate of how long reading everything back would take, based on the speed of the server's last test restore. A real restore also writes the files, so it takes longer.

**Your recovery key.** The same tab lets you confirm that the recovery key you saved is the right one. Paste it or pick the file: your browser proves it holds the key without ever sending it, and the screen shows "recovery key confirmed" with the date.

When the server's own test restore fails or leaves something out, it sends the same kind of alert as a missed backup (see Alerts). A failure reported by `ebs-agent check` shows on the Readiness tab and makes the command exit with 1, so a script that runs it can alert too.

The results are kept in a small file, `.ebs-checks.json`, in the datastore's folder: the newest 10 for each backup, plus the newest failed test restore and the newest failed storage check that no later check has cleared, so a failure is never forgotten while it still stands, and the newest test restore that counts, so a run of "could not check" results never pushes it out. A result reported by an agent is that agent's word; the server checks that it names a real backup and the machine the agent belongs to, but cannot see the agent's work. A pass counts toward "ready" only when the agent proves it ran with the key: with a code made from the datastore's recovery key for unsealed backups, or a signature made with the backup's sealing key for sealed ones.

## Immutable cloud copies

Under **Configuration, Cloud Targets**, add an S3-compatible bucket: Amazon S3, Backblaze B2, Cloudflare R2, or your own gateway. Enter the endpoint, bucket, region, access key and secret, and an optional prefix.

Set **Object Lock (days)** to make everything pushed there read-only for that long. The server writes objects in Compliance mode, so nobody, including the account that owns the bucket, can change or delete them until the date passes. Create the bucket with Object Lock turned on; it cannot be added afterwards.

A cloud job pushes a datastore to the target on a schedule. Chunks that are already there are not sent again. Chunks are already encrypted when they are sent.

If you lose the server, you can restore a new one from the cloud copy with a saved recovery key. See [Restore from the cloud](restore-from-cloud.md).

## Sync between servers

Under **Configuration, Remotes**, add another Eight.ly Backup Server. A **sync job** on a datastore pulls snapshots from it, and a push job sends them to it, on an hourly, daily, weekly or monthly schedule. Data moves as stored chunks, so an encrypted datastore replicates without being decrypted on the way. A bandwidth limit can be set per job, and the connection's certificate is pinned the first time.

## Jobs and progress

Verify, prune and sync jobs run on a schedule you choose from hourly, daily, weekly or monthly, or by hand with **Run now**. A job's next run is counted from when the last one finished. Long operations show progress and the time remaining, and a job that fails on any snapshot is shown as failed.

A datastore on a removable disk can run its jobs automatically when the disk is plugged back in.

## Alerts

Under **Configuration, Notifications**, add a webhook, Gotify or email target. The server alerts when a sync or cloud job fails, when a test restore fails or leaves something out, and when a machine has not backed up for 24 hours: because the server receives backups rather than starting them, a missed backup is a group that stopped growing. Each alert is sent once and not repeated until the machine recovers.

## Traffic control

**Configuration, Traffic Control** limits bandwidth, so a backup does not use the whole connection.

## Users and tokens

**Configuration, Access Control** manages users, API tokens and permissions. There are two roles. Admins configure the server and see everything. Users see the datastores they own or have been given. A token can never do more than the user who owns it.

## The dashboard

A React and TypeScript web app served by the server itself, with 14 colour themes (Obsidian by default), loading skeletons on every page, a welcome page and a first-run setup screen. It is built with shadcn components and Tailwind CSS. A datastore's key figures, deduplication ratio and storage use are on its Summary tab and the main Dashboard.

## Administration

**Administration** has a web shell, for admins only, and a storage page showing disks, directories and ZFS pools. The **Notes** page keeps free text for the whole server.

## Security events

Denied requests, forged or revoked sessions, probes and attempts to read another user's datastore are written to the system log as `[SECURITY]` events. A decoy datastore named `__canary__` raises a high-severity event if anyone touches it. An audit log records administrative actions in a hash chain, so editing or deleting history is detectable; see [Audit log](audit-store.md). The [incident runbook](INCIDENT-RESPONSE.md) says what to do when one fires.
