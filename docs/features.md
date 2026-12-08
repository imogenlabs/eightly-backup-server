# Features

## Datastores

A datastore is a folder on a disk where backups live. Create one under **Datastore, Add Datastore** by giving it a name and a backing directory. Before it is created, the dashboard checks where the directory lives and warns about the usual traps: a network share (slow, and less reliable for a chunk store), a spinning disk (restores will be slower) and low free space. A disk array (Eight.ly's own array, any mergerfs pool, or an Unraid array share) is local disks behind one mount: it is named as an array, not as a network share, and nothing stops you putting a datastore there. If one of the array's disks is absent, the backups whose files are on it are out of sight; cleanup notices that and pauses, deleting nothing, until the disk is back (see Retention and prune below).

Each datastore has its own encryption key, created the first time it is used and stored in the datastore folder as `.ebs-key`. Keep a copy somewhere else. Without it, the backups cannot be read.

Datastores belong to the user who created them. Another user cannot see, list or read them, and a datastore that is not theirs looks the same as one that does not exist. Admins grant access under a datastore's **Permissions** tab.

A datastore's page has tabs for **Summary**, **Content** (every snapshot, with restore and delete), **Prune & GC**, **Sync Jobs**, **Verify Jobs**, **Options** and **Permissions**.

## What can be backed up

- Any **Linux, macOS or Windows** machine, files and Docker volumes, with the [agent](agent.md)
- **Eight.ly OS**: virtual machines (disk images and configuration), containers, Docker volumes and Compose stacks (compose files, environment and port mappings), and NAS configuration (SnapRAID, MergerFS, SMB and NFS shares)

To connect Eight.ly OS, open **Settings, Backup, EBS Server** in Eight.ly OS and enter the server's address. Backup jobs are created from the Eight.ly OS Backup page, and the VM and container backup tabs list both local and server backups.

## Deduplication and compression

Files are cut into variable-size chunks wherever the content says to, not at fixed offsets, so an insertion in the middle of a file does not change every chunk after it. Each chunk is named by the SHA-256 of its contents and stored once, however many snapshots use it. Chunks are compressed with Zstandard before they are encrypted.

## Encryption

Every chunk is encrypted with AES-256-GCM before it is written, with a fresh nonce each time. The key is per datastore. Two separate keys are derived from it, one for chunks and one for signing manifests, so no key does two jobs.

This is encryption at rest on the server. Eight.ly OS can also seal a backup with the owner's password before sending it, and such a backup is stored sealed. The stand-alone agent sends chunks over TLS and relies on the server's encryption. Anyone who can read both the datastore and its key file can read the backups, except those sealed with an owner's password, which also need that password. Guard the key as you would the data. Remote and cloud passwords saved in the server's settings are encrypted too.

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

Under **Configuration, Notifications**, add a webhook, Gotify or email target. The server alerts when a sync or cloud job fails, and when a machine has not backed up for 24 hours: because the server receives backups rather than starting them, a missed backup is a group that stopped growing. Each alert is sent once and not repeated until the machine recovers.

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
