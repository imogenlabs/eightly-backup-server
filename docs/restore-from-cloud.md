# Restoring from the cloud copy

If a backup server is lost, its backups can be brought back onto a new one from
the cloud copy. You need two things: access to the cloud bucket, and the
datastore's **recovery key**.

## Save the recovery key now

Every backup in a datastore, and its cloud copy, is encrypted with that
datastore's key. The key lives on the backup server, so if the server is lost
the key goes with it, and the cloud copy cannot be read without it.

1. Open the datastore, **Summary** tab, **Recovery** card.
2. Click **Download recovery key**. You get a small text file named
   `<datastore>-recovery-key.txt`.
3. Keep it somewhere other than the backup server: a password manager works
   well. Anyone with the key and the bucket can read the backups, so treat it
   like a password.

A datastore gets its key with its first backup; until then there is nothing to
download. Do this once per datastore.

## Bring the backups back onto a new server

1. Install the backup server on the new machine and sign in.
2. **Configuration > Cloud Targets**: add the same bucket the old server pushed
   to, with the same prefix.
3. **Add Datastore**: create a new, empty datastore.
4. Open it, **Summary** tab, **Recovery** card. Under **Restore from cloud**,
   pick the cloud target, choose the recovery key file (or paste the key), and
   click **Restore from cloud**.

Every backup in the bucket is downloaded into the datastore. Before anything is
kept, each backup's signature is checked against the key, every file is checked
against the backup's own checksums, and every chunk is checked as it is
decrypted. A wrong key is refused before anything is written.

If the restore stops partway (a dropped connection, say), click **Restore from
cloud** again: backups already brought back are skipped.

When it finishes, the backups show on the **Content** tab and restore like any
other backup, for example with the backup agent's `restore` command.

## Things to know

- Give each datastore its own cloud target prefix. Backups are stored by
  content, so two datastores sharing a prefix would share pieces encrypted with
  different keys; a push to a prefix that already holds another datastore's
  backups is refused.

- Backups are signed and encrypted, which is what lets a new server check and
  read them. Backups made by the first releases (before July 2026) carry no
  signature and cannot be restored this way; the restore says so.

- Restore into a **new, empty** datastore. A datastore that already has backups
  made with a different key is refused, because its own chunks use that key.
- The datastore keeps the recovery key you gave it, so new backups into it use
  the same key and the cloud copy keeps working.
- The same steps work over the API:
  `POST /api/datastores/<name>/recovery-key` returns the key file, and
  `POST /api/datastores/<name>/cloud-import?target=<cloud target>` with
  `{"recovery_key": "<the key file's text>"}` brings the backups in. Both need
  an admin.

## Drill record

**1 December 2026, test servers.** A datastore's recovery key was downloaded
from its server's dashboard and kept apart from it. A brand-new server with
empty storage was given only the cloud bucket and that key file. It refused a
wrong key before writing anything, then restored all three backups in the
bucket; running the restore again skipped them. Files restored from the new
server to another computer were byte-for-byte identical to the originals.
