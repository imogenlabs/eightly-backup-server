# Architecture

## Components

```mermaid
flowchart TB
  subgraph clients["Clients"]
    agent["ebs-agent<br/>Linux, macOS, Windows"]
    eos["Eight.ly OS"]
    browser["Dashboard in a browser"]
  end
  subgraph server["eightly-backup (one Go program)"]
    edge["Listener on port 8007<br/>HTTPS and plain HTTP"]
    auth["Sign-in, roles, tokens<br/>deny-by-default policy"]
    api["Backup, reader and admin APIs"]
    sessions["Backup sessions"]
    engine["Chunk store, indexes<br/>prune, garbage collection, verify"]
    jobs["Scheduler, watchdog,<br/>removable-disk watcher"]
    ui["Dashboard files"]
  end
  disk[("Datastores<br/>chunks, indexes, keys")]
  meta[("Settings, users, audit log")]
  cloud[("S3-compatible<br/>Object Lock bucket")]
  remote["Another backup server"]
  agent --> edge
  eos --> edge
  browser --> edge
  edge --> auth --> api
  api --> sessions --> engine
  api --> engine
  jobs --> engine
  engine --> disk
  api --> meta
  jobs -. "push" .-> cloud
  jobs <-. "sync" .-> remote
  edge --> ui
```

The server is one Go program with the dashboard built in. The agent is a second, separate program that has no part of the server inside it.

## On disk

A datastore is a folder:

```
<datastore>/
  .ebs-key                 the datastore's master key (32 random bytes)
  .chunks/ab12/<sha256>    compressed, then encrypted chunks, bucketed by digest
  host/<id>/<time>/        one folder per snapshot (also vm/ and ct/)
      index.json           the signed manifest
      *.didx, *.fidx       lists of the chunks that make up each file or disk image
```

- A chunk's file name is the SHA-256 of its plaintext. Identical data is stored once.
- The bytes in a chunk file are Zstandard-compressed, then AES-256-GCM encrypted, so they look random.
- The index files, not the chunk database, are the record of what is in use. A small SQLite database beside the chunks is only a cache, rebuilt on every garbage collection. A damaged cache cannot cause live data to be deleted, and an unreadable index stops garbage collection rather than risk it.
- Two keys are derived from the master key, one for encrypting chunks and one for signing manifests.

Other server state is in `/var/lib/eightly-backup` (the datastore list, jobs, the audit log, the key that protects saved secrets) and `/etc/eightly-backup` (users, the session secret, certificates).

## Backup

```mermaid
sequenceDiagram
  autonumber
  participant A as ebs-agent
  participant S as Server
  participant D as Datastore
  A->>A: run -pre hooks, take a snapshot if asked
  A->>S: open a session (datastore, host, id, time)
  S-->>A: session id
  loop each file
    A->>A: cut into chunks, hash, compress
    A->>S: check chunks (list of digests)
    S-->>A: the digests it does not have
    A->>S: send each missing chunk
    S->>D: verify the digest, encrypt, write
    A->>S: write the file's index
  end
  A->>S: finish
  S->>D: sign and write index.json
  A->>A: run -post hooks
```

If anything fails before "finish", the agent cancels the session and the half-written snapshot is removed. A running session also holds a floor under garbage collection, so chunks it just wrote are never swept. The same holds for a chunk the server already had: when a session sends it again, or is told it is already there, the chunk's file time is set to now, and garbage collection never removes a chunk written or marked after the collection began or after the oldest running session started.

## Restore

```mermaid
sequenceDiagram
  autonumber
  participant A as ebs-agent
  participant S as Server
  participant D as Datastore
  A->>S: list snapshots for this id (latest or -ts)
  S-->>A: manifest
  A->>A: check the manifest signature if -keyfile is given
  loop each file
    A->>S: fetch the file's index
    loop each chunk
      A->>S: fetch chunk by digest
      S->>D: read, decrypt, check the digest
      S-->>A: plaintext chunk
    end
    A->>A: write under -dest, refuse paths that escape it
  end
```

The manifest comes from the server, so the agent treats every file name in it as untrusted. It checks names, confines every path to `-dest`, and refuses to write through a symbolic link.

## Enrolling an agent

```mermaid
sequenceDiagram
  autonumber
  actor Admin
  participant UI as Dashboard
  participant S as Server
  participant A as ebs-agent
  Admin->>UI: Security, Agents, Add agent
  UI->>S: create an enrollment token (one hour, one use)
  S-->>UI: token
  UI-->>Admin: command with address, fingerprint and token
  Admin->>A: run the command
  A->>S: exchange the token (HTTPS, certificate pinned)
  S-->>A: long-lived API token for this agent
  A->>A: write it to the -out file, mode 0600
```

## Cloud copy

```mermaid
sequenceDiagram
  participant J as Scheduler
  participant S as Server
  participant B as S3-compatible bucket
  J->>S: cloud job for a datastore
  loop each snapshot
    S->>B: put each chunk not already there, with Object Lock until the retention date
    S->>B: extend the lock on chunks already there
    S->>B: put the signed manifest, with the same lock
  end
  S-->>J: success, or failure if any snapshot failed
```

Restoring a new server from this copy is described in [Restore from the cloud](restore-from-cloud.md).

## Security boundaries

One central policy table maps every route to a required level (public, user or admin) and one middleware enforces it. A route with no rule is refused for everyone, so a new endpoint is closed until it is given a rule. Object-level checks (whose datastore is this?) happen in the handlers on top of that. The [threat model](threat-model/README.md) covers assets, trust boundaries, data flows and attack trees; [SECURITY.md](../SECURITY.md) describes the controls.

## Packages

| Path | Role |
|:--|:--|
| `cmd/eightly-backup` | The server's entry point, wiring and HTTP listener |
| `cmd/ebs-agent` | The agent's command line |
| `internal/agent` | The agent: chunking, upload, restore, enrolling, Windows snapshots |
| `internal/backup` | Chunk store, indexes, garbage collection, verify, prune |
| `internal/chunkfmt` | On-disk formats: the chunker, compression, encryption, keys, manifests |
| `internal/cloud` | Object Lock copies to S3-compatible storage |
| `internal/syncengine` | Server-to-server pull and push |
| `internal/datastore`, `internal/session` | Datastores, jobs and running backup sessions |
| `internal/scheduler`, `internal/watchdog`, `internal/mountwatch` | Scheduled jobs, missed-backup alerts, removable disks |
| `internal/config`, `internal/notify` | Settings, remotes, certificates, alerts |
| `internal/netguard`, `internal/tlspin` | Outbound-request guard and certificate pinning |
| `internal/audit` | Hash-chained audit log |
| `internal/shell` | Admin web shell |
| `pkg/api/...` | HTTP handlers and the access policy |
| `web/ebs-dashboard` | The React dashboard |
