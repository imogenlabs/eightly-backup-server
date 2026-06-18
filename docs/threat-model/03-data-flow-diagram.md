# Data Flow Diagram

EBS has four data flows worth modelling: **backup ingest**, **restore/read**, **offsite sync**, and
**GC/prune**. The system DFD shows all crossings; the four sequence sketches isolate each flow's
trust transitions.

## System DFD

```mermaid
flowchart LR
  USER[Browser<br/>A-16 CSRF]:::ext
  AGENT[Backup Agent<br/>ebs-agent]:::ext
  APICLI[API client<br/>ebs_ token A-08]:::ext

  SRV[EBS HTTP server :8007<br/>EBS-110 timeouts]:::ours
  AUTH[Auth + RBAC policy<br/>EBS-72 policy.go]:::ours
  BACKUP[Backup ingest/restore<br/>EBS-76/77/108/116]:::ours
  DS[Datastore mgr<br/>EBS-73/74/109 AccessibleBy]:::ours
  SESS[Session registry<br/>A-15 EBS-107/115]:::ours
  NETG[netguard egress<br/>EBS-79 dial-pin]:::ours
  SHELL[Web shell PTY<br/>EBS-90/96 admin+origin]:::ours

  KEY[/Master key A-01<br/>.ebs-key 0600/]:::ours
  CHUNK[(Chunks A-02<br/>AES-256-GCM)]:::ours
  MAN[(Manifests A-03<br/>HMAC-SHA256)]:::ours
  CFG[/Config A-14<br/>secrets enc:v1 A-10/]:::ours

  S3[(Cloud S3 / sync peer<br/>A-10)]:::ext
  SMTP[SMTP / webhook]:::ext
  HOST[Host root shell]:::ext
  CI[CI / GHCR<br/>A-19]:::ext

  USER -- HTTPS+cookie+CSRF --> SRV
  AGENT -- HTTPS TLS-pinned --> SRV
  APICLI -- Bearer ebs_ --> SRV
  SRV --> AUTH
  AUTH --> BACKUP
  AUTH --> DS
  AUTH --> SHELL
  BACKUP <--> SESS
  BACKUP -- derive --> KEY
  BACKUP -- seal/verify --> CHUNK
  BACKUP -- sign/verify --> MAN
  DS --> CFG
  DS -- offsite --> NETG
  NETG -- dial-pinned HTTPS --> S3
  SRV -- notify --> NETG
  NETG -- dial-pinned --> SMTP
  SHELL -- root PTY --> HOST
  CI -- build+pin+sign --> SRV

  classDef ext fill:#f6f8fa,stroke:#888
  classDef ours fill:#dafbe1,stroke:#1f883d
```

## Flow 1 — Backup ingest

`agent → POST /api/backup` (open session, `CreateForOwner`, per-user cap EBS-115) → `POST chunks`
(digest-verify EBS-76 → zstd+AES-256-GCM seal → write `.tmp`→rename) → `POST .fidx/.didx`
(`ReadFixedIndex` bounded EBS-108, streamed via ingest semaphore EBS-116) → `Finish` (build manifest
→ HMAC-sign EBS-77 → atomic write). Datastore ownership re-checked per request (EBS-73/109).

## Flow 2 — Restore / read

`client → GET /api/reader/<store>/<type>/<id>/<ts>/…` → `AccessibleBy` ownership gate (404 to
non-owner, EBS-109) → segment whitelist + `withinRoot` traversal check → manifest HMAC verify
(EBS-77) → chunk decrypt + digest check → stream. Agent-side `Restore` re-validates manifest filename
(`validManifestFilename`), confines every path (`confinedRestorePath`), and re-verifies the manifest
signature before writing (EBS-106).

## Flow 3 — Offsite sync

`scheduler/API → cloud upload or sync-peer push` → resolve target host → `netguard.Dialer` resolves +
validates IP at dial time, pins the connection (EBS-79, kills DNS rebind) → TLS TOFU pin verify
(EBS-78) → push already-encrypted chunks. Target secrets decrypted from `enc:v1:` only in memory
(EBS-84).

## Flow 4 — GC / prune

`scheduler/mountwatch/API → RunGCSafe / RunPruneSafe` → sample active-session floor BEFORE index scan
(`OldestActiveStart`, `ActiveSnapDirs`) → keep any chunk written at/after the floor and any active
snapshot dir, even if unreferenced → only then sweep (EBS-107). The non-safe `RunGC`/`RunPrune`
variants bypass this and are test/offline-only.
