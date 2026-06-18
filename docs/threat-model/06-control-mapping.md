# Control Mapping — EBS-72..119 → Threats

Every shipped control from the EBS-68 remediation (waves 1–4), the threat it mitigates, and the
file:function evidence. Read top-to-bottom this is "what each fix bought us"; read against
`04-stride-per-element.md` it is "every threat has an owner."

| Control (ticket) | Wave | Threat(s) mitigated | Evidence (file:function) |
|------------------|------|---------------------|--------------------------|
| Per-endpoint RBAC, default-deny | EBS-72 | Spoofing/Elevation — unmapped privileged route | `pkg/api/auth/policy.go` (accessPublic/User/Admin, unmapped→deny); `middleware.go`; token `clampRole` |
| Datastore owner isolation | EBS-73 | Cross-tenant info disclosure | `internal/datastore/store.go:AccessibleBy`; `pkg/api/backup/handlers.go:canAccessStore` |
| Fail-closed empty/legacy store | EBS-74 | Tenant boundary fail-open | `internal/datastore/store.go:AccessibleBy` (unowned→admin-only) |
| AES-256-GCM encryption at rest | EBS-75 | Plaintext chunk on disk (I) | `internal/backup/chunkstore.go:NewEncryptedChunkStore`; `internal/chunkfmt/key.go` |
| Chunk digest verification | EBS-76 | Corrupt/forged chunk (T) | `internal/backup/chunkstore.go:VerifyChunk` (verify-before-store) |
| Manifest HMAC + key separation | EBS-77 | Forged manifest (T), key reuse (I) | `internal/chunkfmt/manifest.go:SignManifestStruct`/`VerifyManifestSignature`; `key.go:EncryptionKey`/`HMACKey` (HKDF) |
| TLS TOFU pinning | EBS-78 | MITM on offsite/sync (S) | `internal/tlspin/tlspin.go:VerifyConnection` |
| netguard SSRF egress + rebind pin | EBS-79 | SSRF (I), DNS rebind (S) | `internal/netguard/netguard.go:CheckIP`/`Dialer` |
| Kill-switch route gating | EBS-80 | Dangerous op exposure (E) | `pkg/api/auth/killswitch_prod.go` / `killswitch_dev.go` |
| Security response headers | EBS-81 | XSS/clickjacking (T/I) | server header middleware |
| CSRF double-submit | EBS-82, EBS-103 | CSRF (E) | `pkg/api/auth/csrf.go`; SPA `web/ebs-dashboard/src/services/api.ts` |
| zstd decompression cap | EBS-83 | Decompression bomb (D) | `internal/chunkfmt/compression.go:DecompressChunk` (64 MiB) |
| Cloud/remote secret encryption | EBS-84 | Secret leakage (I) | `internal/config/secret.go` (`enc:v1:`, host-bound) |
| Non-root container + systemd hardening | EBS-85 | Container escape blast radius (E) | `Dockerfile`; `deploy/eightly-backup.service` |
| SHA-pinned GitHub Actions | EBS-86 | CI supply-chain (T) | `.github/workflows/*` |
| Go toolchain bump | EBS-87 | Known-CVE runtime (T) | `go.mod` |
| Revocable sessions | EBS-88 | Stolen-session persistence (S) | `pkg/api/auth/session.go` (`TokenVersion`); `store.go` |
| Login throttle / lockout | EBS-89 | Brute force (S/D) | `pkg/api/auth/loginlimit.go` (5-fail, 30s→15m backoff) |
| Node-introspection + shell RBAC | EBS-90 | Privileged introspection (E) | `pkg/api/node/handlers.go`; `internal/shell/handler.go`; agent enroll `ratelimit.go` |
| Error-verbosity reduction | EBS-91/92/93 | Info disclosure (I) | reader/agent/datastore handlers; `validSegment` |
| wave3 low/info backend hardening | EBS-94/95/96/98/99/102 | Misc (I/S/E), shell origin | shell `checkOrigin`; agents/auth/config/node handlers |
| CI security gate (vuln/lint/fuzz) | EBS-97/100/101 | Regression (all STRIDE) | `.github/workflows/ci.yml` |
| Doc-sync to remediated state | EBS-104 | Governance drift | `README.md`, `CLAUDE.md` |
| Agent restore path confinement + sig | EBS-106 | Arbitrary file write / RCE-adjacent (E) | `internal/agent/restore.go:validManifestFilename`/`confinedRestorePath`/`VerifyManifestSignature` |
| Session-aware GC/prune | EBS-107 | Live-data deletion (T, critical) | `internal/backup/gc.go:RunGCSafe`; `prune.go:RunPruneSafe`; `internal/session/session.go` ActiveSessions |
| Bounded `.fidx` allocation | EBS-108 | Unauth OOM (D) | `internal/backup/fixedindex.go:ReadFixedIndex` (8M cap, `io.ReadFull`) |
| Cross-tenant IDOR + token + logout | EBS-109/113/119 | IDOR (E), token fail-open (S), logout CSRF (E) | `datastore/jobs.go`+`maintenance.go:authorizedGet`; `config/token.go:VerifyAPIToken`; `policy.go` (logout→accessUser) |
| Inbound HTTP timeouts | EBS-110 | Slowloris (D) | `cmd/eightly-backup/main.go:newHTTPServer` |
| SMTP dial-time rebind pin | EBS-111 | SMTP SSRF/rebind (S) | `internal/notify/notify.go:dialSMTP` |
| backup_id path validation | EBS-112 | Path traversal (E) | `internal/session/session.go:validateBackupID`/`confinedWithin` |
| Config crash recovery | EBS-114 | Last-good config loss (T) | `internal/platform/json.go:ReadJSONWithRecovery` |
| Session caps | EBS-115 | Session exhaustion (D) | `internal/session/session.go:CreateForOwner` (50 global / 10 per-user → 429) |
| Streamed ingest + semaphore | EBS-116 | Heap exhaustion (D) | `pkg/api/backup/handlers.go:saveFile`/`acquireIngest` (32 slots → 503) |
| `.tmp` orphan reaping | EBS-117 | Orphan miscount (D) | `internal/backup/chunkstore.go:isTmpName`/`CleanupTmpFiles` |
| PBKDF2 floor gate | EBS-118 | Crypto downgrade (S/I) | `internal/chunkfmt/crypto.go` (≥600k iterations) |

## Coverage check

Every **(was live)** threat in `04`/`05` maps to a row above. The few **Residual: Medium** items
(slowloris bound, ingest-semaphore back-pressure, repudiation/audit depth, master-key co-location)
are carried explicitly in `07-residual-risk.md` — they are accepted/deferred, not unhandled.
