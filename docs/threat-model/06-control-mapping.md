# Control Mapping: Controls to Threats

Every shipped control from the internal security review, the threat it mitigates, and the
file:function evidence. Read top-to-bottom this is "what each fix bought us"; read against
`04-stride-per-element.md` it is "every threat has an owner."

| Control | Threat(s) mitigated | Evidence (file:function) |
|------------------|---------------------|--------------------------|
| Per-endpoint RBAC, default-deny | Spoofing/Elevation — unmapped privileged route | `pkg/api/auth/policy.go` (accessPublic/User/Admin, unmapped→deny); `middleware.go`; token `clampRole` |
| Datastore owner isolation | Cross-tenant info disclosure | `internal/datastore/store.go:AccessibleBy`; `pkg/api/backup/handlers.go:canAccessStore` |
| Fail-closed empty/legacy store | Tenant boundary fail-open | `internal/datastore/store.go:AccessibleBy` (unowned→admin-only) |
| AES-256-GCM encryption at rest | Plaintext chunk on disk (I) | `internal/backup/chunkstore.go:NewEncryptedChunkStore`; `internal/chunkfmt/key.go` |
| Chunk digest verification | Corrupt/forged chunk (T) | `internal/backup/chunkstore.go:VerifyChunk` (verify-before-store) |
| Manifest HMAC + key separation | Forged manifest (T), key reuse (I) | `internal/chunkfmt/manifest.go:SignManifestStruct`/`VerifyManifestSignature`; `key.go:EncryptionKey`/`HMACKey` (HKDF) |
| TLS TOFU pinning | MITM on offsite/sync (S) | `internal/tlspin/tlspin.go:VerifyConnection` |
| netguard SSRF egress + rebind pin | SSRF (I), DNS rebind (S) | `internal/netguard/netguard.go:CheckIP`/`Dialer` |
| Kill-switch route gating | Dangerous op exposure (E) | `pkg/api/auth/killswitch_prod.go` / `killswitch_dev.go` |
| Security response headers | XSS/clickjacking (T/I) | server header middleware |
| CSRF double-submit | CSRF (E) | `pkg/api/auth/csrf.go`; SPA `web/ebs-dashboard/src/services/api.ts` |
| zstd decompression cap | Decompression bomb (D) | `internal/chunkfmt/compression.go:DecompressChunk` (64 MiB) |
| Cloud/remote secret encryption | Secret leakage (I) | `internal/config/secret.go` (`enc:v1:`, host-bound) |
| Non-root container + systemd hardening | Container escape blast radius (E) | `Dockerfile`; `deploy/eightly-backup.service` |
| SHA-pinned GitHub Actions | CI supply-chain (T) | `.github/workflows/*` |
| Pinned Go toolchain | Known-CVE runtime (T) | `go.mod` |
| Revocable sessions | Stolen-session persistence (S) | `pkg/api/auth/session.go` (`TokenVersion`); `store.go` |
| Login throttle / lockout | Brute force (S/D) | `pkg/api/auth/loginlimit.go` (5-fail, 30s→15m backoff) |
| Node-introspection + shell RBAC | Privileged introspection (E) | `pkg/api/node/handlers.go`; `internal/shell/handler.go`; agent enroll `ratelimit.go` |
| Error-verbosity reduction | Info disclosure (I) | reader/agent/datastore handlers; `validSegment` |
| Low/info backend hardening | Misc (I/S/E), shell origin | shell `checkOrigin`; agents/auth/config/node handlers |
| CI security gate (vuln/lint/fuzz) | Regression (all STRIDE) | `.github/workflows/ci.yml` |
| Agent restore path confinement + sig | Arbitrary file write / RCE-adjacent (E) | `internal/agent/restore.go:validManifestFilename`/`confinedRestorePath`/`VerifyManifestSignature` |
| Session-aware GC/prune | Live-data deletion (T, critical) | `internal/backup/gc.go:RunGCSafe`; `prune.go:RunPruneSafe`; `internal/session/session.go` ActiveSessions |
| Bounded `.fidx` allocation | Unauth OOM (D) | `internal/backup/fixedindex.go:ReadFixedIndex` (8M cap, `io.ReadFull`) |
| Cross-tenant IDOR + token + logout | IDOR (E), token fail-open (S), logout CSRF (E) | `datastore/jobs.go`+`maintenance.go:authorizedGet`; `config/token.go:VerifyAPIToken`; `policy.go` (logout→accessUser) |
| Inbound HTTP timeouts | Slowloris (D) | `cmd/eightly-backup/main.go:newHTTPServer` |
| SMTP dial-time rebind pin | SMTP SSRF/rebind (S) | `internal/notify/notify.go:dialSMTP` |
| backup_id path validation | Path traversal (E) | `internal/session/session.go:validateBackupID`/`confinedWithin` |
| Config crash recovery | Last-good config loss (T) | `internal/platform/json.go:ReadJSONWithRecovery` |
| Session caps | Session exhaustion (D) | `internal/session/session.go:CreateForOwner` (50 global / 10 per-user → 429) |
| Streamed ingest + semaphore | Heap exhaustion (D) | `pkg/api/backup/handlers.go:saveFile`/`acquireIngest` (32 slots → 503) |
| `.tmp` orphan reaping | Orphan miscount (D) | `internal/backup/chunkstore.go:isTmpName`/`CleanupTmpFiles` |
| PBKDF2 floor gate | Crypto downgrade (S/I) | `internal/chunkfmt/crypto.go` (≥600k iterations) |

## Coverage check

Every **(was live)** threat in `04`/`05` maps to a row above. The few **Residual: Medium** items
(slowloris bound, ingest-semaphore back-pressure, repudiation/audit depth, master-key co-location)
are carried explicitly in `07-residual-risk.md` — they are accepted/deferred, not unhandled.
