# STRIDE Per Element

STRIDE applied to each DFD element. "Controls" name the control that addresses the threat;
"Residual" is the risk left after that control (tracked in `07-residual-risk.md`). Threats marked
**(was live)** are confirmed findings from the internal security review that the listed control fixed.

## Internet → HTTP server (edge)

| Threat | Description | Likelihood | Impact | Controls | Residual |
|--------|-------------|-----------|--------|----------|----------|
| **S**poofing | Unauthenticated caller hits privileged route | Medium | Critical | RBAC default-deny on unmapped `/api/` (`policy.go`) | Low |
| **T**ampering | Header smuggling / oversized request | Low | Medium | `ReadHeaderTimeout` 10s, headers | Low |
| **R**epudiation | Anonymous abuse, no attribution | Low | Low | throttle logs per-IP/user | Low |
| **I**nfo disclosure | Verbose errors leak internals | Low | Medium | error-verbosity reduction | Low |
| **D**enial of service | Slowloris / connection exhaustion **(was live)** | Medium | High | inbound timeouts (`newHTTPServer`) | Medium |
| **E**levation | — | — | — | (covered by RBAC below) | — |

## Browser session (authenticated)

| Threat | Description | Likelihood | Impact | Controls | Residual |
|--------|-------------|-----------|--------|----------|----------|
| **S**poofing | Stolen/forged `ebs_session` cookie | Medium | Critical | HMAC-SHA256 sign + `TokenVersion` revocation, 8h TTL | Low |
| **T**ampering | XSS rewrites requests | Low | High | security headers; SPA escaping | Low |
| **R**epudiation | User denies a mutation | Low | Medium | Audit log (IP/user) | Medium |
| **I**nfo disclosure | Session leaked to JS | Low | Critical | HttpOnly session cookie | Low |
| **D**enial of service | — | Low | Low | throttle | Low |
| **E**levation | CSRF forces admin action / forced logout **(was live)** | Medium | High | CSRF double-submit; logout behind CSRF | Low |

## API token client

| Threat | Description | Likelihood | Impact | Controls | Residual |
|--------|-------------|-----------|--------|----------|----------|
| **S**poofing | Forged/guessed token | Low | Critical | SHA256 hash compare; `ebs_` prefix | Low |
| **E**levation | Token out-ranks owner role | Low | High | `clampRole(tokenRole, owner.Role)` | Low |
| **R**epudiation/**T** | Expired token still honored **(was live)** | Medium | High | unparseable expiry **fails CLOSED** (`token.go VerifyAPIToken`) | Low |

## Backup ingest

| Threat | Description | Likelihood | Impact | Controls | Residual |
|--------|-------------|-----------|--------|----------|----------|
| **S**poofing | Non-owner uploads into a datastore **(was live)** | Medium | Critical | `canAccessStore`/`AccessibleBy`, 404-not-403 | Low |
| **T**ampering | Corrupt/forged chunk stored | Low | High | digest-verify before store (`VerifyChunk`) | Low |
| **T**ampering | Forged manifest drives bad restore | Low | High | manifest HMAC-SHA256 (`SignManifestStruct`/`VerifyManifestSignature`) | Low |
| **I**nfo disclosure | Plaintext chunk on disk | Low | Critical | AES-256-GCM at rest, per-datastore key (`key.go`) | Low |
| **D**enial of service | `.fidx` header drives unbounded alloc (unauth OOM) **(was live)** | High | High | cap 8M chunks, incremental `io.ReadFull` (`ReadFixedIndex`) | Low |
| **D**enial of service | N×128 MiB buffered uploads exhaust heap **(was live)** | Medium | High | stream-to-disk + 32-slot ingest semaphore → 503 | Medium |
| **D**enial of service | zstd decompression bomb **(was live)** | Medium | High | `WithDecoderMaxMemory` 64 MiB cap | Low |
| **D**enial of service | Unbounded concurrent sessions | Medium | Medium | global 50 / per-user 10 caps → 429 | Low |
| **E**levation | `backup_id` path traversal escapes datastore **(was live)** | Medium | Critical | charset whitelist + `confinedWithin` before `MkdirAll` | Low |

## Restore / reader

| Threat | Description | Likelihood | Impact | Controls | Residual |
|--------|-------------|-----------|--------|----------|----------|
| **S**poofing/**E** | Cross-tenant read of another datastore's backups **(was live)** | High | Critical | every sub-resource via `authorizedGet`, 404-not-403 (no existence oracle) | Low |
| **T**ampering | Tampered manifest accepted on restore | Low | High | verify on read; agent re-verifies signature | Low |
| **E**levation | Manifest filename traversal → arbitrary file write on restoring host (RCE-adjacent) **(was live)** | Medium | Critical | `validManifestFilename` + `confinedRestorePath` (lexical + symlink-parent) | Low |
| **I**nfo disclosure | Path-segment traversal in reader | Low | High | `validSegment` whitelist + `withinRoot` | Low |

## Datastore manager (tenant isolation)

| Threat | Description | Likelihood | Impact | Controls | Residual |
|--------|-------------|-----------|--------|----------|----------|
| **S**poofing | Empty/legacy store treated as accessible **(was live)** | Medium | Critical | fail-closed empty store; unowned → admin-only | Low |
| **I**nfo disclosure | 403-vs-404 reveals datastore existence | Low | Medium | uniform 404 on denial | Low |
| **T**ampering | Config corrupted mid-write loses last-good copy **(was live)** | Low | High | `ReadJSONWithRecovery` live→`.bak`→`.tmp`, fail-loud on corrupt | Low |

## GC / prune

| Threat | Description | Likelihood | Impact | Controls | Residual |
|--------|-------------|-----------|--------|----------|----------|
| **T**ampering | GC deletes in-flight backup data → silent data loss **(was live, critical)** | High | Critical | `RunGCSafe`/`RunPruneSafe` session-aware (active floor + snap dirs) | Low |
| **D**enial of service | Leaked `.tmp` orphans counted as chunks **(was live)** | Low | Low | `isTmpName` reaps `.tmp` infix | Low |

## Crypto / key material

| Threat | Description | Likelihood | Impact | Controls | Residual |
|--------|-------------|-----------|--------|----------|----------|
| **I**nfo disclosure | Manifest-signing key == encryption key (key reuse) | Low | High | HKDF distinct `EncryptionKey()`/`HMACKey()` subkeys | Low |
| **S**poofing | PBKDF2 work factor silently lowered | Low | High | gate asserts ≥600k iterations | Low |
| **I**nfo disclosure | Cloud/remote secrets in cleartext config **(was live)** | Medium | Critical | `enc:v1:` host-bound encryption (`secret.go`) | Low |

## Egress (cloud / sync / notify)

| Threat | Description | Likelihood | Impact | Controls | Residual |
|--------|-------------|-----------|--------|----------|----------|
| **I**nfo disclosure | SSRF to cloud metadata / internal hosts **(was live)** | Medium | High | netguard blocks RFC1918/loopback/link-local/169.254/CGNAT | Low |
| **S**poofing | DNS rebind between validate and dial **(was live)** | Medium | High | `Dialer` validates + pins IP at dial time; SMTP `dialSMTP` | Low |
| **S**poofing | MITM on offsite/sync TLS | Low | High | TLS TOFU pin (`tlspin`) | Low |

## Agent enrollment

| Threat | Description | Likelihood | Impact | Controls | Residual |
|--------|-------------|-----------|--------|----------|----------|
| **S**poofing | Rogue agent enrolls | Low | High | single-use hashed enroll token, consumed on use | Low |
| **D**enial of service | Enroll-token spray | Medium | Medium | 10/min/IP rate limit (`ratelimit.go`) | Low |

## Admin web shell

| Threat | Description | Likelihood | Impact | Controls | Residual |
|--------|-------------|-----------|--------|----------|----------|
| **E**levation | Non-admin opens root PTY | Low | Critical | admin-role gate before PTY alloc | Low |
| **S**poofing | CSWSH cross-origin WS upgrade | Low | Critical | strict same-origin `checkOrigin` | Low |
| **E**levation | Shell == host root by design (appliance model) | N/A | Critical | Intentional; mitigated by admin-gating + audit | Accepted |
