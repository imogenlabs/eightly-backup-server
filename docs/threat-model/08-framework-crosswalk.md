# Framework Crosswalk

Maps the EBS STRIDE work (`04`) and attack trees (`05`) to the external frameworks a buyer's
security team reads against: **OWASP Top 10 (2021)**, **OWASP ASVS 4.0 (L2)**, and **CWE**. Each row
cites the control that satisfies it (full evidence in `06-control-mapping.md`).

## STRIDE -> OWASP Top 10 (2021)

| STRIDE | OWASP Top 10 | EBS controls |
|--------|--------------|--------------|
| Spoofing | A07 Identification & Authentication Failures | HMAC session + `TokenVersion` revocation, login lockout, token hash + `clampRole`, expiry fail-closed |
| Tampering | A03 Injection / A08 Software & Data Integrity Failures | chunk digest-verify, manifest HMAC, restore signature re-verify, SHA-pinned Actions, config recovery |
| Repudiation | A09 Security Logging & Monitoring Failures | event logging on throttle / token reject / IDOR deny (a hash-chained audit store ships; the remaining gap is that the chain is unkeyed and has no off-box anchor -- `07` RR-03) |
| Info Disclosure | A01 Broken Access Control / A02 Cryptographic Failures | datastore owner isolation (404-not-403), AES-256-GCM at rest, secret encryption, error-verbosity reduction |
| Denial of Service | A05 Security Misconfiguration / A04 Insecure Design | bounded `.fidx`, ingest semaphore, session caps, zstd cap, inbound timeouts |
| Elevation of Privilege | A01 Broken Access Control | default-deny RBAC, path confinement, shell admin-gate, non-root container |
| (egress) | A10 Server-Side Request Forgery (SSRF) | netguard `CheckIP`/`Dialer` dial-time pin, SMTP `dialSMTP`, TLS TOFU pin |

## STRIDE -> OWASP ASVS 4.0 (Level 2)

| ASVS chapter | EBS coverage |
|--------------|--------------|
| V1 Architecture | Trust boundaries + DFD documented (`02`/`03`); threat model maintained |
| V2 Authentication | Bcrypt verify, login throttle/lockout, single-use hashed enroll tokens, PBKDF2 iteration floor |
| V3 Session Management | HMAC-signed `ebs_session` (8h TTL), server-side revocation via `TokenVersion`, logout behind CSRF |
| V4 Access Control | Per-endpoint default-deny policy table, object-level datastore ownership, token role clamp |
| V5 Validation / Sanitization | `backup_id` + path-segment whitelists, manifest-filename validation, traversal confinement |
| V7 Cryptography at Rest | AES-256-GCM chunks, HKDF subkey separation, host-bound config-secret encryption |
| V9 Communications / TLS | TLS TOFU pinning on sync/cloud peers, dial-time rebind pin on all egress |
| V10 Malicious Code / Integrity | Manifest HMAC, restore signature re-verify, SHA-pinned CI, pinned Go toolchain |
| V11 Business Logic | Session-aware GC/prune (no live-data deletion), ingest back-pressure shed |
| V12 Files / Resources | Stream-to-disk ingest, bounded `.fidx`, zstd decompression cap, `.tmp` reaping |
| V13 API / Web Service | RBAC on every `/api/` route, CSRF double-submit, uniform-404 to suppress oracles |
| V14 Configuration | Non-root container + systemd hardening, security response headers, CI security gate |

> ASVS V6 (stored crypto-secrets), V8 (data protection / retention), and V1's full
> threat-modelling cadence are partially covered; the unkeyed audit chain with no off-box anchor (V7 logging integrity)
> is tracked as residual risk RR-03 in `07`.

## STRIDE -> CWE

| STRIDE | CWE | EBS control |
|--------|-----|-------------|
| Spoofing | CWE-287 Improper Authentication | session HMAC + revocation; token hash compare |
| Spoofing | CWE-613 Insufficient Session Expiration | 8h TTL + `TokenVersion`; token expiry fail-closed |
| Spoofing | CWE-916 Weak Password Hashing | PBKDF2 >=600k iteration floor |
| Spoofing | CWE-350 Reliance on Reverse DNS / rebind | dial-time IP pin; SMTP dial pin |
| Tampering | CWE-345 Insufficient Verification of Data Authenticity | manifest HMAC; chunk digest-verify; restore re-verify |
| Tampering | CWE-494 Download of Code Without Integrity Check | SHA-pinned Actions; pinned toolchain |
| Info Disclosure | CWE-639 Authorization Bypass Through User-Controlled Key (IDOR) | `AccessibleBy`/`authorizedGet`, 404-not-403 |
| Info Disclosure | CWE-200 Exposure of Sensitive Information | error-verbosity reduction; uniform 404 |
| Info Disclosure | CWE-311 Missing Encryption of Sensitive Data | AES-256-GCM at rest; config-secret encryption |
| Info Disclosure | CWE-918 Server-Side Request Forgery | netguard `CheckIP` (RFC1918/loopback/link-local/169.254/CGNAT) |
| DoS | CWE-400 Uncontrolled Resource Consumption | bounded `.fidx`; session caps; zstd cap |
| DoS | CWE-770 Allocation Without Limits / Throttling | ingest semaphore; inbound timeouts |
| Elevation | CWE-22 Path Traversal | `backup_id` confinement; `confinedRestorePath`; `validSegment` |
| Elevation | CWE-59 Link Following (symlink) | symlink-parent `EvalSymlinks` in restore confinement |
| Elevation | CWE-862 Missing Authorization | default-deny RBAC on unmapped routes |
| Elevation | CWE-1188 Insecure Default (fail-open) | fail-closed empty store; token fail-closed |

## STRIDE -> MITRE ATT&CK (recon / initial-access mapping)

| STRIDE | ATT&CK technique | EBS posture |
|--------|------------------|-------------|
| Spoofing | T1110 Brute Force | lockout (5-fail, backoff to 15m) |
| Spoofing | T1078 Valid Accounts (stolen session) | `TokenVersion` server-side revocation |
| Info Disclosure | T1190 Exploit Public-Facing App (SSRF) | netguard egress guard |
| Info Disclosure | T1083 File & Directory Discovery (traversal) | path confinement |
| Tampering | T1565 Data Manipulation (forged manifest) | manifest HMAC |
| Impact | T1485 Data Destruction (GC of live data) | session-aware GC/prune |
| Impact | T1499 Endpoint DoS | resource bounds |
