# Framework Crosswalk

Maps the EBS STRIDE work (`04`) and attack trees (`05`) to the external frameworks a buyer's
security team reads against: **OWASP Top 10 (2021)**, **OWASP ASVS 4.0 (L2)**, and **CWE**. Each row
cites the EBS-72..119 control that satisfies it (full evidence in `06-control-mapping.md`).

## STRIDE -> OWASP Top 10 (2021)

| STRIDE | OWASP Top 10 | EBS controls |
|--------|--------------|--------------|
| Spoofing | A07 Identification & Authentication Failures | EBS-88 HMAC session + `TokenVersion` revocation, EBS-89 login lockout, EBS-72 token hash + `clampRole`, EBS-113 expiry fail-closed |
| Tampering | A03 Injection / A08 Software & Data Integrity Failures | EBS-76 chunk digest-verify, EBS-77 manifest HMAC, EBS-106 restore signature re-verify, EBS-86 SHA-pinned Actions, EBS-114 config recovery |
| Repudiation | A09 Security Logging & Monitoring Failures | EBS-89/91-93 event logging on throttle / token reject / IDOR deny (hash-chained audit is a documented gap -- `07` RR-03) |
| Info Disclosure | A01 Broken Access Control / A02 Cryptographic Failures | EBS-73/74/109 datastore owner isolation (404-not-403), EBS-75 AES-256-GCM at rest, EBS-84 secret encryption, EBS-91/92/93 error-verbosity reduction |
| Denial of Service | A05 Security Misconfiguration / A04 Insecure Design | EBS-108 bounded `.fidx`, EBS-116 ingest semaphore, EBS-115 session caps, EBS-83 zstd cap, EBS-110 inbound timeouts |
| Elevation of Privilege | A01 Broken Access Control | EBS-72 default-deny RBAC, EBS-106/112/92 path confinement, EBS-90/96 shell admin-gate, EBS-85 non-root container |
| (egress) | A10 Server-Side Request Forgery (SSRF) | EBS-79 netguard `CheckIP`/`Dialer` dial-time pin, EBS-111 SMTP `dialSMTP`, EBS-78 TLS TOFU pin |

## STRIDE -> OWASP ASVS 4.0 (Level 2)

| ASVS chapter | EBS coverage | Controls |
|--------------|--------------|----------|
| V1 Architecture | Trust boundaries + DFD documented (`02`/`03`); threat model maintained | This directory |
| V2 Authentication | Bcrypt verify, login throttle/lockout, single-use hashed enroll tokens | EBS-89, EBS-90, EBS-118 (PBKDF2 floor) |
| V3 Session Management | HMAC-signed `ebs_session` (8h TTL), server-side revocation via `TokenVersion`, logout behind CSRF | EBS-88, EBS-119 |
| V4 Access Control | Per-endpoint default-deny policy table, object-level datastore ownership, token role clamp | EBS-72, EBS-73/74/109, EBS-113 |
| V5 Validation / Sanitization | `backup_id` + path-segment whitelists, manifest-filename validation, traversal confinement | EBS-92, EBS-106, EBS-112 |
| V7 Cryptography at Rest | AES-256-GCM chunks, HKDF subkey separation, host-bound config-secret encryption | EBS-75, EBS-77, EBS-84 |
| V9 Communications / TLS | TLS TOFU pinning on sync/cloud peers, dial-time rebind pin on all egress | EBS-78, EBS-79, EBS-111 |
| V10 Malicious Code / Integrity | Manifest HMAC, restore signature re-verify, SHA-pinned CI, pinned Go toolchain | EBS-77, EBS-106, EBS-86, EBS-87 |
| V11 Business Logic | Session-aware GC/prune (no live-data deletion), ingest back-pressure shed | EBS-107, EBS-116 |
| V12 Files / Resources | Stream-to-disk ingest, bounded `.fidx`, zstd decompression cap, `.tmp` reaping | EBS-116, EBS-108, EBS-83, EBS-117 |
| V13 API / Web Service | RBAC on every `/api/` route, CSRF double-submit, uniform-404 to suppress oracles | EBS-72, EBS-82/103, EBS-109 |
| V14 Configuration | Non-root container + systemd hardening, security response headers, CI security gate | EBS-85, EBS-81, EBS-97/100/101 |

> ASVS V6 (stored crypto-secrets), V8 (data protection / retention), and V1's full
> threat-modelling cadence are partially covered; the hash-chained audit gap (V7 logging integrity)
> is tracked as residual risk RR-03 in `07`.

## STRIDE -> CWE

| STRIDE | CWE | EBS control |
|--------|-----|-------------|
| Spoofing | CWE-287 Improper Authentication | EBS-88 session HMAC + revocation; EBS-72 token hash compare |
| Spoofing | CWE-613 Insufficient Session Expiration | EBS-88 8h TTL + `TokenVersion`; EBS-113 token expiry fail-closed |
| Spoofing | CWE-916 Weak Password Hashing | EBS-118 PBKDF2 >=600k iteration floor |
| Spoofing | CWE-350 Reliance on Reverse DNS / rebind | EBS-79 dial-time IP pin; EBS-111 SMTP dial pin |
| Tampering | CWE-345 Insufficient Verification of Data Authenticity | EBS-77 manifest HMAC; EBS-76 chunk digest-verify; EBS-106 restore re-verify |
| Tampering | CWE-494 Download of Code Without Integrity Check | EBS-86 SHA-pinned Actions; EBS-87 pinned toolchain |
| Info Disclosure | CWE-639 Authorization Bypass Through User-Controlled Key (IDOR) | EBS-73/109 `AccessibleBy`/`authorizedGet`, 404-not-403 |
| Info Disclosure | CWE-200 Exposure of Sensitive Information | EBS-91/92/93 error-verbosity reduction; EBS-109 uniform 404 |
| Info Disclosure | CWE-311 Missing Encryption of Sensitive Data | EBS-75 AES-256-GCM at rest; EBS-84 config-secret encryption |
| Info Disclosure | CWE-918 Server-Side Request Forgery | EBS-79 netguard `CheckIP` (RFC1918/loopback/link-local/169.254/CGNAT) |
| DoS | CWE-400 Uncontrolled Resource Consumption | EBS-108 bounded `.fidx`; EBS-115 session caps; EBS-83 zstd cap |
| DoS | CWE-770 Allocation Without Limits / Throttling | EBS-116 ingest semaphore; EBS-110 inbound timeouts |
| Elevation | CWE-22 Path Traversal | EBS-112 `backup_id` confinement; EBS-106 `confinedRestorePath`; EBS-92 `validSegment` |
| Elevation | CWE-59 Link Following (symlink) | EBS-106 symlink-parent `EvalSymlinks` in restore confinement |
| Elevation | CWE-862 Missing Authorization | EBS-72 default-deny RBAC on unmapped routes |
| Elevation | CWE-1188 Insecure Default (fail-open) | EBS-74 fail-closed empty store; EBS-113 token fail-closed |

## STRIDE -> MITRE ATT&CK (recon / initial-access mapping)

| STRIDE | ATT&CK technique | EBS posture |
|--------|------------------|-------------|
| Spoofing | T1110 Brute Force | EBS-89 lockout (5-fail, backoff to 15m) |
| Spoofing | T1078 Valid Accounts (stolen session) | EBS-88 `TokenVersion` server-side revocation |
| Info Disclosure | T1190 Exploit Public-Facing App (SSRF) | EBS-79 netguard egress guard |
| Info Disclosure | T1083 File & Directory Discovery (traversal) | EBS-92/106/112 path confinement |
| Tampering | T1565 Data Manipulation (forged manifest) | EBS-77 manifest HMAC |
| Impact | T1485 Data Destruction (GC of live data) | EBS-107 session-aware GC/prune |
| Impact | T1499 Endpoint DoS | EBS-108/110/115/116 resource bounds |
