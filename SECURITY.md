# Security Policy

Eight.ly Backup Server (EBS) is maintained by **Imogen Labs**. This document is
the canonical vulnerability-intake and coordinated-disclosure policy. Every EBS
server also serves a machine-readable pointer to it at
`/.well-known/security.txt` (RFC 9116).

## Supported Versions

EBS ships as a rolling single-binary appliance; there are no long-lived release
branches. Only the **latest released build** is
supported and patched. Older self-hosted binaries should be upgraded to receive
a fix — we do not backport security patches to prior builds.

| Version | Supported |
|---------|-----------|
| Latest release (current `main`) | Yes |
| Any earlier build | No — upgrade to latest |

## Reporting a Vulnerability

**Do not open a public GitHub issue, pull request, or discussion for a security
vulnerability.** Public disclosure before a fix puts every self-hosted operator
at risk.

Report privately through either channel:

1. **GitHub private advisory (preferred):**
   <https://github.com/imogenlabs/eightly-backup-server/security/advisories/new>
2. **Email:** **security@eight.ly**.

Include as much of the following as you can:

- A description of the vulnerability and its security impact
- Exact steps / a proof-of-concept to reproduce it
- Affected version(s) or commit SHA
- Impact assessment and any suggested remediation (if known)

If you wish to encrypt your report, say so in a first contact email and we will
exchange a key; EBS does not yet publish a standing PGP key (see
`security.txt` — the `Encryption` field is intentionally omitted until one is
published, rather than advertising a key we cannot guarantee).

## Coordinated-disclosure / intake flow

| Stage | What happens | Target time |
|-------|--------------|-------------|
| Acknowledgement | We confirm receipt and assign a tracking ID | within **48 hours** |
| Triage | We validate, reproduce, and assign a severity (CVSS) | within **5 business days** |
| Fix / mitigation plan | We share a remediation plan and target date | **7 days** for Critical/High, **30 days** for Medium/Low |
| Fix released | Patched build deployed; advisory drafted | per the plan above |
| Public disclosure | Advisory published; reporter credited | coordinated with the reporter, normally **≤90 days** from report |

We follow **coordinated disclosure**. We ask that you give us a reasonable
window (the timeline above) to ship a fix before any public disclosure. If we
go quiet or miss the agreed window, you are free to disclose — we will not
pursue a reporter who acted in good faith and within this policy.

## Safe harbour

We will **not pursue or support legal action** against anyone who, in good
faith and in accordance with this policy:

- Tests **only systems and data they own** (their own self-hosted EBS
  instance), and never another operator's data or instance;
- Avoids privacy violations, data destruction, and service degradation
  (no DoS / resource-exhaustion testing against shared infrastructure);
- Does not exfiltrate data beyond the minimum needed to demonstrate the issue,
  and deletes any retrieved data promptly;
- Gives us a reasonable time to remediate before public disclosure (above) and
  does not exploit the issue beyond proof-of-concept.

Activity consistent with this policy is considered **authorised**, and we will
work with you to understand and resolve the issue quickly. If in doubt about
whether a specific test is in scope, ask first at security@eight.ly.

## Out of scope for safe harbour

- Testing against any host or data you do not own or are not explicitly
  authorised to test (this includes other operators' instances and any server
  run by Imogen Labs).
- Volumetric DoS / DDoS, brute-force flooding, or load testing.
- Social engineering of Imogen Labs staff, users, or contractors.
- Physical attacks, and findings that require a fully compromised host or
  pre-existing root/admin on the appliance (EBS is an admin-owns-the-box
  appliance — see *Security Model* / *Terminal security model* below).

## Acknowledgement

You will receive an acknowledgment within 48 hours. We aim to provide a fix or
mitigation plan within 7 days for critical issues, 30 days for non-critical
(detailed SLAs above).

## Scope

The following are in scope:

- Eight.ly Backup Server binary and bundled web UI
- Authentication, authorization, and session management
- API endpoints
- Backup data integrity and encryption at rest
- Deduplication and chunking pipeline
- EOS-to-EBS communication and token auth
- TLS certificate pinning (TOFU)
- Outbound request handling (SSRF egress guard)

The following are out of scope:

- Vulnerabilities in Eight.ly OS (report them to security@eight.ly as well, saying it is Eight.ly OS)
- Underlying filesystem or hardware issues
- Denial of service against local-only services on the LAN

## Security Model

Eight.ly Backup Server is a self-hosted appliance. The controls below reflect
what is actually implemented in the shipping binary.

### Authentication

- Passwords are hashed with **bcrypt (cost factor 12)**. There is no PBKDF2,
  SHA, or plaintext password storage anywhere in the auth path.
- Sessions are carried in an **HMAC-SHA256 signed cookie** (`ebs_session`,
  `HttpOnly`, `SameSite=Lax`, `Secure` over TLS, 8-hour TTL). The signing
  secret is a 256-bit value generated with `crypto/rand` and persisted at
  `0600`.
- Sessions are **revocable**. Each cookie carries a per-user token version;
  logging out, changing a password, or changing a role bumps that version and
  immediately invalidates existing cookies.
- The login endpoint is **throttled**: five consecutive failures (tracked per
  client IP *and* per username) trigger exponential backoff (30s → 15min) and
  return `429` with `Retry-After`. The check runs before the credential store
  so a locked client cannot keep spending bcrypt cycles.
- Logins are timing-safe against username enumeration: a dummy bcrypt compare
  runs for unknown users so response latency does not reveal whether an account
  exists.

### Authorization (RBAC)

- Authorization is **centralized and default-deny**. A single policy table maps
  `(method, path-prefix)` to a required access level (public / user / admin),
  and one middleware enforces it on every request.
- Any `/api/` route with no matching policy rule is **rejected with `403`** —
  new endpoints fail closed until a rule is added for them.
- Admin-only routes (config, node, shell, user management, datastore
  create/update/delete) require the `admin` role; a bearer token can never
  out-rank the role of the user that owns it.
- Object-level ownership checks (per-datastore access) are enforced in the
  individual handlers on top of the central policy.

### Web hardening

- **CSRF protection** via a double-submit cookie (`ebs_csrf`) plus an
  `X-CSRF-Token` header, compared in constant time. Required on all
  state-changing (`POST`/`PUT`/`PATCH`/`DELETE`) cookie-authenticated requests.
  Bearer-token (machine) callers are exempt by design.
- **Security headers** on every response: `Content-Security-Policy`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: strict-origin-when-cross-origin`, and
  `Strict-Transport-Security` (sent only over TLS).

### Backup data

- **AES-256-GCM encryption at rest, enabled by default** — see *Encryption at
  rest* below.
- Backup manifests are signed with a dedicated HMAC key (separate from the
  encryption key) and verified in constant time on every read, restore, and
  verify.
- Content-defined chunking with deduplication; each chunk's SHA-256 content
  address is re-verified on restore.

### Network

- **EOS-to-EBS** connections authenticate with a bearer token.
- **TLS certificate pinning (TOFU).** Outbound TLS connections are verified
  against a stored fingerprint: a self-signed peer is pinned on first contact
  and any later fingerprint mismatch is refused. There is no accept-any /
  `InsecureSkipVerify` default — the stdlib chain check is only bypassed so the
  custom verifier (pin-or-trust-store) can run in its place.
- **SSRF egress guard.** User-supplied outbound targets (sync remotes, cloud
  storage endpoints, notification webhooks/SMTP, backup agents) are validated
  against a blocklist of private/internal ranges (loopback, RFC1918, link-local
  incl. cloud metadata `169.254.169.254`, CGNAT, IPv6 ULA). Hostnames are
  resolved and rejected if *any* resolved address is private, and connections
  are pinned to the validated IP at dial time to defeat DNS rebinding. The guard
  is on by default and can only be relaxed by an explicit `allow_private`
  operator setting.

## Encryption at rest

Every datastore is encrypted at rest with AES-256-GCM by default. On first use a
32-byte master key is generated with `crypto/rand` and stored at
`{datastore}/.ebs-key` with `0600` permissions; it never appears in a manifest
or any API response in cleartext.

Two independent subkeys are derived from the master key with HKDF-SHA256 using
distinct info labels — a chunk-encryption key (`ebs/chunk-encryption/v1`) and a
manifest-MAC key (`ebs/manifest-hmac/v1`) — so no single key serves two
primitives. Chunks are compressed then AES-256-GCM encrypted (fresh nonce per
write) before they touch disk; on restore they are decrypted and the SHA-256 of
the recovered plaintext is verified against the chunk's content address. Backup
manifests are signed with the manifest-MAC key and that signature is verified
(constant-time) on every read, restore, and verify — a tampered manifest is
rejected.

This is server-side encryption at rest. Backup agents send compressed chunks to
the server over TLS, and the server encrypts them as it stores them; the agent
does not hold the key, and a host that can read the server's key file can read
the backups.

Operational notes:

- The master key is the single secret protecting a datastore's contents at rest.
  Guarding `{datastore}/.ebs-key` (file permissions and host access) is the
  operator's responsibility; back it up out of band, because losing it makes the
  datastore unrecoverable.
- Rotating a key requires re-encrypting the datastore. A manifest records the
  key fingerprint, so a restore detects a key mismatch up front.

## Disclosure Policy

We follow coordinated disclosure. We will credit reporters in release notes unless anonymity is requested.

## Machine-readable disclosure contact

A machine-readable copy of this policy's contact and pointer is served per
RFC 9116 by every EBS server at `/.well-known/security.txt`.

The source of truth for that file is
`web/ebs-dashboard/public/.well-known/security.txt`, which Vite copies into the
served `web/static/` build output. Its `Expires` field is an RFC 9116
requirement and must be refreshed at least annually.
