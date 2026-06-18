# Security Policy

## Supported Versions

Only the latest deployment is supported.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Email **security@eight.ly** with:

- Description of the vulnerability
- Steps to reproduce
- Affected version(s)
- Impact assessment (if known)

You will receive an acknowledgment within 48 hours. We aim to provide a fix or mitigation plan within 7 days for critical issues, 30 days for non-critical.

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

- Vulnerabilities in Eight.ly OS (report to imogenlabs/eightly-os)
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

Operational notes:

- The master key is the single secret protecting a datastore's contents at rest.
  Guarding `{datastore}/.ebs-key` (file permissions and host access) is the
  operator's responsibility; back it up out of band, because losing it makes the
  datastore unrecoverable.
- Rotating a key requires re-encrypting the datastore. A manifest records the
  key fingerprint, so a restore detects a key mismatch up front.

## Disclosure Policy

We follow coordinated disclosure. We will credit reporters in release notes unless anonymity is requested.
