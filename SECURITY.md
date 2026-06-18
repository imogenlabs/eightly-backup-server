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
- Authentication and session management
- API endpoints
- Backup data integrity and encryption
- Deduplication and chunking pipeline
- EOS-to-EBS communication and token auth
- TLS TOFU cert pinning

The following are out of scope:

- Vulnerabilities in Eight.ly OS (report to imogenlabs/eightly-os)
- Underlying filesystem or hardware issues
- Denial of service against local-only services on the LAN

## Security Model

Eight.ly Backup Server is a self-hosted appliance. Key properties:

- HMAC-SHA256 signed-cookie authentication
- RBAC enforced on all API endpoints
- Bearer token auth for EOS-to-EBS connections
- AES-256-GCM encryption for backup data at rest (enabled by default — see Encryption at rest)
- Content-defined chunking with deduplication
- PBKDF2 with 600K iterations for password hashing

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
