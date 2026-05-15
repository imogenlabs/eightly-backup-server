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
- AES-256-GCM encryption for backup data at rest
- Content-defined chunking with deduplication
- PBKDF2 with 600K iterations for password hashing

## Disclosure Policy

We follow coordinated disclosure. We will credit reporters in release notes unless anonymity is requested.
