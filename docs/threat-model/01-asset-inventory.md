# Asset Inventory

Eight.ly Backup Server (EBS) is a deduplicating backup server. It stores **other
people's backups and the keys protecting them**, so the asset list is dominated by recovery material,
crypto key material, and multi-tenant isolation state. Assets are ranked by what their compromise
costs a customer, not what it costs us.

| Asset ID | Asset | Category | Sensitivity | Location | Owner |
|----------|-------|----------|-------------|----------|-------|
| A-01 | Per-datastore master key (32 random bytes) | Crypto material | Critical | `<datastore>/.ebs-key` (0600) — `internal/chunkfmt/key.go` | Owner |
| A-02 | Encrypted backup chunks (AES-256-GCM) | Recovery material | Critical | `<datastore>/.chunks/` — `internal/backup/chunkstore.go` | Tenant |
| A-03 | Backup manifests (HMAC-SHA256 signed) | Recovery metadata | Critical | `<datastore>/<type>/<id>/<ts>/index.json` — `internal/chunkfmt/manifest.go` | Tenant |
| A-04 | Fixed/dynamic chunk indexes (.fidx/.didx) | Recovery metadata | High | snapshot dir — `internal/backup/fixedindex.go` | Tenant |
| A-05 | Datastore ownership map (`Config.Owner`) | Tenant-isolation state | Critical | datastore manager store — `internal/datastore/store.go` | Owner |
| A-06 | Admin/user credentials (bcrypt hash + session HMAC key) | Credentials | Critical | auth store / config — `pkg/api/auth/store.go` | Owner |
| A-07 | Session-signing HMAC secret (`ebs_session` cookie key) | Auth material | Critical | server config volume | Owner |
| A-08 | API tokens (`ebs_`-prefixed, SHA256-hashed at rest) | Auth material | Critical | config store — `internal/config/token.go` | Owner |
| A-09 | Agent enrollment tokens (single-use, hashed) | Auth material | High | config store — `pkg/api/agents/handlers.go` | Owner |
| A-10 | Cloud/remote target secrets (S3 secret key, remote token) | Credentials | Critical | config, encrypted `enc:v1:` — `internal/config/secret.go` | Owner |
| A-11 | Config encryption key (host-bound) | Crypto material | Critical | `.ebs-config-key` (0600) — `internal/config/secret.go` | Owner |
| A-12 | TLS TOFU pin set (cert SHA256 fingerprints) | Trust anchor | High | tlspin config — `internal/tlspin/tlspin.go` | Owner |
| A-13 | Admin web shell (root PTY) | Privileged access path | Critical | `/api/shell/` — `internal/shell/handler.go` | Owner |
| A-14 | Config store (datastores, schedules, targets, ACL) | App config | High | JSON + `.bak`/`.tmp` — `internal/platform/json.go` | Owner |
| A-15 | Active-session registry (in-flight backup state) | Integrity state | High | in-memory — `internal/session/session.go` | Agent |
| A-16 | CSRF token (`ebs_csrf` cookie, double-submit) | Session material | Medium | browser cookie — `pkg/api/auth/csrf.go` | N/A |
| A-17 | Login-throttle / lockout state | Security state | Medium | in-memory — `pkg/api/auth/loginlimit.go` | Agent |
| A-18 | Audit / security event log lines | Logs / evidence | Medium | server logs | Agent |
| A-19 | Source repo + CI signing / branch protection | Code / supply chain | High | GitHub `imogenlabs/eightly-backup-server` | Agent |

## Highest-value targets

1. **A-01 master key + A-02 chunks together** — the key and the ciphertext it protects live in the
   same datastore tree. An attacker who reads both gets plaintext backups. Confidentiality rests on
   filesystem isolation + RBAC, not on the keys being held elsewhere (documented residual risk, see `07`).
2. **A-05 ownership map** — the *only* thing standing between tenant A and tenant B's backups. A flaw
   here is a cross-tenant breach (a cross-tenant access flaw).
3. **A-13 admin shell** — a root PTY. Owning an admin session = owning the host = owning every
   datastore on it.
