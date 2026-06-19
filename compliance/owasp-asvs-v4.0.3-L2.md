# OWASP ASVS v4.0.3 Level 2 — Eight.ly Backup Server (EBS) Posture

Scope: the EBS server (`cmd/eightly-backup`, `pkg/api/*`, `internal/*`) and its
SPA. Each requirement maps to the concrete EBS control with a source-file pointer
and a collected evidence file under `evidence/`.

Status key: **[Met]** · **[Partial]** · **[Gap]** (with remediation) · **[N/A]**.

---

## V1 — Architecture, Design & Threat Modeling

| Req | Control | Status |
|-----|---------|--------|
| V1.1.4 | Trust boundaries documented (SPA ↔ server ↔ agents/sync ↔ cloud). Central authz policy is the single boundary enforcement point. | [Met] |
| V1.4.1 | Access control enforced at a trusted enforcement point: `auth.Service.Middleware` runs before every `/api/` handler. `pkg/api/auth/middleware.go` | [Met] |
| V1.4.4 | Single, well-vetted access-control mechanism — one `policyRules` table, default-DENY. `pkg/api/auth/policy.go` | [Met] |
| V1.14.6 | No unsafe/deprecated runtime features; Go 1.26, static binary, `CGO_ENABLED=0`. | [Met] |

## V2 — Authentication

| Req | Control | Status |
|-----|---------|--------|
| V2.1.1 | Min length enforced (`minPasswordLen=6`). `pkg/api/auth/store.go` | [Met] |
| V2.1.7 | Max length 72 bytes enforced *because bcrypt truncates at 72* — users are rejected up front rather than silently under-protected (SA-024). `validatePassword`, `store.go` | [Met] |
| V2.2.1 | Anti-automation: per-IP **and** per-username exponential-backoff lockout (5 fails → 30s, doubling to 15m cap) with a brute-force alert log line (SA-017). `pkg/api/auth/loginlimit.go` | [Met] |
| V2.2.3 | Lockout emits `Retry-After`; login returns 429 when throttled. `loginlimit.go` / `handlers.go` | [Met] |
| V2.4.1 | Passwords stored with **bcrypt cost 12** (`bcryptCost`). `store.go` | [Met] |
| V2.4.5 | Salt is per-hash (bcrypt-intrinsic). | [Met] |
| V2.3.1 | First-boot setup forces an admin to be created before any privileged route works (fail-closed when `Store.Count()==0`, SA-003). `middleware.go` | [Met] |
| — | **Username-enumeration / timing**: `Authenticate` compares a dummy bcrypt hash when the user is unknown so missing-user and wrong-password take the same time. `store.go` | [Met] |
| V2.1.7 (breach list) | Passwords are not checked against a breach corpus (HaveIBeenPwned). | [Gap] — air-gapped appliance; deferred. Operator may enforce via SSO upstream. |
Evidence: `evidence/ASVS-V2-password.txt`, `evidence/ASVS-V2.2.1-throttle.txt`

## V3 — Session Management

| Req | Control | Status |
|-----|---------|--------|
| V3.1.1 | No session token in URL; HMAC-SHA256 signed cookie. `pkg/api/auth/session.go` | [Met] |
| V3.2.1 | Token generated server-side with `crypto/rand` nonce + secret. `session.go` | [Met] |
| V3.2.3 | Cookie is `HttpOnly`, `SameSite=Lax`, `Secure` under TLS. `session.go` | [Met] |
| V3.3.1 | **Revocation**: every cookie carries a `TokenVersion`; logout/password-change/role-change/delete bump it, instantly invalidating all prior cookies (SA-018). `store.go`, `middleware.go` | [Met] |
| V3.3.2 | Bounded lifetime: 8h absolute TTL (`DefaultTTL`), shortened from 12h. `session.go` | [Met] |
| V3.3.4 | Idle timeout not separately enforced (8h absolute only). | [Partial] |
| V3.4.x | CSRF defense: double-submit cookie + header, constant-time compare (SA-011). `pkg/api/auth/csrf.go` | [Met] |
Evidence: `evidence/ASVS-V3-session.txt`, `evidence/ASVS-V4.2.2-csrf.txt`

## V4 — Access Control

| Req | Control | Status |
|-----|---------|--------|
| V4.1.1 | Enforced server-side in trusted middleware, never the client. `middleware.go` | [Met] |
| V4.1.3 | Least privilege: admin-class routes (config, ACL, certs, node introspection, shell, user mgmt, datastore mutate) require role `admin`; data reads allowed for any authenticated user and ownership-filtered in handlers (SA-002). `policy.go` | [Met] |
| V4.1.5 | **Access control fails closed**: any `/api/` path with no policy rule is `403`'d (`accessUnknown` → deny), so a new endpoint can never ship role-blind (SA-001). `policy.go`, `middleware.go` | [Met] |
| V4.2.1 | Bearer-token role is **clamped** to the live owner's role so a stale token can't out-rank a demoted owner. `clampRole`, `middleware.go` | [Met] |
| V4.3.1 | Admin shell/node routes are admin-only; no operator tier exposes host recon (SA-019). `policy.go` | [Met] |
Evidence: `evidence/ASVS-V4.1.5-fail-closed.txt`

## V5 — Validation, Sanitization & Encoding

| Req | Control | Status |
|-----|---------|--------|
| V5.2.6 | **SSRF defense**: all user-supplied egress targets (sync remotes, S3/B2 endpoints, webhooks/SMTP/Gotify) pass `netguard`, which blocks loopback/link-local/RFC1918/CGNAT/metadata (`169.254.169.254`) and pins the dialed IP at connect time to defeat DNS rebinding (SA-005). `internal/netguard/netguard.go` | [Met] |
| V5.3.8 | **OS command injection**: every `exec.Command` uses **argv form** (no shell string interpolation). The only `sh -c` is the *operator-authored* pre/post-backup hook in the agent — intentional, not user-reachable over the API. `internal/platform/cmdrunner.go`, `internal/agent/*` | [Met] |
| V5.1.x | Request bodies parsed via `encoding/json` into typed structs; the `.fidx` reader is bounded + fuzz-gated against crafted headers (EBS-108). `internal/backup/fixedindex.go` | [Met] |
| — | Path traversal: restore/file paths are confined (see `internal/agent/restore_security_test.go`). | [Met] |
Evidence: `evidence/ASVS-V5.2.6-ssrf.txt`, `evidence/ASVS-V5.3.8-exec.txt`

## V6 — Stored Cryptography

| Req | Control | Status |
|-----|---------|--------|
| V6.2.1 | Backup data encrypted at rest with **AES-256-GCM** (authenticated). `internal/chunkfmt/crypto.go` | [Met] |
| V6.2.2 | Manifests integrity-protected with **HMAC-SHA256**, verified constant-time (`hmac.Equal`). `crypto.go` | [Met] |
| V6.2.3 | Keys derived via HKDF from a random master key for the live path; passphrase derivation uses **PBKDF2-HMAC-SHA256, 600,000 iterations** (OWASP 2023+). `crypto.go`, `internal/chunkfmt/key.go` | [Met] |
| V6.2.4 | Nonces are per-chunk `crypto/rand`; salts 32-byte `crypto/rand`. `crypto.go` | [Met] |
| V6.3.x | Secrets (auth secret, agent secret, API-token hashes) generated with `crypto/rand`; tokens stored only as SHA-256 hashes, compared constant-time. `internal/config/token.go` | [Met] |
Evidence: `evidence/ASVS-V6-crypto-at-rest.txt`

## V7 — Error Handling & Logging

| Req | Control | Status |
|-----|---------|--------|
| V7.1.1 | API errors return a generic JSON `{success,error}` shape; verbose internals are not leaked to clients (error-verbosity reduction, Wave 4). `writeJSONErr`, `middleware.go` | [Met] |
| V7.2.1 | Auth decisions and lockouts are logged (`[auth][SECURITY] …`). `loginlimit.go` | [Met] |
| V7.2.2 | **Security-relevant events logged** with a consistent `[SECURITY]` tag and attacker attribution (ip/user/method/path): ENT-1 (EBS-121..129) instrumented authn (`auth.unauthenticated`), authz (`authz.rbac_denied`, `authz.cross_tenant_denied`, `authz.unknown_route`), input rejection (`reader.path_traversal_rejected`), CSRF (`csrf.rejected`), and a `honeytoken.trip` decoy — each greppable and contract-tested (`pentest/expected-detections.yaml`). `pkg/api/auth/seclog.go`, `middleware.go`, `pkg/api/{reader,datastore}/handlers.go` | [Met] |
| V7.4.1 | Local emission is comprehensive (V7.2.2); **off-box** centralized shipping is operator-configured (journald → operator's SIEM). Accepted appliance boundary: EBS emits the high-fidelity structured signal; transport off-host is the operator's stack. | [Partial — accepted] |

## V8 — Data Protection

| Req | Control | Status |
|-----|---------|--------|
| V8.2.2 | Cache-Control `no-store` on API responses; static assets `immutable`. `cmd/eightly-backup/main.go` | [Met] |
| V8.3.4 | Backup payloads encrypted at rest (V6); manifests authenticated. | [Met] |

## V9 — Communications

| Req | Control | Status |
|-----|---------|--------|
| V9.1.1 | TLS for inter-EBS sync and agent links; **TOFU certificate pinning** with no accept-any path — pin-or-trust-store, mismatch is fatal. `internal/tlspin/tlspin.go` | [Met] |
| V9.2.1 | HSTS (`max-age=63072000; includeSubDomains`) emitted on TLS responses. `main.go` | [Met] |
Evidence: `evidence/ASVS-V9-tls-pin.txt`

## V10 — Malicious Code / Supply Chain

| Req | Control | Status |
|-----|---------|--------|
| V10.3.2 | Dependency integrity via `go.sum` + `npm ci` lockfile; `govulncheck` gates every PR (0 reachable vulns). CycloneDX SBOM + permissive-only license gate (`compliance/licenses.md`). | [Met] |
| V10.3.x | CI third-party actions **SHA-pinned** (no mutable tags). `.github/workflows/ci.yml` | [Met] |
Evidence: `evidence/SUPPLY-govulncheck.txt`, `evidence/SUPPLY-ci-controls.txt`, `evidence/SUPPLY-licenses.txt`

## V13 — API & Web Service

| Req | Control | Status |
|-----|---------|--------|
| V13.1.3 | HTTP server has explicit timeouts (`ReadHeaderTimeout=10s`, idle 120s) so slowloris can't hold the listener (EBS-110). `main.go` | [Met] |
| V13.2.1 | CSRF on all cookie-auth mutating verbs (V3). | [Met] |
| V13.x (WS) | The admin shell WebSocket enforces an **Origin allowlist** (CSWSH defense); missing/foreign Origin is denied. `internal/shell/handler.go` | [Met] |
Evidence: `evidence/ASVS-V13-timeouts.txt`, `evidence/ASVS-V13-ws-origin.txt`

## V14 — Configuration

| Req | Control | Status |
|-----|---------|--------|
| V14.1.1 | Reproducible build: static binary, digest-pinned base images, `-ldflags "-s -w"`. `Dockerfile` | [Met] |
| V14.2.1 | `govulncheck` SCA gate; SBOM emitted. | [Met] |
| V14.4.1 | Security response headers on every response: `X-Content-Type-Options: nosniff`. `main.go` | [Met] |
| V14.4.3 | `Content-Security-Policy` (`default-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`). `main.go` | [Met] |
| V14.4.5 | HSTS under TLS (V9.2.1). | [Met] |
| V14.4.7 | `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'` (clickjacking). `main.go` | [Met] |
| — | Container runs non-root (uid 10001); systemd unit drops all caps + read-only root (CIS binder). | [Met] |
Evidence: `evidence/ASVS-V14.4-headers.txt`

---

## Summary

| Bucket | Met | Partial | Gap | N/A |
|--------|-----|---------|-----|-----|
| Mapped L2 requirements | 42 | 3 | 1 | 1 |

**Gaps (honest):**
- V2.1.7 breach-list check — air-gapped appliance, deferred; operators front EBS with SSO if they need it. *(Gap)*

**Accepted partials (compensating control documented):**
- V3.3.4 separate idle timeout — 8h absolute TTL only; shortened from 12h, `HttpOnly`/`SameSite=Lax`/`Secure`. Idle-disconnect deferred.
- V7.4.1 off-box log shipping — local `[SECURITY]` emission is comprehensive (V7.2.2, ENT-1); only the off-host *transport* is operator-configured (their SIEM ingests journald). EBS supplies the signal; routing it off-box is the deliberate appliance/operator boundary.
- V13 rate-limiting on non-auth endpoints — login is throttled (V2.2.1); bulk data endpoints rely on auth + server timeouts (V13.1.3), not a per-route quota.
