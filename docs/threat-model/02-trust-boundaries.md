# Trust Boundaries

Each boundary is a point where data or control crosses from one trust level to another. Protocol +
authentication + the EBS control(s) that defend the crossing are listed. Control IDs (EBS-72..119)
trace to `06-control-mapping.md`.

1. **Internet → EBS HTTP server** — Browser/agent reaches the server (`:8007`). Protocol: HTTPS.
   Auth: none at the edge (login/enroll are public). Controls: **EBS-110** inbound timeouts
   (`newHTTPServer` ReadHeaderTimeout 10s — slowloris), **EBS-81** security headers, **EBS-89**
   login throttle (`pkg/api/auth/loginlimit.go`).

2. **Browser → API (authenticated session)** — Protocol: HTTPS + cookies. Auth: `ebs_session`
   HMAC-SHA256 signed cookie (`pkg/api/auth/session.go`, 8h TTL, `TokenVersion` revocation) +
   `ebs_csrf` double-submit. Controls: **EBS-72** per-endpoint RBAC (`pkg/api/auth/policy.go`,
   default-deny on unmapped `/api/`), **EBS-82/EBS-103** CSRF (`csrf.go`), **EBS-88** revocable
   sessions, **EBS-119** logout moved behind CSRF.

3. **API client → API (token auth)** — Protocol: HTTPS + `Authorization: Bearer ebs_…`. Auth: SHA256
   token hash + role clamp (`internal/config/token.go` `VerifyAPIToken`, `clampRole` so a token never
   out-ranks its owner). Controls: **EBS-72** RBAC, **EBS-113** expiry parse fails CLOSED.

4. **Backup agent → server (enrollment)** — Protocol: HTTPS (TLS-pinned). Auth: single-use,
   time-limited enrollment token, hashed at rest, consumed on use (`pkg/api/agents/handlers.go`
   `handleEnroll` → `ConsumeEnrollToken`). Controls: **EBS-90** enroll rate limit (10/min/IP,
   `ratelimit.go`), **EBS-78** TLS TOFU pin (`internal/tlspin`).

5. **Backup agent → server (backup/restore data plane)** — Protocol: HTTPS (TLS-pinned) + per-agent
   API token. Auth: token + datastore ownership. Controls: **EBS-73/EBS-109** datastore owner
   isolation (`AccessibleBy`, 404-not-403), **EBS-76** chunk digest verify, **EBS-77** manifest HMAC,
   **EBS-106** agent-side restore path confinement + manifest-signature verify.

6. **Tenant ↔ tenant (within one server)** — The hard multi-tenant boundary. No protocol — it is an
   authorization boundary inside the process. Auth: `Config.Owner` vs caller userID. Controls:
   **EBS-74** fail-closed empty store, **EBS-73** `Config.AccessibleBy`, **EBS-109** every datastore
   sub-resource (jobs/sync/verify/prune-gc/tasks) routed through `authorizedGet`, returning 404 to
   non-owners so existence doesn't leak. Each datastore has its own master key (A-01), so even a
   filesystem read of tenant B's chunks without B's key yields ciphertext.

7. **Server → cloud offsite (S3) / remote sync peer** — Protocol: HTTPS to attacker-influenceable
   hostnames. Auth: stored S3/remote secret. Controls: **EBS-79** netguard SSRF egress guard with
   dial-time DNS-rebind pinning (`internal/netguard` `Dialer`/`CheckIP`), **EBS-78** TLS pin on sync
   (`internal/syncengine/client.go`), **EBS-84** target secrets encrypted at rest (`enc:v1:`,
   `internal/config/secret.go`).

8. **Server → notification sinks (SMTP / webhook / Gotify)** — Protocol: SMTP / HTTPS to
   user-configured hosts. Auth: SMTP creds / webhook token. Controls: **EBS-79** netguard on
   webhooks, **EBS-111** SMTP routed through a netguard-checked, dial-time-pinned connection
   (`internal/notify` `dialSMTP`), closing the rebind window the old `smtp.SendMail` re-dial left open.

9. **Admin → host (web shell)** — Protocol: WebSocket (root PTY). Auth: **admin role required** +
   strict same-origin Origin check (`internal/shell/handler.go` `checkOrigin`). Controls: **EBS-90/96**
   shell admin-gating + origin enforcement. This is the most privileged crossing in the system.

10. **Server → datastore filesystem** — Protocol: filesystem r/w. Auth: OS permissions + per-datastore
    key. Controls: **EBS-112** backup_id charset + path-confinement before `MkdirAll`, **EBS-75**
    chunk/session encryption at rest, **EBS-107** GC/prune are session-aware (won't delete in-flight
    data), **EBS-114** config crash-recovery (live → `.bak` → `.tmp`).

11. **CI runner → GitHub / registry** — Protocol: HTTPS + OIDC. Auth: GitHub OIDC. Controls:
    **EBS-86** SHA-pinned Actions, **EBS-97/100/101** CI security gate (govulncheck/gosec/fuzz),
    **EBS-87** pinned Go toolchain, **EBS-85** non-root container image.
