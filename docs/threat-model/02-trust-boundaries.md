# Trust Boundaries

Each boundary is a point where data or control crosses from one trust level to another. Protocol +
authentication + the EBS control(s) that defend the crossing are listed. Each control is mapped to threats and
code in `06-control-mapping.md`.

1. **Internet → EBS HTTP server** — Browser/agent reaches the server (`:8007`). Protocol: HTTPS.
   Auth: none at the edge (login/enroll are public). Controls: inbound timeouts
   (`newHTTPServer` ReadHeaderTimeout 10s — slowloris), security headers,
   login throttle (`pkg/api/auth/loginlimit.go`).

2. **Browser → API (authenticated session)** — Protocol: HTTPS + cookies. Auth: `ebs_session`
   HMAC-SHA256 signed cookie (`pkg/api/auth/session.go`, 8h TTL, `TokenVersion` revocation) +
   `ebs_csrf` double-submit. Controls: per-endpoint RBAC (`pkg/api/auth/policy.go`,
   default-deny on unmapped `/api/`), CSRF (`csrf.go`), revocable
   sessions, logout moved behind CSRF.

3. **API client → API (token auth)** — Protocol: HTTPS + `Authorization: Bearer ebs_…`. Auth: SHA256
   token hash + role clamp (`internal/config/token.go` `VerifyAPIToken`, `clampRole` so a token never
   out-ranks its owner). Controls: RBAC, expiry parse fails CLOSED.

4. **Backup agent → server (enrollment)** — Protocol: HTTPS (TLS-pinned). Auth: single-use,
   time-limited enrollment token, hashed at rest, consumed on use (`pkg/api/agents/handlers.go`
   `handleEnroll` → `ConsumeEnrollToken`). Controls: enroll rate limit (10/min/IP,
   `ratelimit.go`), TLS TOFU pin (`internal/tlspin`).

5. **Backup agent → server (backup/restore data plane)** — Protocol: HTTPS (TLS-pinned) + per-agent
   API token. Auth: token + datastore ownership. Controls: datastore owner
   isolation (`AccessibleBy`, 404-not-403), chunk digest verify, manifest HMAC,
   agent-side restore path confinement + manifest-signature verify.

6. **Tenant ↔ tenant (within one server)** — The hard multi-tenant boundary. No protocol — it is an
   authorization boundary inside the process. Auth: `Config.Owner` vs caller userID. Controls:
   fail-closed empty store, `Config.AccessibleBy`, every datastore
   sub-resource (jobs/sync/verify/prune-gc/tasks) routed through `authorizedGet`, returning 404 to
   non-owners so existence doesn't leak. Each datastore has its own master key (A-01), so even a
   filesystem read of tenant B's chunks without B's key yields ciphertext.

7. **Server → cloud offsite (S3) / remote sync peer** — Protocol: HTTPS to attacker-influenceable
   hostnames. Auth: stored S3/remote secret. Controls: netguard SSRF egress guard with
   dial-time DNS-rebind pinning (`internal/netguard` `Dialer`/`CheckIP`), TLS pin on sync
   (`internal/syncengine/client.go`), target secrets encrypted at rest (`enc:v1:`,
   `internal/config/secret.go`).

8. **Server → notification sinks (SMTP / webhook / Gotify)** — Protocol: SMTP / HTTPS to
   user-configured hosts. Auth: SMTP creds / webhook token. Controls: netguard on
   webhooks, SMTP routed through a netguard-checked, dial-time-pinned connection
   (`internal/notify` `dialSMTP`), closing the rebind window the old `smtp.SendMail` re-dial left open.

9. **Admin → host (web shell)** — Protocol: WebSocket (root PTY). Auth: **admin role required** +
   strict same-origin Origin check (`internal/shell/handler.go` `checkOrigin`). Controls:
   shell admin-gating + origin enforcement. This is the most privileged crossing in the system.

10. **Server → datastore filesystem** — Protocol: filesystem r/w. Auth: OS permissions + per-datastore
    key. Controls: backup_id charset + path-confinement before `MkdirAll`,
    chunk/session encryption at rest, GC/prune are session-aware (won't delete in-flight
    data), config crash-recovery (live → `.bak` → `.tmp`).

11. **CI runner → GitHub / registry** — Protocol: HTTPS + OIDC. Auth: GitHub OIDC. Controls:
    SHA-pinned Actions, CI security gate (govulncheck/gosec/fuzz),
    pinned Go toolchain, non-root container image.
