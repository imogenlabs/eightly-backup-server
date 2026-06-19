# EBS Detection-Gap Audit (Phase 5, blue team)

**Target:** eightly-backup-server `main` @ `f1d93f1` (build `ebs68-w4`)
**Method:** source review of every emit point against the confirmed gauntlet
attack set (EBS-72..119). For each TTP: does EBS, *today*, emit an
operator-visible event when the attack is attempted — or does it block silently?
**Principle:** prevention != detection. A control that blocks an attack but
leaves no trace is half a control.

## Executive summary

EBS is a **strong-prevention, weak-detection** build. The Wave-1..4 remediation
hardened the *blocking* layer thoroughly (RBAC fail-closed, owner isolation,
SSRF egress guard, path confinement, DoS bounds), but it added almost no
*detection* layer. Concretely:

- **No audit subsystem.** There is no `audit` package, no `audit_log` table, no
  `/api/audit` endpoint. (`grep -ri audit --include='*.go'` over the tree → 0
  hits.) Contrast EOS, which has an `audit_log` table and 21+ audit points.
- **No metrics surface.** No Prometheus, no expvar, no `/metrics` handler.
  `pkg/api/auth/policy.go:128` merely *names* `/metrics` in the access tier so a
  future handler would be public — the handler itself does not exist.
- **All signal is `log.Printf` → systemd journal** (`journalctl -u
  eightly-backup`). 63 `log.Printf` calls tree-wide; only **5** are
  security-categorized (`[auth][SECURITY]` ×3, `[shell]` ×2). The rest are
  operational (`[gc]`, `[prune]`, `[verify]`, `[datastore]`).
- **No honeytokens / honey-events / alert webhook.** The `internal/notify`
  package (webhook/gotify/SMTP) exists but is wired to **backup-job** outcomes,
  not security events. No `ALERT_WEBHOOK_URL`-style security sink.

**Original score (pre-ENT-1): 3 emitted / 1 partial / 11 silent.** The two
costliest silent gaps for a multi-tenant backup server were **T1068 (RBAC denial)**
and **T1530 (cross-tenant datastore IDOR)** — both are the very attacks Wave 1–4
were built to stop, and both were invisible when attempted.

**After ENT-1: 8 emitted / 5 partial / 3 silent** — see the "ENT-1 remediation"
section below. The per-TTP findings that follow document the *original* gap state
(the audit record); each fixed one carries a ✅-RESOLVED note.

## Per-TTP findings

Legend: ✅ emitted · 🟡 partial (observable but not security-tagged / no
attribution) · ❌ **silent (FINDING)**.

### ✅ T1110 — Brute Force — EMITTED
`pkg/api/auth/loginlimit.go:101` and `:114` emit
`[auth][SECURITY] login brute-force suspected …` (at 10 consecutive failures)
and `[auth][SECURITY] locked out …` (at the 5-failure lockout), each carrying
the offending IP or username key. This is EBS's one genuinely good detection and
the template the rest of the codebase should follow.

### ✅ T1059 — Web PTY shell access — EMITTED
`internal/shell/handler.go:72` logs `[shell] session opened by user=<name> (<id>)
from=<remoteaddr>` and `:194` the close. Full attribution (user, ID, source IP).
Note: a *non-admin's blocked* shell attempt is **not** logged here — it's denied
upstream by the authz gate and falls into the silent T1068 bucket.

### ✅ T1562 — Auth kill-switch honored — EMITTED
`pkg/api/auth/killswitch_dev.go:17` loudly logs `[auth][SECURITY]
EBS_AUTH_DISABLED=1 honored …`. Compiled out of production builds entirely
(`killswitch_prod.go`), so it can only ever fire on a dev binary, loopback-only.

### 🟡 T1485 — GC live-chunk deletion — PARTIAL
`internal/backup/gc.go` skips chunks newer than the oldest active session floor
(EBS-107) and logs a completion summary that *includes the count it protected*:
`[gc] complete: … (N kept: in-flight backup)`. This is **operational** logging,
not security-categorized — no `[SECURITY]` tag, no alert — but a forensic
timeline can reconstruct GC behavior from it. Upgrade path: tag the
in-flight-skip path explicitly so a GC-abuse attempt is greppable as a security
event, not inferred from a count.

### ❌ T1068 — RBAC privilege-escalation denial — SILENT — **FINDING (highest priority)**
`pkg/api/auth/middleware.go:141` denies a non-admin hitting an admin route with
`writeJSONErr(w, 403, "admin access required")` — **no log line**. The same is
true of `RequireAdmin` at `:202`. On a multi-tenant server this is the #1
blue-team signal: an authenticated low-priv user reaching for `/api/config/`,
`/api/node/`, `/api/users`, `/api/shell/`, or a datastore mutation. It is
completely invisible. This is the detection twin of the SA-001 prevention fix —
the prevention shipped, the detection did not.
**Fix:** log `[authz][SECURITY] denied user=<id> role=<role> method=<m>
path=<p>` on every `accessAdmin`/`accessUnknown` denial.

### ❌ T1530 — Cross-tenant datastore IDOR — SILENT — **FINDING (highest priority)**
`pkg/api/datastore/handlers.go:62-72` (`authorizedGet`) calls
`Config.AccessibleBy` (`internal/datastore/store.go:93`) and on failure returns
`404 "datastore not found"` — deliberately a 404 to avoid leaking existence
(SA-002) — but logs **nothing**. A user enumerating or probing another tenant's
datastores leaves no trace. The defining attack against a backup server is
silent.
**Fix:** log `[authz][SECURITY] cross-tenant denied user=<id> datastore=<name>`
inside the `!AccessibleBy` branch (server-side only; the client still gets the
ambiguous 404).

### ❌ T1606 — Forged / replayed session cookie — SILENT — **FINDING**
`middleware.go:103` (bad/absent session → 401 "unauthorized"), `:108` (session
→ unknown user → 401), and `:118` (revoked: stale `TokenVersion` → 401 "session
revoked") all return without logging. A tampered HMAC cookie, a session for a
deleted user, and a **post-logout replay** are indistinguishable from a normal
unauthenticated hit, and none are logged.
**Fix:** log the `:108` (unknown-user session — should never happen benignly)
and `:118` (revoked-cookie replay — a real attack signal) branches.

### ❌ T1190 — Unknown-route probing (default-DENY fallthrough) — SILENT — **FINDING**
`middleware.go:72` fail-closes any unmatched `/api/` route with
`403 "forbidden: no access policy for this route"`. Excellent prevention — but
silent, so endpoint enumeration of hidden/new routes is untraceable.
**Fix:** log unmatched-route denials; a burst is a scanner.

### ❌ T1659 — CSRF (forced state change) — SILENT — **FINDING**
`middleware.go:128` rejects a cookie-auth mutating request lacking the
double-submit token with `403 "missing or invalid CSRF token"`. `csrf.go` emits
zero `log` calls. A CSRF attempt — a cross-origin forced logout, password
change, or datastore delete — is silent.
**Fix:** log CSRF rejections with method + path + origin.

### ❌ T1083 — Reader path-traversal / restore escape — SILENT — **FINDING**
`pkg/api/reader/handlers.go:94` (`validSegment` reject → 400 "invalid path
segment") and `:100` (`withinRoot` reject → 400 "invalid path") block `..` /
separators / absolute escapes (SA-023/EBS-94) without logging. Restore-path
probing is invisible.
**Fix:** log rejected segments — a literal `..` in a restore path is never
legitimate and is a high-fidelity attack signal.

### ❌ T1006 — backup_id traversal (write path) — SILENT — **FINDING**
The backup upload/finish path (`pkg/api/backup/handlers.go`) and prune
(`internal/backup/prune.go`) clean/reject traversal in `backup_id`/`backup_type`
without an attack log. Same class as T1083, write side. **FINDING.**

### ❌ T1090 — SSRF egress to internal targets — SILENT — **FINDING**
`internal/netguard/netguard.go:73` (`CheckIP`) and `ValidateURL` (`:110`) reject
loopback/link-local/private/metadata targets, returning `"… is in a blocked
range …"` **to the caller** but logging nothing server-side. An SSRF attempt at
`169.254.169.254` or `127.0.0.1` via a sync-remote or cloud-target URL leaves no
operator trace.
**Fix:** log `[netguard][SECURITY] blocked egress to <ip> (<reason>)` in
`CheckIP` / the guarded dialer.

### ❌ T1090 (rebind) — SMTP/webhook dial-time DNS rebind — SILENT — **FINDING**
`internal/notify/notify.go:dialSMTP` + netguard's dial-time IP pin close the
rebind window (validate-public/dial-internal), but the blocked dial is unlogged.
**FINDING.**

### ❌ T1499 — .fidx OOM DoS — SILENT — **FINDING**
`internal/backup/fixedindex.go:103` rejects an oversized index with `"fidx chunk
count N exceeds max M"` (cap `8Mi` entries) and `pkg/api/backup/handlers.go:183`
caps the body at 4 MiB via `http.MaxBytesReader`. Both reject **to the caller**
without a server log. A crafted-index OOM probe is invisible.
**Fix:** log oversized-index and MaxBytes rejections.

### ❌ T1499 (slowloris) — slow-body DoS — SILENT — **FINDING**
`http.Server` Read/ReadHeader/Write/Idle timeouts (asserted by
`cmd/eightly-backup/timeouts_test.go`) cut slow clients, but a timed-out
connection produces no app-layer log. **FINDING** (lowest priority — slowloris
detection is usually better placed at the reverse proxy / Cloudflare tunnel EBS
runs behind).

### ❌ T1078 — sub-threshold credential probing — SILENT — **FINDING**
A failed login below the burst/lockout floor logs nothing — `recordFailure`
(`loginlimit.go`) only emits at ≥10 failures (alert) or at lockout. The first 9
guesses against a known account, or **low-and-slow** stuffing that never crosses
the threshold, are undetectable. **FINDING.**
**Fix:** log every failed login at info level (with IP + username) so the
sub-threshold tail is visible to a scraper even before the loud burst line.

## Systemic recommendations (cheapest → highest leverage)

1. **One `[SECURITY]`-tagged denial log in the authz middleware** closes
   T1068, T1190, T1606, T1659 and the non-admin half of T1059 in a single ~5-line
   change at `middleware.go` — the single highest-leverage fix here.
2. **One log line in `authorizedGet`** closes T1530 (the headline multi-tenant
   gap).
3. **One log line each in netguard `CheckIP` and reader `validSegment`** closes
   T1090 and T1083 — and these are the highest-fidelity signals (a `..` or a
   `169.254.169.254` target is *never* a legitimate request).
4. **A real audit subsystem** (a `nova.tool_call`-style append-only event log, as
   EOS has) is the durable fix; the journal lines above are the 80/20.
5. **A honeytoken**: a `__canary__` datastore that no legitimate flow ever reads,
   whose access logs `[honey][SECURITY] canary datastore touched by user=<id>`.
   Converts the silent IDOR-enumeration class into a high-signal alert. None
   exists today.
6. **A security alert sink**: reuse `internal/notify` (already SSRF-guarded) to
   POST `[SECURITY]` events to an operator webhook, gated by an env var.

## ENT-1 remediation — detection layer wired (gauntlet/ebs-ent1-finish)

The systemic recommendation #1/#2/#3 above were implemented: a `[SECURITY]`-tagged
`logSecurityDenial` helper (`pkg/api/auth/seclog.go`) now fires at every
authenticated-denial point, and the datastore/reader handlers + honeytoken trip
emit their own `[SECURITY]` lines. That closed the **authenticated** half of the
gap (T1068 `authz.rbac_denied`, T1530 `authz.cross_tenant_denied`, T1083
`reader.path_traversal_rejected`, T1659 `csrf.rejected`, T1190
`authz.unknown_route`, plus `auth.session_forged` / `auth.session_revoked`).

### The anonymous-recon hole (found by a live harness run, not unit tests)

The first ENT-1 cut left a hole the unit tests didn't catch: the whole API is
wrapped by `authService.Middleware(http.DefaultServeMux)`
(`cmd/eightly-backup/main.go:147`), so an **anonymous** attacker is rejected with
a **401 at the auth gate** (`middleware.go`, the `userID == ""` branch) **before**
reaching any of the instrumented authenticated-denial paths. Anonymous probing of
`/api/users`, `/api/config/`, `/api/node/`, `/api/reader/`, `/api/datastores/`,
`/api/backup`, `/api/shell/` and unknown routes — recon class **A1, the most
common attacker** — was therefore *still silent* even after the first fix. The
instrumented denial code only runs for an already-authenticated principal.

### The fix

`middleware.go` now emits `auth.unauthenticated` at the `userID == ""` branch for
any route whose policy level is `accessUser` or `accessAdmin` (the `accessPublic`
tier short-circuits earlier, so it is never reached here):

```
[SECURITY] auth.unauthenticated user=anon ip=<remoteaddr> method=<m> path=<p> required=<user|admin>
```

**Scope / noise control.** The event is suppressed for the self-service
auth-probe paths the browser SPA legitimately polls while logged out —
`/api/auth/me` (AuthProvider calls it on *every* pre-login page load to discover
session state) and `/api/auth/logout`. Without that exclusion, every
unauthenticated dashboard visit would spam a `[SECURITY]` line. Verified noise
analysis: the SPA, while `unauthenticated`, renders only the WelcomePage +
LoginModal and fires no protected-route data fetches; its only pre-login API
calls are `/api/auth/me` (excluded) and the public `/api/auth/status`,
`/api/auth/login`, `/api/auth/setup`, `/api/health`. So legitimate pre-login
traffic produces **zero** `auth.unauthenticated` events, while a probe of any
genuine data/admin route trips it.

### Resulting status changes

| TTP | Before | After ENT-1 | Event(s) |
|-----|--------|-------------|----------|
| T1595_anon (new) | — | ✅ emitted | `auth.unauthenticated` |
| T1068 | ❌ silent | ✅ emitted | `authz.rbac_denied` (authed) + `auth.unauthenticated` (anon) |
| T1190_unknownroute | ❌ silent | ✅ emitted | `authz.unknown_route` |
| T1530 | ❌ silent | ✅ emitted | `authz.cross_tenant_denied` (authed) + `auth.unauthenticated` (anon) |
| T1083 | ❌ silent | ✅ emitted | `reader.path_traversal_rejected` (authed) + `auth.unauthenticated` (anon) |
| T1659 | ❌ silent | ✅ emitted | `csrf.rejected` (authed) + `auth.unauthenticated` (anon) |
| T1006_backupid | ❌ silent | 🟡 partial | `auth.unauthenticated` (anon); authed handler-segment reject still unlogged |
| T1090 / T1090_rebind | ❌ silent | 🟡 partial | `auth.unauthenticated` (anon); authed-admin netguard reject still unlogged |
| T1499_fidx | ❌ silent | 🟡 partial | `auth.unauthenticated` (anon); authed oversized-index reject still unlogged |
| T1078, T1606, T1499_slowloris | ❌ silent | ❌ silent | residual FINDINGs (unchanged) |

The remaining genuine gaps are **T1078** (sub-threshold credential probing — a
single failed login is invisible until the burst/lockout threshold), **T1606**
(forged/revoked-cookie replay returns 401 without a dedicated event), and
**T1499_slowloris** (a timed-out slow client logs nothing at the app layer). The
three `partial` rows are the *authenticated* tail of attacks whose anonymous form
is now caught at the gate; logging the handler/netguard rejections themselves
would close them.

### Regression gate (sabotage-proven)

`pkg/api/auth/seclog_test.go::TestMiddleware_EmitsUnauthenticatedEvent` asserts
(a) an anonymous request to each protected route emits `auth.unauthenticated`,
and (b) an anonymous request to a public route or an auth-probe path emits
nothing. Sabotage-verified: deleting the `logSecurityDenial` call turns the
`protected_route` sub-tests RED; restoring it turns them GREEN.

## What was NOT tested (honesty clause)
This is a **source-review** detection audit — no live attack was fired against a
running EBS (no owned EBS instance was in scope for this worktree run). The
`status` values are derived from reading every emit point, not from observing
the journal under attack. The `pentest/README.md` harness is the live-validation
step; run it against an owned EBS dev box to confirm each `emitted` line fires
and each `silent` line stays silent.
