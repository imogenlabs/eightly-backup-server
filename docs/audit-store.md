# Durable tamper-evident audit store

EBS emits `[SECURITY]` events at every silent enforcement point (anonymous
probes, RBAC denials, CSRF rejections, revoked-cookie replays, honeytoken trips
— see `pkg/api/auth/seclog.go`). Before this store existed they went **only** to the systemd
journal, which is volatile (rotated, host-local) and trivially editable by root —
so it can't be relied on for after-the-fact forensics or to prove no event was
removed.

The audit store adds a **durable, queryable, hash-chained** audit store alongside the
journal. The journal logging is unchanged; the store is additive.

## Where it lives

- SQLite DB at `/var/lib/eightly-backup/audit.db` (override with
  `EBS_AUDIT_DB_PATH`), `modernc.org/sqlite`, WAL mode, single connection —
  matching the chunk-index store's settings.
- Package `internal/audit` owns the store; `pkg/api/audit` is the admin-only HTTP
  surface.

## Hash chain (tamper-evidence)

Each `audit_log` row carries `prev_hash` and `row_hash`. `row_hash` is
`SHA-256(prev_hash ‖ id ‖ timestamp ‖ event ‖ severity ‖ user ‖ ip ‖ method ‖
path ‖ reason)`, with a `\x1e` unit separator between fields so content can't be
shifted across boundaries. Because every row binds the prior row's hash:

- **Altering** any field of a row makes its recomputed `row_hash` differ from the
  stored one.
- **Deleting** or **reordering** an interior row makes the following row's
  `prev_hash` no longer match the new prior row.

`VerifyAuditChain()` walks the table in `id` order and reports `OK=false` with the
first offending row id and a reason on any break.

### Backward compatibility

The chain anchors from the **current tip**. Rows written before this feature (no
`row_hash`) are treated as a genesis prefix and skipped by the verifier; chaining
validates from the first hash-bearing row onward. So enabling the audit store on an
existing box is safe — no migration, no false "tampered" verdict.

## Admin-only API

Both endpoints require role `admin` (enforced centrally — `/api/audit/` is mapped
to `accessAdmin` in `pkg/api/auth/policy.go`):

- `GET /api/audit/log?limit=N` — most recent events, newest first (default 100,
  capped at 1000).
- `GET /api/audit/verify` — runs `VerifyAuditChain`; `200` with `{"ok":true,...}`
  when intact, `{"ok":false,"brokenAtId":N,"brokenReason":"..."}` when tampering
  is detected.

## Failure behavior

Recording is best-effort and never affects an enforcement decision: a nil/failed
store logs `[audit] record failed ...` and moves on, and the journal line is
always written first. If the DB can't be opened at startup the server still boots
(the API returns `503`) — durable audit is a safety net, not a gate on traffic.
