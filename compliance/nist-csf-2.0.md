# NIST Cybersecurity Framework 2.0 — Eight.ly Backup Server (EBS) Posture

Maps EBS controls to the six CSF 2.0 functions (Govern, Identify, Protect, Detect,
Respond, Recover). EBS is a self-hosted backup appliance; many GV/RS/RC outcomes
are **operator-owned** by design and marked as such. We are honest below: EBS is
strong on **Protect**, reasonable on **Identify**, and — after the ENT-1/ENT-2
detection work (EBS-121..129) — has a **working Detect/Respond floor** (structured
`[SECURITY]` events, a honeytoken, an expected-detections harness, and an IR
runbook). The one true residual Detect gap is automated correlation/alerting,
which stays operator-owned.

Status key: **[Met]** · **[Partial]** · **[Gap]** · **[Operator]** (operator-owned by design).

## GOVERN (GV)

| Outcome | EBS posture | Status |
|---------|-------------|--------|
| GV.OC — Organizational context | OSS/product; mission is operator's. | [Operator] |
| GV.RM — Risk management strategy | Residual-risk register lives with the threat-model deliverable (Phase 6); this binder is the compliance evidence half. | [Partial] |
| GV.SC-01 — Supply-chain risk program | `go.sum` + lockfile integrity, `govulncheck` PR gate, CycloneDX SBOM, permissive-only license gate (`licenses.md`), SHA-pinned CI actions. | [Met] |
| GV.SC-04 — Suppliers known | Full dependency inventory in `sbom.cdx.json` (28 modules, all MIT/BSD/Apache). | [Met] |

## IDENTIFY (ID)

| Outcome | EBS posture | Status |
|---------|-------------|--------|
| ID.AM-01 — Hardware/software inventory | SBOM enumerates every dependency with version + license + hash. `compliance/sbom.cdx.json` | [Met] |
| ID.AM-02 — Software platforms inventoried | Single Go binary + SPA; base images digest-pinned. `Dockerfile` | [Met] |
| ID.AM-08 — Data classified | Backup payloads = sensitive; encrypted at rest (PR.DS-01). | [Met] |
| ID.RA-01 — Vulnerabilities identified | `govulncheck ./...` on every PR (0 reachable today). `evidence/SUPPLY-govulncheck.txt` | [Met] |
| ID.RA-05 — Threats prioritized | Per the threat-model deliverable (Phase 6); SA-001..030 audit set drove the Wave 1–4 fixes. | [Partial] |

## PROTECT (PR) — the strong function

| Outcome | EBS posture | Status |
|---------|-------------|--------|
| PR.AA-01 — Identities managed | Local user store; bcrypt-12 hashes; per-user `TokenVersion` for revocation. `pkg/api/auth/store.go` | [Met] |
| PR.AA-03 — Users authenticated | HMAC-signed session cookies + bearer API tokens (SHA-256 hashed, constant-time, expiry). `session.go`, `internal/config/token.go` | [Met] |
| PR.AA-05 — Access enforced (least privilege, fail-closed) | Central default-DENY policy; admin-class routes role-gated; bearer role clamped to owner (SA-001/002/019). `pkg/api/auth/policy.go` | [Met] |
| PR.AA-05 (anti-automation) | Per-IP + per-username login lockout with backoff (SA-017). `loginlimit.go` | [Met] |
| PR.DS-01 — Data at rest protected | AES-256-GCM chunks + HMAC-SHA256 manifests + PBKDF2-600k. `internal/chunkfmt/crypto.go` | [Met] |
| PR.DS-02 — Data in transit protected | TLS + TOFU cert pinning, no accept-any path. `internal/tlspin/tlspin.go` | [Met] |
| PR.PS-01 — Config hardening baseline | Security headers + CSP + HSTS; hardened systemd unit (caps dropped, RO root); non-root container. `cmd/eightly-backup/main.go`, `deploy/eightly-backup.service` | [Met] |
| PR.PS-02 — Software maintained | `govulncheck` gate + SBOM + dependency-freshness tracking (`update-cadence.md`). | [Met] |
| PR.IR-01 — Networks/SSRF protected | `netguard` egress guard blocks internal/metadata targets, pins dial-time IP. `internal/netguard/netguard.go` | [Met] |
| PR.IR-01 (DoS) | HTTP server timeouts (slowloris) + bounded/fuzz-gated `.fidx` reader. `main.go`, `internal/backup/` | [Met] |

## DETECT (DE)

| Outcome | EBS posture | Status |
|---------|-------------|--------|
| DE.CM-01 — Networks/services monitored | No built-in network monitoring; operator runs their own (firewall/IDS in front). | [Operator] |
| DE.CM-03 — Personnel/access activity monitored | ENT-1 (EBS-121..129) instrumented the access-control paths: every authn/authz decision now emits a structured, greppable `[SECURITY]` event — `auth.unauthenticated` (anon probe of a protected route), `authz.rbac_denied` (low-priv hits admin route), `authz.cross_tenant_denied` (IDOR), `authz.unknown_route` (endpoint enum), `reader.path_traversal_rejected`, `csrf.rejected`, plus the existing brute-force/lockout lines. `pkg/api/auth/seclog.go`, `middleware.go`, `loginlimit.go`, `pkg/api/{reader,datastore}/handlers.go`. Shipping to journald (no proprietary SIEM); off-box forwarding is operator-configured. | [Met] |
| DE.AE-02 — Events analyzed | No built-in correlation/anomaly engine; events land in journald and analysis is operator-side (their SIEM). This stays a deliberate appliance boundary, not a regression. | [Gap] |
| DE.AE-06 — Detections shared/alerted | ENT-1 added a `__canary__` honeytoken datastore that emits `honeytoken.trip severity=high` on any access (`pkg/api/auth/seclog.go:LogHoneytokenTrip`), and the confirmed attack set is mapped to its required event in `pentest/expected-detections.yaml` with a CI-graded harness (`pentest/harness/run.sh --assert-detections`, mode-aware per EBS-130). Operator-side alert *routing* (webhook/Gotify on those events) is still operator-configured. `pentest/`, `docs/audit/EBS-detection-gap.md` | [Met] |

**Detect residual (operator-owned):** event *correlation* and *alert routing* are
the operator's SIEM responsibility — EBS emits the high-fidelity structured
signal (DE.CM-03, DE.AE-06) and ships it to journald; ingesting, correlating, and
paging on it is the operator's stack. The DE.AE-02 gap is that deliberate boundary.

## RESPOND (RS)

| Outcome | EBS posture | Status |
|---------|-------------|--------|
| RS.MA-01 — Incident response plan executed | `docs/INCIDENT-RESPONSE.md` ships an EBS-specific runbook (detect → triage → contain → eradicate → recover → post-mortem) with the concrete commands: key facts (unit, binary, rollback paths, config/data roots), the journal queries that surface each `[SECURITY]` event, and the containment levers below. | [Met] |
| RS.AN — Incidents analyzed | Operator-side from the journald `[SECURITY]` event stream (now structured per ENT-1); the runbook lists the exact `journalctl` greps per event class. | [Operator] |
| RS.MI-01 — Incidents contained | Session revocation (`BumpTokenVersion`), API-token disable, the auth kill-switch, and binary rollback are now tied together as a documented containment playbook in `docs/INCIDENT-RESPONSE.md` (the missing "playbook ties them together" piece is closed). | [Met] |
| RS.CO — Coordination/disclosure | `SECURITY.md` provides a vuln-intake / coordinated-disclosure flow. | [Met] |

## RECOVER (RC)

| Outcome | EBS posture | Status |
|---------|-------------|--------|
| RC.RP-01 — Recovery plan executed | EBS *is* the backup/restore tool; restore path is tested (`internal/agent/restore*.go`). A documented DR drill of EBS-restoring-itself is not recorded. | [Partial] |
| RC.CO — Recovery communicated | Operator-owned. | [Operator] |

---

## Summary

| Function | Met | Partial | Gap | Operator |
|----------|-----|---------|-----|----------|
| Govern   | 2 | 2 | 0 | 1 |
| Identify | 4 | 2 | 0 | 0 |
| Protect  | 12 | 0 | 0 | 0 |
| Detect   | 2 | 0 | 1 | 1 |
| Respond  | 3 | 0 | 0 | 1 |
| Recover  | 0 | 1 | 0 | 1 |

**Verdict:** Protect is comprehensive and evidenced. Identify is solid (SBOM-backed).
Detect and Respond — historically the weak spots — were materially closed by the
ENT-1/ENT-2 detection work (EBS-121..129): EBS now emits structured `[SECURITY]`
events on every access-control decision, ships a `__canary__` honeytoken, grades
itself against an expected-detections harness, and carries an EBS-specific IR
runbook. The single remaining Detect gap (DE.AE-02) is automated event
*correlation/anomaly analysis* — a deliberate appliance boundary delegated to the
operator's SIEM, with EBS supplying the high-fidelity signal to ingest.
