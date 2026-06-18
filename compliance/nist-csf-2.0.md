# NIST Cybersecurity Framework 2.0 — Eight.ly Backup Server (EBS) Posture

Maps EBS controls to the six CSF 2.0 functions (Govern, Identify, Protect, Detect,
Respond, Recover). EBS is a self-hosted backup appliance; many GV/RS/RC outcomes
are **operator-owned** by design and marked as such. We are honest below: EBS is
strong on **Protect**, reasonable on **Identify**, and **thin on Detect and
Respond** — those are the next investment, not a claimed strength.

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

## DETECT (DE) — THIN (honest)

| Outcome | EBS posture | Status |
|---------|-------------|--------|
| DE.CM-01 — Networks/services monitored | No built-in network monitoring; operator runs their own (firewall/IDS in front). | [Operator] |
| DE.CM-03 — Personnel/access activity monitored | Auth failures and lockouts emit `[auth][SECURITY]` log lines an operator can scrape; **there is no built-in audit-event store, SIEM feed, or alerting pipeline.** This is the headline gap. `loginlimit.go` | [Partial] |
| DE.AE-02 — Events analyzed | No correlation/anomaly engine. Logs go to journald; analysis is operator-side. | [Gap] |
| DE.AE-06 — Detections shared/alerted | A brute-force burst log line exists; no honeytokens, no expected-detections harness, no alert routing. (Phase 5 — not yet built for EBS.) | [Gap] |

**Detect remediation (next investment):** structured audit-event log with a hash
chain; an `expected-detections` map (every confirmed attack → the event it must
emit); optional webhook/Gotify alert on lockout + privilege-change events.

## RESPOND (RS) — THIN (honest)

| Outcome | EBS posture | Status |
|---------|-------------|--------|
| RS.MA-01 — Incident response plan executed | **No EBS-specific incident-response runbook ships in this branch** (Phase 5 deliverable, not yet authored for EBS). | [Gap] |
| RS.AN — Incidents analyzed | Operator-side from journald logs. | [Operator] |
| RS.MI-01 — Incidents contained | Session revocation (`BumpTokenVersion`), API-token disable, and the kill-switch give an operator real containment levers — but no documented playbook ties them together. | [Partial] |
| RS.CO — Coordination/disclosure | `SECURITY.md` provides a vuln-intake / coordinated-disclosure flow. | [Met] |

**Respond remediation:** author `docs/INCIDENT-RESPONSE.md` (detect → triage →
contain → eradicate → recover → post-mortem) with the concrete EBS commands
(revoke sessions, disable tokens, rotate auth secret, roll back binary).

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
| Detect   | 0 | 1 | 2 | 1 |
| Respond  | 1 | 2 | 1 | 1 |
| Recover  | 0 | 1 | 0 | 1 |

**Verdict:** Protect is comprehensive and evidenced. Identify is solid (SBOM-backed).
Detect and Respond are the honest weak spots — EBS prevents and contains well but
does not yet *observe* or *orchestrate response* on its own; both are operator-owned
today and are the explicit next investment (structured audit chain + IR runbook,
the Phase 5 deliverables not present in this Phase 7 branch).
