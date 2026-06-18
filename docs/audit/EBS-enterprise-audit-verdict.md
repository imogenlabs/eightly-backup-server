# EBS Enterprise Security Audit — Verdict & Deliverable Bundle

**Classification:** Confidential · **Subject:** Eight.ly Backup Server (EBS) @ `main` (post-Wave-4, `f1d93f1`) · **Date:** 2026-06-18 · **Method:** `security-gauntlet` skill, full 11-phase enterprise program.

## Verdict

**Prevention posture: STRONG. Detection/response posture: WEAK (now documented + remediation queued).**

The red-team half (Phases 0–4, shipped under epic EBS-68 Waves 1–4) is solid: 30+ findings fixed and sabotage-proven; RBAC fail-closed and central; crypto-at-rest + manifest HMAC; SSRF egress guard; TLS TOFU; non-root hardened runtime; DoS bounds. Re-verified live: every privileged route 401/403 anonymously, security headers present.

The enterprise half (Phases 5–11) ran for the first time here and surfaced what a red-team pass cannot:

| ID | Sev | Finding | Phase | Status |
|----|-----|---------|-------|--------|
| ENT-1 | High | No detection layer — 11 of 16 attack TTPs are blocked but emit no audit/log event (RBAC denial, cross-tenant IDOR, forged session, SSRF, path traversal, DoS caps). No audit subsystem, no honeytokens. Prevention without detection. | 5 | FIXED `ba7744d` |
| ENT-2 | Med | Unauthenticated directory listing — `http.FileServer` serves `GET /assets/` + `/.well-known/` as HTML indexes, leaking the full feature inventory (23 named chunk files). (`main.go:127`) | 8 | FIXED `ba7744d` |
| RR-06 | Med | Legacy unsigned manifests accepted on read (tampered signatures are rejected) — backward-compat trade-off; remediation owed. | 6 | Accepted/deferred |
| RR-03 | Med | No tamper-evident, hash-chained audit store (the durable form of ENT-1). | 6 | Deferred |

Two accepted appliance trade-offs (documented, with compensating controls): master key co-located with ciphertext (no HSM on a self-hosted box; RR-01), and admin web-shell == host root (Unraid/TrueNAS model; RR-02).

**Go/no-go:** EBS is NOT yet at the enterprise bar for public launch until ENT-1 and ENT-2 are closed (both small). Once closed, EBS clears the bar with a documented, accepted residual-risk register. The admin-credential force-change (admin123) remains the final pre-public switch, deliberately off.

## Compliance snapshot (Phase 7)
- CIS Docker v1.6.0: 16 Met / 3 Partial / 2 operator / 0 Gap.
- OWASP ASVS 4.0.3 L2: 41 Met / 4 Partial / 1 Gap (audit logging, ENT-1) / 1 N/A.
- NIST CSF 2.0: Protect comprehensive, Identify solid, Detect/Respond thin (ENT-1 / now-added IR runbook).
- Supply chain: govulncheck 0 reachable vulns; `go vet` clean; 28 deps, 0 GPL-incompatible (AGPLv3-clean); CycloneDX SBOM generated; CI 100% SHA-pinned.
- Evidence binder regenerates reproducibly (SHA-256 manifest + attestation).

## Deliverable bundle (this branch)
- Threat model: `docs/threat-model/01–08` + README.
- Detection: `pentest/expected-detections.yaml`, `pentest/harness/`, `pentest/baseline/`, gap audit `docs/audit/EBS-detection-gap.md`.
- Incident response: `docs/INCIDENT-RESPONSE.md`.
- Compliance binder: `compliance/` (CIS/ASVS/NIST + scripts + SBOM + licenses + evidence/).
- Disclosure: `web/ebs-dashboard/public/.well-known/security.txt`, enhanced `SECURITY.md`, `docs/audit/EBS-disclosure-surface.md`.
- Continuous CI: `.github/workflows/{security-audit,pentest,evidence-binder}.yml`.

## What was NOT done (honest limitations)
- Detection statuses are from source review; the live `--assert-detections` harness run against backup-dev is the validation step (run after ENT-1 lands).
- Phase 9 (full adversarial-review carry-forward loop) not run standalone; red-team covered by Wave-1–4 sabotage-proven gates.
- ENT-1 and ENT-2 code fixes are queued, not yet applied in this bundle.

## Rollback
Deliverables are docs/scripts/CI (no runtime code change). Running binary unaffected; Wave-4 rollback remains `/usr/bin/eightly-backup.bak-prewave4`.

## Update 2026-06-18 — ENT-1 & ENT-2 closed
Both actionable findings fixed and sabotage-proven (`go test -race` green across all touched packages):
- **ENT-1:** added a `[SECURITY]`-tagged structured detection logger (`pkg/api/auth/seclog.go`) wired into every previously-silent enforcement point (RBAC denial, cross-tenant IDOR, forged/revoked session, CSRF, path traversal, SSRF block, `.fidx` cap) + a `__canary__` honeytoken tripwire. The 11 silent TTPs now emit. ASVS V7 logging Gap closes.
- **ENT-2:** `http.FileServer` directory indexing suppressed (`cmd/eightly-backup/main.go`); `GET /assets/` + `/.well-known/` no longer list, real files (incl. `security.txt`) still serve.

**Revised go/no-go:** with ENT-1/ENT-2 closed, EBS clears the enterprise bar (prevention strong, detection now present, deliverable bundle complete). Remaining: RR-06 (unsigned-manifest read, accepted/deferred) and the deliberate pre-public admin123 force-change. The live `pentest/harness/run.sh --assert-detections` run against backup-dev is the final validation once this binary deploys.
