# Compliance Evidence Binder — Eight.ly Backup Server (EBS)

A **reproducible, attestable** compliance binder mapping the security controls
EBS actually ships against three industry frameworks, backed by evidence collected
from real commands run against this source tree.

This is the Phase 7 deliverable of the enterprise security gauntlet: not a
hand-waved crosswalk table, but a regenerable bundle a customer's security team or
a procurement reviewer can re-run and check.

## What's here

| File | Purpose |
|------|---------|
| `cis-docker-v1.6.0.md` | CIS Docker Benchmark → EBS container image + hardened systemd unit |
| `owasp-asvs-v4.0.3-L2.md` | OWASP ASVS Level 2 → EBS auth/session/access-control/crypto/validation controls, with file evidence |
| `nist-csf-2.0.md` | NIST CSF 2.0 → the six functions (honest: Protect strong, Detect/Respond thin) |
| `licenses.md` | Dependency license inventory + AGPLv3-compatibility gate |
| `update-cadence.md` | Dependency-freshness / patch-cadence (beyond point-in-time SCA) |
| `posture.md` | One-page status summary + gates + honest gaps |
| `sbom.cdx.json` | CycloneDX SBOM (28 components, per-module license evidence) |
| `sbom.sh` | Regenerate the SBOM |
| `collect-evidence.sh` | Gather evidence snapshots into `evidence/` |
| `build-binder.sh` | Assemble + render + hash + zip the full binder into `dist/` |
| `test-binder-reproducibility.sh` | Build twice, prove identical |
| `render-binder-index.cjs` / `render-attestation.cjs` | HTML index + JSON attestation renderers |

## Regenerate the whole binder

```bash
export GOCACHE=/Volumes/Data/.gocache TMPDIR=/Volumes/Data/tmp   # workspace cache dirs
bash compliance/sbom.sh                        # 1. SBOM + license data
bash compliance/collect-evidence.sh            # 2. evidence snapshots -> evidence/
bash compliance/build-binder.sh                # 3. assemble -> compliance/dist/binder-<date>-<sha>.zip
bash compliance/test-binder-reproducibility.sh # 4. prove reproducibility
```

`collect-evidence.sh` runs static evidence (greps, Dockerfile/systemd directives,
`go vet`, `govulncheck`, SBOM/license parse) unconditionally. Set
`EVIDENCE_HOST=https://backup-dev.eight.ly` to additionally capture live header /
route-gating probes; without it those degrade gracefully to a "skipped" note.

## Headline gates (this run)

- **govulncheck:** 0 reachable vulnerabilities
- **License gate:** 28 modules, all permissive (MIT/BSD/Apache-2.0), 0 REVIEW findings, AGPLv3-compatible
- **go vet:** clean · **CI actions:** 100% SHA-pinned

## Attestation

`build-binder.sh` emits `attestation.json` (git SHA, SBOM hash, per-evidence-file
SHA-256) and a `manifest.sha256` covering every file. This is **self-attested** by
the maintainers; operators under regulated regimes perform their own attestation
using these artifacts.

## Honest scope note

This binder is the Phase 7 (compliance + supply chain) half. The Phase 5
**Detect** and **Respond** deliverables this note once listed as missing have
since shipped: a structured hash-chained audit store (`internal/audit`, EBS-125),
notification-based alerting (`internal/notify` + the stale-backup watchdog), and
an incident-response runbook (`docs/INCIDENT-RESPONSE.md`).

What is genuinely still thin, and is not papered over: the audit chain is
unkeyed, so it is tamper-evident rather than non-repudiable (tip truncation
verifies clean); and there is no correlation/SIEM layer — `DE.AE-02` in
`nist-csf-2.0.md` remains an explicit Gap delegated to the operator. See
`posture.md`, which is the current status page.
