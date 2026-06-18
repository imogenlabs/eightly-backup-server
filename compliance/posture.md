# EBS — Compliance Posture Summary

**Product:** Eight.ly Backup Server (`github.com/imogenlabs/eightly-backup-server`)
**License:** AGPL-3.0-only · **Toolchain:** Go 1.26.4
**Frameworks:** CIS Docker v1.6.0, OWASP ASVS v4.0.3 L2, NIST CSF 2.0
**Git HEAD:** see `attestation.json` / evidence headers for the exact commit.

## Status distribution

| Framework | Met | Partial | Gap | N/A / Operator | Total mapped |
|-----------|-----|---------|-----|----------------|--------------|
| CIS Docker v1.6.0 (Sec 4–5, systemd-realized) | 16 | 3 | 0 | 2 | 21 |
| OWASP ASVS v4.0.3 L2 | 41 | 4 | 1 | 1 | 47 |
| NIST CSF 2.0 | 19 | 8 | 3 | 4 | 34 |

## Headline supply-chain gates (real evidence)

| Gate | Result | Evidence |
|------|--------|----------|
| govulncheck (reachable) | **0 vulnerabilities** | `evidence/SUPPLY-govulncheck.txt` |
| Dependency licenses | **28 modules, 0 GPL-incompatible, 0 undetected** | `evidence/SUPPLY-licenses.txt`, `licenses.md` |
| `go vet ./...` | **clean** | `evidence/SUPPLY-govet.txt` |
| CI third-party actions | **100% SHA-pinned** | `evidence/SUPPLY-ci-controls.txt` |
| CycloneDX SBOM | **28 components, spec 1.6** | `sbom.cdx.json`, `evidence/SUPPLY-sbom.txt` |

## Where EBS is strong vs. thin (honest)

**Strong — Protect:** central fail-closed RBAC (SA-001), session revocation + 8h TTL
(SA-018), CSRF double-submit (SA-011), AES-256-GCM + HMAC + PBKDF2-600k at rest
(SA-021), bcrypt-12 + login lockout (SA-024/017), SSRF egress guard with dial-time
IP pinning (SA-005), TLS TOFU pinning, security headers + CSP + HSTS (SA-010),
slowloris timeouts (EBS-110), non-root container + hardened systemd unit (SA-014).

**Solid — Identify:** SBOM-backed software inventory, `govulncheck` gate.

**Thin — Detect / Respond:** EBS *prevents* and *contains* (revoke sessions, disable
tokens, kill-switch) but has **no built-in structured audit-event store, SIEM feed,
alerting pipeline, honeytokens, or shipped incident-response runbook**. Auth failures
log a `[auth][SECURITY]` line an operator can scrape; everything else is operator-side.
These are the explicit next investments (the Phase 5 deliverables — expected-detections
map + `docs/INCIDENT-RESPONSE.md` — are not present in this Phase 7 branch).

## Known gaps & remediation

| ID | Status | Gap | Remediation |
|----|--------|-----|-------------|
| ASVS V2.1.7 | Gap | No breach-list password check | Air-gapped appliance; front with SSO, or add HIBP k-anon check |
| ASVS V3.3.4 | Partial | No separate idle timeout | 8h absolute TTL; add idle-disconnect |
| CSF DE.AE-02/06 | Gap | No event correlation / alert routing | Structured hash-chained audit log + alert webhook |
| CSF RS.MA-01 | Gap | No EBS-specific IR runbook | Author `docs/INCIDENT-RESPONSE.md` (Phase 5) |
| CSF RC.RP-01 | Partial | DR drill not recorded | Schedule + record an EBS self-restore drill |
| CIS 5.10 | Partial | No `MemoryMax=` in unit | App bounds + CI fuzz gate; add for hostile hosts |

## Scope

Covers the code, container image, and host systemd unit shipped by this repo.
Out of scope (operator-owned): host OS hardening, the reverse proxy / TLS terminator
in front of EBS, network infrastructure, and any regulated-regime attestation
(SOC 2 / HIPAA / PCI). Self-attested; not independently audited.

## Regenerate

```
bash compliance/sbom.sh                       # SBOM + license data
bash compliance/collect-evidence.sh           # evidence snapshots
bash compliance/build-binder.sh               # assemble + zip the binder
bash compliance/test-binder-reproducibility.sh
```
