# EBS — Compliance Posture Summary

**Product:** Eight.ly Backup Server (`github.com/imogenlabs/eightly-backup-server`)
**License:** AGPL-3.0-only · **Toolchain:** Go 1.26.4
**Frameworks:** CIS Docker v1.6.0, OWASP ASVS v4.0.3 L2, NIST CSF 2.0
**Git HEAD:** see `attestation.json` / evidence headers for the exact commit.

## Status distribution

| Framework | Met | Partial | Gap | N/A / Operator | Total mapped |
|-----------|-----|---------|-----|----------------|--------------|
| CIS Docker v1.6.0 (Sec 4–5, systemd-realized) | 16 | 3 (accepted) | 0 | 2 | 21 |
| OWASP ASVS v4.0.3 L2 | 42 | 3 | 1 | 1 | 47 |
| NIST CSF 2.0 | 23 | 5 | 1 | 4 | 33 |

The Detect/Respond movement (NIST CSF +4 Met, −3 Partial, −2 Gap) reflects the
ENT-1/ENT-2 detection work (EBS-121..129): structured `[SECURITY]` events on every
access-control path, a `__canary__` honeytoken, an expected-detections harness, and
a shipped `docs/INCIDENT-RESPONSE.md` runbook. The three CIS Partials and the ASVS
V3.3.4/V7.4.1 Partials are **accepted** appliance trade-offs with compensating
controls (see the register below) — not open remediation items.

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

**Now adequate — Detect / Respond:** EBS *prevents*, *observes*, and *contains*.
The ENT-1/ENT-2 work (EBS-121..129) added structured `[SECURITY]` events on every
access-control decision (`auth.unauthenticated`, `authz.rbac_denied`,
`authz.cross_tenant_denied`, `authz.unknown_route`, `reader.path_traversal_rejected`,
`csrf.rejected`), a `__canary__` honeytoken (`honeytoken.trip severity=high`), an
expected-detections harness (`pentest/expected-detections.yaml`, CI-graded and
auth-mode-aware per EBS-130), and a shipped `docs/INCIDENT-RESPONSE.md` runbook that
ties the containment levers (session revoke, token disable, kill-switch, rollback)
to the journal queries. The one remaining Detect gap is automated event
*correlation/alert routing* — a deliberate appliance boundary delegated to the
operator's SIEM, which ingests EBS's journald signal.

## Known gaps & accepted residuals

**Open gap (remediation planned):**

| ID | Status | Gap | Remediation |
|----|--------|-----|-------------|
| ASVS V2.1.7 | Gap | No breach-list password check | Air-gapped appliance; front with SSO, or add HIBP k-anon check |
| CSF DE.AE-02 | Gap | No built-in event correlation/anomaly engine | Operator SIEM ingests the structured `[SECURITY]` journald stream; EBS supplies the signal |

**Accepted residuals (compensating control documented; not open work):**

| ID | Status | Residual | Compensating control |
|----|--------|----------|----------------------|
| ASVS V3.3.4 | Partial — accepted | No separate idle timeout | 8h absolute TTL (down from 12h); `HttpOnly`/`SameSite=Lax`/`Secure` cookie |
| ASVS V7.4.1 | Partial — accepted | Off-box log shipping operator-config | Local `[SECURITY]` emission comprehensive (V7.2.2); operator's SIEM ingests journald |
| CSF RC.RP-01 | Partial — accepted | DR drill not recorded | EBS *is* the restore tool; restore path tested (`internal/agent/restore*.go`) |
| CIS 4.6 | Partial — accepted | No baked-in HEALTHCHECK | `/api/health` exists + documented; minimal Alpine ships no curl/wget to bake a CMD |
| CIS 5.10 | Partial — accepted | No `MemoryMax=` in unit | App-level bounds + CI fuzz gate (`GOMEMLIMIT=1GiB`); add `MemoryMax=` for hostile hosts |
| RR-01 / RR-02 | Accepted | Master key co-located with ciphertext; admin web-shell == host root | Self-hosted appliance model (no HSM); Unraid/TrueNAS parity (`docs/audit/EBS-enterprise-audit-verdict.md`) |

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
