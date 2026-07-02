# Dependency Freshness & Patch Cadence — EBS

Point-in-time SCA (`govulncheck`) is necessary but not sufficient: a binder is
only credible if the dependencies behind it are *kept* current. This is the
cadence that backs the supply-chain claims in the framework binders.

| Activity | Cadence | Mechanism | SLA |
|----------|---------|-----------|-----|
| Reachable-vuln scan | Every PR + every push to `main`/`dev` | `govulncheck ./...` (ci.yml gate, build-failing) | Critical/High: patch before merge |
| Go module updates | Weekly | `go get -u ./... && go mod tidy`, reviewed | Routine: 7 days; security: 48h |
| Base image digests | Monthly + on advisory | Re-pin `FROM …@sha256:` in `Dockerfile` | Security: 72h |
| SBOM regeneration | Every release + on dep change | `bash compliance/sbom.sh` | n/a |
| License gate | Every PR (with SBOM) | `collect-evidence.sh` → `Non-permissive (review)` must be 0 | Block on any REVIEW |
| CI action SHAs | On action release / advisory | Re-pin `uses: …@<sha>` | Security: 72h |
| Evidence binder rebuild | Every release (`v*` tag) + on demand | `bash compliance/build-binder.sh` (evidence-binder.yml: tag + `workflow_dispatch`, EBS-137) | n/a |

**Current snapshot** (regenerate with `collect-evidence.sh`):
- govulncheck: **0 reachable** vulnerabilities (18 in required modules, none called).
- Dependencies: **28 modules, all permissive** (MIT/BSD/Apache-2.0), 0 license REVIEW.
- CI actions: **100% SHA-pinned**.
- go toolchain: go 1.26.4; Go directive `go 1.26` in `go.mod`.

**Escalation:** a govulncheck Critical/High that becomes *reachable*, or a new
non-permissive dependency license, blocks release until remediated or formally
risk-accepted in the threat model's residual-risk register.
