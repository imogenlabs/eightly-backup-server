# Eight.ly Backup Server (EBS) — Threat Model

Formal threat model for EBS, a deduplicating backup server that stores **other
people's backups and the keys protecting them**. Synthesized from the internal pre-release security
review and its remediation, and grounded in the real codebase (`internal/`, `pkg/api/`, `cmd/`).

## Documents

| File | Contents |
|------|----------|
| [01-asset-inventory.md](01-asset-inventory.md) | What we protect — keys, chunks, manifests, ownership map, sessions — ranked by customer-impact, with file locations |
| [02-trust-boundaries.md](02-trust-boundaries.md) | 11 boundaries (edge, session, token, agent enroll, data plane, tenant↔tenant, egress, web shell, CI) with protocol + auth + EBS control per crossing |
| [03-data-flow-diagram.md](03-data-flow-diagram.md) | System Mermaid DFD + four flow sketches: ingest, restore/read, offsite sync, GC/prune |
| [04-stride-per-element.md](04-stride-per-element.md) | STRIDE per DFD element; `(was live)` marks findings from the internal security review that the cited control fixed |
| [05-attack-trees.md](05-attack-trees.md) | Four roots: read another tenant's backups, RCE on a restoring host, exfil the keys, destroy backups |
| [06-control-mapping.md](06-control-mapping.md) | Every shipped control → threat mitigated → file:function evidence |
| [07-residual-risk.md](07-residual-risk.md) | The register: RR-01..RR-10 — what remains, severity, accepted-by/why, compensating control |
| [08-framework-crosswalk.md](08-framework-crosswalk.md) | STRIDE → OWASP Top 10 2021 / ASVS 4.0 L2 / CWE / ATT&CK |

## How to read

1. **01** — understand what's at stake (the master key sits beside the ciphertext; the ownership map is the only tenant wall; the web shell is host root).
2. **02 + 03** — see where data crosses trust levels and how it flows through ingest/restore/sync/GC.
3. **04 + 05** — the threat-per-component and attack-path detail; `(was live)` paths are real, fixed findings.
4. **06** — confirm every threat has a shipped control with code evidence.
5. **07** — the residual-risk register: what a reviewer actually weighs. Two items (RR-03 hash-chained audit, RR-06 sunset unsigned manifests) carry a concrete follow-up; the rest are accepted appliance trade-offs.
6. **08** — map the work to the frameworks a procurement/SOC2 reviewer reads against.

## Anchoring

Every control traces to a file:function in this repo (see `06`). STRIDE entries marked
`(was live)` were exploitable before remediation: cross-tenant IDOR, `.fidx`/buffered-upload OOM,
restore path traversal / RCE-adjacent file write, GC-of-live-data, SSRF + DNS rebind, cleartext
target secrets, config-loss-on-crash, and token-expiry fail-open.

## Residual-risk highlights

- **RR-01 (High, accepted)** — master key co-located with the ciphertext it protects; at-rest crypto defeats stolen-disk, not live-root, by design (no KMS/HSM for a self-hosted appliance).
- **RR-02 (Critical, accepted)** — admin web shell == host root (Unraid/TrueNAS appliance model); gated by admin-role + same-origin.
- **RR-03 (Low, shipped, reduced scope remains)** — the hash-chained audit store is unkeyed (tamper-evident, not non-repudiable); a keyed MAC and an off-box anchor remain.
- **RR-06 (Low, shipped, opt-in)** — legacy unsigned manifests are still accepted on read by default for backward compatibility (tampered signatures are rejected; strict mode refuses unsigned ones).

## Review cadence

- **On every new endpoint / egress target / trust boundary** — update 01–04 and re-check 06/07.
- **Quarterly** — full re-read; refresh the residual-risk register.

## Last reviewed

| Date | Reviewer | Basis | Notes |
|------|----------|-------|-------|
| 2026-06-18 | Internal security review | main @ f1d93f1 | Initial formal threat model |
