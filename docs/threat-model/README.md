# Eight.ly Backup Server (EBS) — Threat Model

Formal threat model for EBS, a deduplicating backup server that stores **other
people's backups and the keys protecting them**. Synthesized from the EBS-68 pre-public security
remediation (findings EBS-72..119, waves 1–4) and grounded in the real codebase (`internal/`,
`pkg/api/`, `cmd/`).

## Documents

| File | Contents |
|------|----------|
| [01-asset-inventory.md](01-asset-inventory.md) | What we protect — keys, chunks, manifests, ownership map, sessions — ranked by customer-impact, with file locations |
| [02-trust-boundaries.md](02-trust-boundaries.md) | 11 boundaries (edge, session, token, agent enroll, data plane, tenant↔tenant, egress, web shell, CI) with protocol + auth + EBS control per crossing |
| [03-data-flow-diagram.md](03-data-flow-diagram.md) | System Mermaid DFD + four flow sketches: ingest, restore/read, offsite sync, GC/prune |
| [04-stride-per-element.md](04-stride-per-element.md) | STRIDE per DFD element; `(was live)` marks confirmed EBS-68 findings the cited control fixed |
| [05-attack-trees.md](05-attack-trees.md) | Four roots: read another tenant's backups, RCE on a restoring host, exfil the keys, destroy backups |
| [06-control-mapping.md](06-control-mapping.md) | Every EBS-72..119 control → threat mitigated → file:function evidence |
| [07-residual-risk.md](07-residual-risk.md) | The register: RR-01..RR-10 — what remains, severity, accepted-by/why, compensating control |
| [08-framework-crosswalk.md](08-framework-crosswalk.md) | STRIDE → OWASP Top 10 2021 / ASVS 4.0 L2 / CWE / ATT&CK |

## How to read

1. **01** — understand what's at stake (the master key sits beside the ciphertext; the ownership map is the only tenant wall; the web shell is host root).
2. **02 + 03** — see where data crosses trust levels and how it flows through ingest/restore/sync/GC.
3. **04 + 05** — the threat-per-component and attack-path detail; `(was live)` paths are real, fixed findings.
4. **06** — confirm every threat has a shipped control with code evidence.
5. **07** — the residual-risk register: what a reviewer actually weighs. Two items (RR-03 hash-chained audit, RR-06 sunset unsigned manifests) carry a concrete remediation owed; the rest are accepted appliance trade-offs.
6. **08** — map the work to the frameworks a procurement/SOC2 reviewer reads against.

## Anchoring

Every control ID (EBS-72..119) traces to the EBS-68 remediation epic and a file:function in this
repo (see `06`). STRIDE entries marked `(was live)` were exploitable before remediation:
cross-tenant IDOR (EBS-73/109), `.fidx`/buffered-upload OOM (EBS-108/116), restore path traversal /
RCE-adjacent file write (EBS-106), GC-of-live-data (EBS-107), SSRF + DNS rebind (EBS-79/111),
cleartext target secrets (EBS-84), config-loss-on-crash (EBS-114), and token-expiry fail-open
(EBS-113).

## Residual-risk highlights

- **RR-01 (High, accepted)** — master key co-located with the ciphertext it protects; at-rest crypto defeats stolen-disk, not live-root, by design (no KMS/HSM for a self-hosted appliance).
- **RR-02 (Critical, accepted)** — admin web shell == host root (Unraid/TrueNAS appliance model); gated by admin-role + same-origin.
- **RR-03 (Medium, deferred)** — no tamper-evident hash-chained audit store yet; event logging exists for triage.
- **RR-06 (Medium, deferred)** — legacy unsigned manifests still accepted on read for backward compat (tampered signatures are rejected).

## Review cadence

- **On every new endpoint / egress target / trust boundary** — update 01–04 and re-check 06/07.
- **Quarterly** — full re-read; refresh the residual-risk register.

## Last reviewed

| Date | Reviewer | Basis | Notes |
|------|----------|-------|-------|
| 2026-06-18 | security-gauntlet Phase 6 | main @ f1d93f1 | Initial formal threat model; anchored to EBS-72..119 |
