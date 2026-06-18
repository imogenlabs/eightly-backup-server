# Dependency License Inventory & Gate — Eight.ly Backup Server

**Project license:** AGPL-3.0-only (see `LICENSE`).

**Gate policy:** every dependency must carry a license that is **compatible with
distributing EBS under AGPL-3.0**. The whitelist is the set of permissive /
weak-copyleft licenses that AGPLv3 can incorporate without re-licensing friction:

```
MIT, BSD-2-Clause, BSD-3-Clause, BSD-Source-Code, Apache-2.0, ISC, 0BSD, Unlicense, MPL-2.0
```

Anything outside this set — notably **GPL-2.0-only** (the bare GPLv2 incompatibility
clause), **proprietary**, **CC-BY-NC**, or an **undetected/unknown** license — is a
**REVIEW** finding that must be triaged before release.

> Note: AGPLv3 itself is *stronger* copyleft than its dependencies. Pulling in
> permissive code is fine; the concern a license gate guards against is the reverse
> (a dependency whose terms can't be satisfied while shipping under AGPLv3) and,
> just as important, an **undetected** license that hides such a conflict.

## Inventory (authoritative source: `sbom.cdx.json`, CycloneDX `evidence.licenses`)

Generated from the real SBOM via `collect-evidence.sh` → `evidence/SUPPLY-licenses.txt`.
28 direct + transitive Go modules; all permissive; **0 GPL-incompatible / 0 undetected.**

| Module | Version | License | Verdict |
|--------|---------|---------|---------|
| github.com/cespare/xxhash/v2 | v2.3.0 | MIT | OK |
| github.com/creack/pty | v1.1.24 | MIT | OK |
| github.com/dustin/go-humanize | v1.0.1 | MIT | OK |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | OK |
| github.com/gorilla/websocket | v1.5.3 | BSD-2-Clause | OK |
| github.com/klauspost/compress | v1.18.6 | Apache-2.0 | OK |
| github.com/klauspost/cpuid/v2 | v2.2.11 | MIT | OK |
| github.com/klauspost/crc32 | v1.3.0 | BSD-3-Clause | OK |
| github.com/mattn/go-isatty | v0.0.20 | MIT | OK |
| github.com/minio/crc64nvme | v1.1.1 | Apache-2.0 | OK |
| github.com/minio/md5-simd | v1.1.2 | Apache-2.0 | OK |
| github.com/minio/minio-go/v7 | v7.2.0 | Apache-2.0 | OK |
| github.com/ncruces/go-strftime | v1.0.0 | MIT | OK |
| github.com/philhofer/fwd | v1.2.0 | MIT | OK |
| github.com/remyoudompheng/bigfft | (pseudo) | BSD-3-Clause | OK |
| github.com/rs/xid | v1.6.0 | MIT | OK |
| github.com/tinylib/msgp | v1.6.1 | MIT | OK |
| github.com/zeebo/xxh3 | v1.1.0 | BSD-2-Clause | OK |
| go.yaml.in/yaml/v3 | v3.0.4 | Apache-2.0 | OK |
| golang.org/x/crypto | v0.51.0 | BSD-Source-Code* | OK |
| golang.org/x/net | v0.53.0 | BSD-Source-Code* | OK |
| golang.org/x/sys | v0.44.0 | BSD-Source-Code* | OK |
| golang.org/x/text | v0.37.0 | BSD-Source-Code* | OK |
| gopkg.in/ini.v1 | v1.67.2 | Apache-2.0 | OK |
| modernc.org/libc | v1.72.3 | MIT | OK |
| modernc.org/mathutil | v1.7.1 | BSD-3-Clause | OK |
| modernc.org/memory | v1.11.0 | BSD-3-Clause | OK |
| modernc.org/sqlite | v1.51.0 | BSD-3-Clause | OK |

\* `golang.org/x/*` modules are detected by cyclonedx-gomod as SPDX `BSD-Source-Code`.
These ship Google's standard 3-clause BSD `LICENSE` (the "Go authors" BSD), which is
permissive and AGPLv3-compatible. The SPDX id reflects the scanner's text match, not
a different grant — recorded here so a reviewer isn't surprised by the id.

## Gate result

| Metric | Value |
|--------|-------|
| Modules inventoried | 28 |
| Permissive (whitelist) | 28 |
| GPL-incompatible | 0 |
| Undetected / unknown | 0 |
| **REVIEW findings** | **0 — PASS** |

## How the gate runs

`collect-evidence.sh` parses `sbom.cdx.json` and prints any non-whitelisted license
with a `<-- REVIEW` marker plus a `Non-permissive (review): N` count. A CI license
job fails the build when that count is non-zero. Regenerate the SBOM with
`bash compliance/sbom.sh`, then re-run `collect-evidence.sh` to refresh this gate.
