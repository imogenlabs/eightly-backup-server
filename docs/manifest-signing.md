# Manifest signing & strict mode (EBS-126 / RR-06)

EBS signs every snapshot manifest (`index.json`) with an HMAC-SHA256 derived
from the datastore's master key (separate from the chunk-encryption subkey —
SA-006). On read, a **signed** manifest whose HMAC does not verify is always
rejected: a tampered manifest can't redirect a restore or a download.

The remaining gap (RR-06) was **unsigned** manifests. Snapshots created before
manifest signing existed carry no `signature` field, and the read paths accepted
them as-is for backward compatibility. An attacker who can write to the
datastore could exploit this by *stripping* a manifest's signature: with the
field removed, the old code treated it as a legacy manifest and trusted it.

## The flag: `require_signed_manifests` (strict mode)

`EBS_REQUIRE_SIGNED_MANIFESTS` controls strict mode on the server:

| Value | Behavior on an UNSIGNED manifest |
|-------|----------------------------------|
| unset / `0` / `false` / `no` / `off` (**default**) | Accepted (backward compatible) |
| `1` / `true` / `yes` / `on` | **Rejected** on read (HTTP 409 from the reader API; a verify run records it as an error) |

A **signed** manifest is verified identically in both modes — strict mode only
changes how *unsigned* manifests are treated. Truthy parsing is
case-insensitive.

Enforcement is centralized in `chunkfmt.EnforceManifestSignature` and applied at
every server read path:

- `pkg/api/reader` — `GET /api/reader/<store>/<type>/<id>/<ts>` (list snapshot)
- `internal/backup` — datastore verify (`verifySnapshot`)

The keyed agent restore path (`internal/agent/restore.go`) is strict
unconditionally when it has a master key: a keyed datastore always signs, so an
unsigned manifest on a keyed restore is itself suspect and is refused regardless
of the server flag.

## Default and why

**The default is OFF.** Turning it on globally would break restores/verifies for
any datastore that still holds pre-signing snapshots, so strict mode is opt-in.

## Upgrade path to strict mode

1. **Re-verify each datastore** to find unsigned snapshots. With strict mode off,
   run a verify pass; unsigned manifests are still listed (they just aren't
   rejected). Any manifest without a `signature` field predates signing.
2. **Re-sign or re-create** those snapshots. New backups are signed
   automatically. Old snapshots that must remain restorable should be migrated
   (re-run the backup so a signed manifest is written) before flipping the flag.
3. **Enable strict mode** once a datastore (or the whole server) has only signed
   manifests: set `EBS_REQUIRE_SIGNED_MANIFESTS=1` in the service environment and
   restart. The startup log prints
   `[manifest] strict mode ON: unsigned manifests will be rejected on read (EBS-126)`.
4. **Verify** that reads of known-good signed snapshots still return 200 and that
   any remaining unsigned snapshot now returns 409.

Rollback is a single env change: unset `EBS_REQUIRE_SIGNED_MANIFESTS` (or set it
to `0`) and restart.
