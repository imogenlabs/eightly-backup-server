# Incident Response — Eight.ly Backup Server (EBS)

Operator runbook for a suspected or confirmed security incident on an EBS host.
EBS is a multi-tenant, content-addressed backup server (Go binary
`/usr/bin/eightly-backup`, systemd unit `eightly-backup.service`). Its highest-
value asset is **other people's backup data** — assume an attacker's goal is to
read another tenant's snapshots, destroy chunks, or pivot off the host.

Phases: **detect → triage → contain → eradicate → recover → post-mortem.**

---

## 0. Key facts (have these ready)

| Thing | Value |
|-------|-------|
| Service unit | `eightly-backup.service` (User/Group `eightly-backup`, non-root) |
| Binary | `/usr/bin/eightly-backup` |
| Rollback binary | `/usr/bin/eightly-backup.bak-rollback`, the previous build. **Only the project's own CI deploy workflow creates it.** The workflow ignores a failed copy, so the file can be an older build than the previous one: check which build it is before trusting it (step 2 below). A `.deb` install or a Docker update does not, so on those use the rollback for your install type in section 4. Older dated `.bak-*` snapshots may also exist on hosts deployed that way. |
| Older rollbacks | Any dated `.bak-*` snapshot beside the binary — progressively older; each one *removes* the fixes that came after it |
| Config dir | `/etc/eightly-backup/` (`users.json`, `auth-secret`) |
| Data root | `/var/lib/eightly-backup/` (datastores, chunk store) |
| Logs | systemd journal — `journalctl -u eightly-backup` |
| Hosts | Your EBS servers |
| Deploy | Release builds ship from a `v*` tag. Installing the `.deb` replaces the binary and restarts the `eightly-backup` service. A Docker update recreates the container; no host service restarts. |

Two forensic sources, plus one hard limit on both.

1. **The systemd journal** — every `[SECURITY]` event. Volatile: it rotates, and
   it is on the host an attacker may control.
2. **The durable audit log** — a hash-chained SQLite table at
   `/var/lib/eightly-backup/audit.db`, readable by an admin over
   `GET /api/audit/log` and checkable with `GET /api/audit/verify`.

There is still **no `/metrics`** surface.

**Know what `verify` proves.** The chain is unkeyed SHA-256, so it is
tamper-*evident*, not non-repudiable. It catches an edited or deleted row in the
middle of the chain. It does **not** catch truncation from the tip — deleting
the newest N rows, i.e. exactly the ones an attacker just generated, leaves a
chain that verifies clean — and anyone who can write the DB can re-chain
doctored rows, because no secret is involved. A clean `verify` is therefore not
evidence that nothing happened. Corroborate against the journal and any offbox
log shipping.

**What the journal covers.** `pentest/expected-detections.yaml` scores each attack
class: 12 emit a `[SECURITY]` line, 5 are partial, none are fully silent. Those
five are the GC log (operational, not `[SECURITY]`-tagged) and four classes
(backup-id traversal, SSRF, DNS rebind, oversized `.fidx`) where the manifest
only grades the anonymous attempt (caught at the auth gate as
`auth.unauthenticated`) and rates the authenticated attempt partial. The code
does log at the point of block for three of them (see the list in section 1),
but treat the absence of such a line as weak evidence, not proof. For the 12
emitted classes, a missing line is meaningful, subject to the truncation caveat
above. The full list of events is in section 1.

---

## 1. Detect

Primary (and essentially only) detection source is the journal:

```sh
journalctl -u eightly-backup -o cat --since '-1h'
```

Greppable security signals that EBS **does** emit today. Each is a
`[SECURITY] <event>` line:

| Event | Fires on |
|-------|----------|
| `auth.login_failed`, `login brute-force suspected`, `locked out` | failed logins, bursts, lockouts |
| `auth.unauthenticated` | anonymous request to a protected route |
| `auth.session_invalid`, `auth.session_forged`, `auth.session_revoked` | bad, forged or revoked session cookie |
| `authz.rbac_denied`, `authz.unknown_route` | role too low; route with no policy rule |
| `authz.cross_tenant_denied` | another user's datastore, API and reader |
| `reader.path_traversal_rejected`, `reader.path_denied` | traversal in a path segment; path escaping the datastore |
| `csrf.rejected` | missing or invalid CSRF token |
| `honeytoken.trip` | anything touching the `__canary__` datastore |
| `net.timeout_drop` | connections closed before finishing a request (sampled) |
| `netguard.ssrf_blocked`, `session.backup_id_rejected`, `fidx.chunk_count_exceeded` | blocked outbound address, rejected backup id, oversized index. Logged where the block happens; rated partial in the manifest |

```sh
# Brute force / lockout (the one strong detection):
journalctl -u eightly-backup -o cat | grep '\[auth\]\[SECURITY\]'
#   -> "login brute-force suspected: N consecutive failures for ip/user ..."
#   -> "locked out ip/user ... for <dur> after repeated failures"

# Root web-shell sessions (admin PTY — every open/close is an audit-critical event):
journalctl -u eightly-backup -o cat | grep '\[shell\]'
#   -> "session opened by user=<name> (<id>) from=<remoteaddr>"

# Dev-build auth bypass (should NEVER appear on prod — prod compiles it out):
journalctl -u eightly-backup -o cat | grep 'EBS_AUTH_DISABLED=1 honored'

# GC behavior (reconstruct whether a GC-abuse / data-destruction attempt ran):
journalctl -u eightly-backup -o cat | grep '\[gc\]'
```

**Blind spots.** The garbage-collection log (`[gc]`) is operational and not
`[SECURITY]`-tagged, so a GC-abuse attempt leaves no security event. The four
partial classes above (backup-id traversal, SSRF, rebind, oversized `.fidx`) are
not fully tagged for authenticated requests. Treat all of these as "attempted
but possibly unlogged" if other evidence points there. If a reverse proxy fronts
EBS, pull *its* access log for 403/404/400 bursts and odd `..`,
`169.254.169.254`, or admin-path requests from non-admin sessions.

---

## 2. Triage

Severity by what the attacker reached. Map to MITRE tactic for reporting.

| Severity | Signal | Tactic |
|----------|--------|--------|
| **Critical** | `[shell]` session you can't attribute to a known admin; `EBS_AUTH_DISABLED honored` on prod; evidence of cross-tenant snapshot read | Execution / Defense-Evasion / Collection |
| **High** | Sustained `[auth][SECURITY]` brute-force/lockout from one IP; admin-route 403 burst (proxy log) | Credential-Access / Priv-Esc |
| **Medium** | Reader-traversal / SSRF-blocked-range bursts (proxy log) | Discovery |
| **Low** | Slowloris / DoS that the timeouts absorbed | Impact |

Establish scope: which **datastore owner(s)** are affected. Check
`/etc/eightly-backup/users.json` for unexpected users / role changes, and the
ACL API-token store for tokens you didn't issue.

---

## 3. Contain

Act in this order. Prefer surgical containment (session/token revoke) before a
full stop, unless the host itself is suspected compromised.

```sh
# (a) Snapshot the journal for forensics BEFORE you change anything:
journalctl -u eightly-backup -o export > /root/ebs-incident-$(date +%s).journal

# (b) Revoke ALL sessions immediately — rotate the HMAC session secret.
#     EBS derives signed-cookie sessions from /etc/eightly-backup/auth-secret;
#     replacing it invalidates every outstanding cookie on next start.
sudo cp /etc/eightly-backup/auth-secret /root/auth-secret.compromised.$(date +%s)
sudo rm /etc/eightly-backup/auth-secret      # a fresh 32-byte secret is generated on boot
sudo systemctl restart eightly-backup        # all cookie sessions now invalid

# (c) Revoke a specific compromised user's sessions WITHOUT logging everyone out:
#     change that user's password via the API (bumps their TokenVersion, which the
#     middleware revocation check rejects), or delete the user in users.json.

# (d) Revoke leaked API bearer tokens via the ACL admin API (Settings > Security /
#     /api/acl token endpoints) — bearer tokens are independent of the cookie secret.

# (e) If host compromise is suspected, stop the service and quarantine:
sudo systemctl stop eightly-backup.service
```

Do **not** delete datastore data during containment — it is the victims' backups
and is also your evidence.

---

## 4. Eradicate

1. **Confirm what is running is the trusted build.**
   - **Host installs (`.deb`, CI deploys):**
     ```sh
     sha256sum /usr/bin/eightly-backup
     journalctl -u eightly-backup | grep 'starting on port'   # prints the version
     ```
     Compare the hash with the `eightly-backup` asset of the release that
     version belongs to. The server has no `--version` flag, so do not run the
     binary to ask it.
     ```sh
     gh release download <tag> --repo imogenlabs/eightly-backup-server \
       --pattern eightly-backup --output - | sha256sum
     ```
     The `.deb` ships the same binary, so for a `.deb` install this is the
     comparison too.
   - **Docker:** find the image the container really runs and compare its digest
     with the registry's digest for the release tag:
     ```sh
     docker inspect --format '{{.Image}}' <container>
     docker image inspect --format '{{index .RepoDigests 0}}' <image>
     docker buildx imagetools inspect ghcr.io/imogenlabs/eightly-backup-server:<tag>
     ```
     The digest in the last command's output must equal the `RepoDigests` value.
     If it does not, or the image is not a published tag, treat the container as
     untrusted and pick a rollback tag from the releases page.
     A matching digest proves the image, not the container: files changed inside
     a running container are not part of the image. If the container itself is
     suspect, recreate it from the trusted image (remove it and run it again with
     the same volumes) rather than keep it running.
2. If the binary is suspect, roll back to the last trusted build. How depends
   on how it was installed:
   - **Docker:** run the previous image tag (for example
     `ghcr.io/imogenlabs/eightly-backup-server:v0.1.14`) in place of the
     current one. See [Install](installation.md#upgrading).
   - **`.deb`:** install the previous release's `.deb` from the releases page
     with `sudo apt install ./eightly-backup_<version>_amd64.deb`.
   - **Deployed by the project's CI workflow:** `.bak-rollback` exists, and only
     there. The CI deploy copies the current binary there before installing the
     new one and ignores a failed copy, so the file can be older than the previous
     build, or tampered with. The block below refuses to use it unless its
     sha256 equals the published `eightly-backup` binary of the release you want
     to return to. Set `TAG` to that release, then run it; the service is stopped
     and restarted only if every step before succeeded:
     ```sh
     TAG=v0.1.14   # the release you want to go back to
     ASSET=$(mktemp)
     gh release download "$TAG" --repo imogenlabs/eightly-backup-server \
         --pattern eightly-backup --output "$ASSET" --clobber \
       && test -s "$ASSET" \
       && WANT=$(sha256sum "$ASSET") && WANT=${WANT%% *} \
       && test -f /usr/bin/eightly-backup.bak-rollback \
       && HAVE=$(sha256sum /usr/bin/eightly-backup.bak-rollback) && HAVE=${HAVE%% *} \
       && test ${#WANT} -eq 64 && test "$HAVE" = "$WANT" \
       && sudo systemctl stop eightly-backup \
       && sudo cp /usr/bin/eightly-backup.bak-rollback /usr/bin/eightly-backup \
       && sudo chmod +x /usr/bin/eightly-backup \
       && sudo systemctl start eightly-backup \
       || echo "release download failed, rollback file missing, not the build of $TAG, or a step failed: do NOT use it. Install a trusted release with the .deb or Docker steps above"
     rm -f "$ASSET"
     ```
     If the check fails, do not use `.bak-rollback`. Install a trusted release with the `.deb` or Docker steps.

   Older dated `.bak-*` snapshots (newest→oldest) each *remove* every fix that
   landed after them, which can include the TLS fix, the enroll-token race fix,
   dependency security bumps and the durable audit log. Only roll back at
   all if the current binary itself is the threat, and go back the minimum
   distance.
3. **Purge unauthorized identities:** remove rogue users from
   `/etc/eightly-backup/users.json`, revoke every API token you can't account
   for, and confirm no user's `role` was elevated to `admin`.
4. **Rotate the auth secret** if not already done in §3(b).
5. If a root `[shell]` session was attacker-driven, treat the **whole host** as
   compromised — eradicate at the host level (re-image), since the PTY is a real
   root shell (the documented appliance model).

---

## 5. Recover

```sh
# Start the clean binary with rotated secrets:
sudo systemctl start eightly-backup.service
sudo systemctl status eightly-backup.service --no-pager

# Health check:
curl -sf https://<host>:<port>/api/health && echo "  health OK"

# Verify datastore integrity — EBS has a built-in self-healing verify
# (internal/backup/verify.go) that checks every snapshot's chunks against the
# index and repairs from a sync remote where possible. Trigger a verify job per
# affected datastore (Datastores > Verify, or the scheduled verify job) and read
# the result:
journalctl -u eightly-backup -o cat | grep '\[verify\] complete'
#   -> "N snapshots, M verified (ok / missing / corrupt / repaired / unrepairable / errors)"
```

- Force every user to re-authenticate (already true after the secret rotation).
- Require affected admins to reset passwords (bumps TokenVersion again).
- If chunks were destroyed (GC-abuse), restore from the paired sync remote /
  off-box copy; EBS GC is session-aware so in-flight data should be
  intact, but verify confirms it.

---

## 6. Post-mortem

1. Build the timeline from the journal snapshot taken in §3(a):
   `journalctl --file /root/ebs-incident-*.journal -o cat`.
2. Root cause: which control failed, or — more likely given the detection gaps —
   which attack **succeeded silently** because nothing logged it. Cross-check
   against `pentest/expected-detections.yaml`.
3. **Close the detection gap that hid this incident.** Some EBS attack
   classes are blocked-but-silent (see `pentest/expected-detections.yaml`). If this incident
   rode a silent class, the corrective action is to add the missing
   `[SECURITY]` log line (`pentest/expected-detections.yaml` lists each class and its status;
   one denial log in `pkg/api/auth/middleware.go` can cover several classes at once).
4. Update `pentest/expected-detections.yaml`: any newly-added detection flips a
   `silent` row to `emitted`; re-run the `pentest/README.md` harness to prove it
   fires and doesn't false-fire on normal traffic.
5. Document rollback used (binary path, secret-rotation steps) and confirm
   tenant data integrity with the final `[verify] complete` line.
