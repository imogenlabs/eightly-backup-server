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
| Rollback binary | `/usr/bin/eightly-backup.bak-rollback` (auto-snapshotted by every deploy = the immediately-previous build; EBS-173). Dated fallbacks: `.bak-preresid` etc. |
| Older rollbacks | `.bak-pre-ent1fix`, `.bak-prewave4`, `.bak-pre-ebs68` — progressively older; each one *removes* the fixes that came after it |
| Config dir | `/etc/eightly-backup/` (`users.json`, `auth-secret`) |
| Data root | `/var/lib/eightly-backup/` (datastores, chunk store) |
| Logs | systemd journal — `journalctl -u eightly-backup` |
| Hosts | dev / prod EBS VMs (see CLAUDE.md) |
| Deploy | dev = push to `dev`; prod = a `v*` tag or Actions -> "Deploy EBS" -> target=prod. A merge to `main` deploys nothing (EBS-137). |

Two forensic sources, plus one hard limit on both.

1. **The systemd journal** — every `[SECURITY]` event. Volatile: it rotates, and
   it is on the host an attacker may control.
2. **The durable audit log** — a hash-chained SQLite table at
   `/var/lib/eightly-backup/audit.db`, readable by an admin over
   `GET /api/audit/log` and checkable with `GET /api/audit/verify` (EBS-125).

There is still **no `/metrics`** surface.

**Know what `verify` proves.** The chain is unkeyed SHA-256, so it is
tamper-*evident*, not non-repudiable. It catches an edited or deleted row in the
middle of the chain. It does **not** catch truncation from the tip — deleting
the newest N rows, i.e. exactly the ones an attacker just generated, leaves a
chain that verifies clean — and anyone who can write the DB can re-chain
doctored rows, because no secret is involved. A clean `verify` is therefore not
evidence that nothing happened. Corroborate against the journal and any offbox
log shipping.

Detection coverage is now 11 emitted / 5 partial / 0 silent
(`docs/audit/EBS-detection-gap.md`). The blind spots that document once listed
for RBAC denial, cross-tenant IDOR, forged session, SSRF, path traversal and DoS
caps were closed by ENT-1 and EBS-121..124. Absence of a deny line is now
meaningful — but see the truncation caveat above before treating it as proof.

---

## 1. Detect

Primary (and essentially only) detection source is the journal:

```sh
journalctl -u eightly-backup -o cat --since '-1h'
```

Greppable security signals that EBS **does** emit today:

```sh
# Brute force / lockout (the one strong detection — SA-017):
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

**Blind spots — treat as "attempted but unlogged" if other evidence points there:**
RBAC/admin-route denials, cross-tenant datastore IDOR (404s), CSRF rejections,
reader path-traversal, SSRF egress blocks, and `.fidx`/body DoS rejections are
all **silent** in this build. If a reverse proxy / Cloudflare tunnel fronts EBS,
pull *its* access log for 403/404/400 bursts and odd `..`, `169.254.169.254`,
or admin-path requests from non-admin sessions — that is your only window into
the silent classes until the gap-audit fixes land.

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
#     middleware revocation check rejects — SA-018), or delete the user in users.json.

# (d) Revoke leaked API bearer tokens via the ACL admin API (Settings > Security /
#     /api/acl token endpoints) — bearer tokens are independent of the cookie secret.

# (e) If host compromise is suspected, stop the service and quarantine:
sudo systemctl stop eightly-backup.service
```

Do **not** delete datastore data during containment — it is the victims' backups
and is also your evidence.

---

## 4. Eradicate

1. **Confirm the binary is the trusted build:**
   ```sh
   sha256sum /usr/bin/eightly-backup        # compare to the known-good release hash
   /usr/bin/eightly-backup --version 2>/dev/null || journalctl -u eightly-backup | grep 'starting on port'
   ```
2. If the binary is suspect, roll back to the last trusted build:
   ```sh
   sudo systemctl stop eightly-backup
   sudo cp /usr/bin/eightly-backup.bak-rollback /usr/bin/eightly-backup
   sudo chmod +x /usr/bin/eightly-backup
   sudo systemctl start eightly-backup
   ```
   `.bak-rollback` is the build **immediately before the current one**,
   snapshotted automatically by every deploy (EBS-173) — this is your one-step
   rollback. It exists from the first deploy after EBS-173 onward; if it is
   absent (older deploys didn't create it), fall back to the dated descriptive
   snapshots below.

   Older descriptive rollbacks (`.bak-preresid`, `.bak-pre-ent1fix`,
   `.bak-prewave4`, `.bak-pre-ebs68`, newest→oldest) each *remove* every fix that
   landed after them — `.bak-preresid` reverts the entire EBS-141 sweep (the TLS
   fix, enroll-token race, dep-security bumps, etc.); `.bak-prewave4` also drops
   the EBS-120 residual set including the durable audit log. Only roll back at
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
  off-box copy; EBS GC is session-aware (EBS-107) so in-flight data should be
  intact, but verify confirms it.

---

## 6. Post-mortem

1. Build the timeline from the journal snapshot taken in §3(a):
   `journalctl --file /root/ebs-incident-*.journal -o cat`.
2. Root cause: which control failed, or — more likely given the gap audit —
   which attack **succeeded silently** because nothing logged it. Cross-check
   against `pentest/expected-detections.yaml`.
3. **Close the detection gap that hid this incident.** Most EBS attack classes
   are blocked-but-silent (`docs/audit/EBS-detection-gap.md`). If this incident
   rode a silent class, the corrective action is to add the missing
   `[SECURITY]` log line (the gap audit lists each one and the cheapest fix —
   one denial log in `pkg/api/auth/middleware.go` closes four classes at once).
4. Update `pentest/expected-detections.yaml`: any newly-added detection flips a
   `silent` row to `emitted`; re-run the `pentest/README.md` harness to prove it
   fires and doesn't false-fire on normal traffic.
5. Document rollback used (binary path, secret-rotation steps) and confirm
   tenant data integrity with the final `[verify] complete` line.
