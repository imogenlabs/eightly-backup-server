#!/usr/bin/env bash
# Generate point-in-time compliance evidence for compliance/evidence/.
#
# Every snapshot here is a real command run against the EBS source tree (and,
# where a live host is reachable, against the running service). Static evidence
# (greps, Dockerfile/systemd directives, go tooling) always runs; the live-host
# probes (header curls, route gating) degrade gracefully to a "host unreachable"
# note so the script is safe to run in CI with no deployment in front of it.
#
# Run nightly via CI, on every release tag, and on demand:
#     bash compliance/collect-evidence.sh
#
# Honor the workspace cache/tmp dirs so the root volume doesn't fill.
set -u

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

OUT="${OUT:-compliance/evidence}"
mkdir -p "$OUT"
TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
HEAD=$(git rev-parse HEAD 2>/dev/null || echo "unknown")
HOST="${EVIDENCE_HOST:-}"   # e.g. https://backup-dev.eight.ly — empty = skip live probes

# EOS-2470: no machine-specific defaults; GOCACHE falls back to Go's own.
export TMPDIR="${TMPDIR:-${RUNNER_TEMP:-/tmp}}"
mkdir -p "$GOCACHE" "$TMPDIR" 2>/dev/null || true

hdr() { echo "# $1"; echo "# timestamp=$TS git=$HEAD"; echo; }

echo "Collecting EBS compliance evidence at $TS (git $HEAD) -> $OUT/"

# --- CIS 4.1 / ASVS V14 — container runs as non-root ---
{ hdr "CIS 4.1 — container USER (non-root)"
  grep -nE '^USER|addgroup|adduser|uid|gid' Dockerfile || echo "(no USER directive found!)"
} > "$OUT/CIS-4.1-USER.txt"

# --- CIS 4.2 / 4.9 — pinned base images, no ADD ---
{ hdr "CIS 4.2 — base images pinned by digest"
  grep -nE '^FROM ' Dockerfile
  echo
  echo "# ADD instructions (must be zero — CIS 4.9):"
  grep -cE '^ADD ' Dockerfile || echo "0"
} > "$OUT/CIS-4.2-base-images.txt"

# --- CIS 4.6 — healthcheck ---
{ hdr "CIS 4.6 — HEALTHCHECK / compose healthcheck"
  grep -niE 'healthcheck|HEALTHCHECK' Dockerfile docker-compose.yml 2>/dev/null || echo "(none in image; /api/health served by the app — operator wires compose healthcheck)"
} > "$OUT/CIS-4.6-healthcheck.txt"

# --- CIS 4.10 — no secrets baked into image ---
{ hdr "CIS 4.10 — no secrets in Dockerfile/env"
  grep -niE 'secret|password|token|key' Dockerfile | grep -viE 'AUTH_SECRET_PATH|auth-secret|# ' || echo "(no literal secrets — only path env vars)"
} > "$OUT/CIS-4.10-no-secrets.txt"

# --- CIS 5.x analog — systemd hardening directives (EBS ships a unit, not a compose runtime) ---
{ hdr "CIS 5.x analog — systemd hardening (deploy/eightly-backup.service)"
  grep -nE 'User=|Group=|NoNewPrivileges|CapabilityBoundingSet|AmbientCapabilities|ProtectSystem|ProtectHome|PrivateTmp|ReadWritePaths|ProtectKernel|ProtectControlGroups|RestrictSUIDSGID|RestrictNamespaces|LockPersonality|RestrictAddressFamilies' \
    deploy/eightly-backup.service || echo "(unit not found)"
} > "$OUT/CIS-5.x-systemd-hardening.txt"

# --- SA-001 — fail-closed RBAC / default-DENY policy ---
{ hdr "SA-001 — default-DENY authorization (fail closed)"
  grep -n 'default-DENY\|fails closed\|no access policy for this route\|accessUnknown' pkg/api/auth/policy.go pkg/api/auth/middleware.go
} > "$OUT/ASVS-V4.1.5-fail-closed.txt"

# --- SA-018 — session revocation + 8h TTL ---
{ hdr "ASVS V3 — session revocation + bounded TTL"
  grep -n 'DefaultTTL\|TokenVersion\|session revoked\|BumpTokenVersion' pkg/api/auth/session.go pkg/api/auth/store.go pkg/api/auth/middleware.go | head -20
} > "$OUT/ASVS-V3-session.txt"

# --- SA-011 — CSRF double-submit ---
{ hdr "ASVS V4.2.2 — CSRF double-submit"
  grep -n 'csrfValid\|CSRFCookieName\|CSRFHeader\|ConstantTimeCompare' pkg/api/auth/csrf.go
} > "$OUT/ASVS-V4.2.2-csrf.txt"

# --- SA-021 — crypto at rest (AES-256-GCM, PBKDF2 600k, HMAC manifest) ---
{ hdr "ASVS V6 — crypto at rest"
  grep -n 'aes.NewCipher\|NewGCM\|pbkdf2Iterations\|600_000\|SignManifest\|hmac.Equal' internal/chunkfmt/crypto.go
} > "$OUT/ASVS-V6-crypto-at-rest.txt"

# --- SA-024 — password hashing (bcrypt cost 12, length bounds) ---
{ hdr "ASVS V2 — password hashing"
  grep -n 'bcryptCost\|GenerateFromPassword\|maxPasswordLen\|minPasswordLen\|dummyHash' pkg/api/auth/store.go
} > "$OUT/ASVS-V2-password.txt"

# --- SA-017 — login throttle / brute-force lockout ---
{ hdr "ASVS V2.2.1 — login throttle"
  grep -n 'lockoutThreshold\|maxLockout\|recordFailure\|brute-force suspected\|Retry-After\|RetryAfter' pkg/api/auth/loginlimit.go pkg/api/auth/handlers.go | head -20
} > "$OUT/ASVS-V2.2.1-throttle.txt"

# --- SA-005 — SSRF egress guard (netguard) ---
{ hdr "ASVS V5.2.6 — SSRF egress guard (netguard)"
  grep -n '169.254\|RFC1918\|ValidateURL\|ValidateHost\|Dialer\|DNS-rebind\|ipBlocked' internal/netguard/netguard.go | head -20
} > "$OUT/ASVS-V5.2.6-ssrf.txt"

# --- SA-010 — security response headers ---
{ hdr "ASVS V14.4 — security response headers"
  grep -n 'X-Frame-Options\|X-Content-Type-Options\|Content-Security-Policy\|Strict-Transport-Security\|Referrer-Policy' cmd/eightly-backup/main.go
} > "$OUT/ASVS-V14.4-headers.txt"

# --- EBS-110 — HTTP server timeouts (slowloris) ---
{ hdr "ASVS V13 — HTTP server timeouts"
  grep -n 'ReadHeaderTimeout\|ReadTimeout\|WriteTimeout\|IdleTimeout' cmd/eightly-backup/main.go
} > "$OUT/ASVS-V13-timeouts.txt"

# --- TLS TOFU pinning ---
{ hdr "ASVS V9 — TLS TOFU certificate pinning"
  grep -n 'TOFU\|Fingerprint\|VerifyConnection\|no accept-any\|pinned' internal/tlspin/tlspin.go | head -15
} > "$OUT/ASVS-V9-tls-pin.txt"

# --- WebSocket shell origin check (CSWSH) ---
{ hdr "ASVS V13 — WebSocket origin allowlist (CSWSH)"
  grep -n 'CheckOrigin\|checkOrigin\|Origin' internal/shell/handler.go | head -15
} > "$OUT/ASVS-V13-ws-origin.txt"

# --- Command execution surface (argv, not shell) ---
{ hdr "ASVS V5.3.8 — command execution uses argv (no shell interpolation)"
  echo "# All exec.Command call sites (argv form = no shell metachar injection):"
  grep -rn 'exec.Command\|exec.CommandContext' internal/ --include="*.go" | grep -v _test
} > "$OUT/ASVS-V5.3.8-exec.txt"

# --- go vet ---
{ hdr "go vet ./... (must be clean)"
  go vet ./... 2>&1 && echo "RESULT: clean (exit 0)" || echo "RESULT: FAILURES"
} > "$OUT/SUPPLY-govet.txt"

# --- govulncheck (reachable-vuln gate) ---
{ hdr "govulncheck ./... (reachable-vuln gate)"
  if command -v govulncheck >/dev/null 2>&1; then
    govulncheck ./... 2>&1
  elif [ -x "${GOPATH:-$HOME/go}/bin/govulncheck" ]; then
    "${GOPATH:-$HOME/go}/bin/govulncheck" ./... 2>&1
  else
    echo "(govulncheck not installed on this runner — CI installs it: see .github/workflows/ci.yml job 'govulncheck')"
  fi
} > "$OUT/SUPPLY-govulncheck.txt"

# --- CI supply-chain controls (SHA-pinned actions, govulncheck gate) ---
{ hdr "SUPPLY — CI controls (SHA-pinned actions + scan gates)"
  echo "# uses: lines (every third-party action must be @<40-hex-sha>):"
  grep -nE 'uses:' .github/workflows/ci.yml
  echo
  echo "# unpinned (tag/branch ref) actions — must be empty:"
  grep -hnE 'uses: [^@]+@(v[0-9]|main|master)' .github/workflows/*.yml || echo "(none — all SHA-pinned)"
} > "$OUT/SUPPLY-ci-controls.txt"

# --- SBOM presence + component count ---
{ hdr "SUPPLY — CycloneDX SBOM"
  if [ -f compliance/sbom.cdx.json ]; then
    echo "SBOM: compliance/sbom.cdx.json"
    echo "spec: $(grep -o '"specVersion": "[^"]*"' compliance/sbom.cdx.json | head -1)"
    echo "components: $(grep -c '"bom-ref"' compliance/sbom.cdx.json)"
  else
    echo "(SBOM not generated — run: bash compliance/sbom.sh)"
  fi
} > "$OUT/SUPPLY-sbom.txt"

# --- License inventory (from SBOM evidence; flag non-permissive) ---
{ hdr "SUPPLY — dependency license inventory"
  if [ -f compliance/sbom.cdx.json ] && command -v python3 >/dev/null 2>&1; then
    python3 - <<'PY'
import json
d=json.load(open('compliance/sbom.cdx.json'))
PERMISSIVE={'MIT','BSD-2-Clause','BSD-3-Clause','BSD-Source-Code','Apache-2.0','ISC','Unlicense','0BSD'}
def lic(c):
    out=[]
    for l in c.get('evidence',{}).get('licenses',[])+c.get('licenses',[]):
        v=l.get('license',{}).get('id') or l.get('license',{}).get('name') or l.get('expression')
        if v: out.append(v)
    return sorted(set(out))
flagged=[]
for c in sorted(d.get('components',[]),key=lambda x:x['name']):
    ls=lic(c)
    bad=[x for x in ls if x not in PERMISSIVE]
    mark=' <-- REVIEW' if bad else ''
    print(f"{c['name']}@{c['version']}: {','.join(ls) or 'UNDETECTED'}{mark}")
    if bad: flagged.append((c['name'],ls))
print()
print(f"Components: {len(d.get('components',[]))}")
print(f"Non-permissive (review): {len(flagged)}")
PY
  else
    echo "(SBOM or python3 unavailable)"
  fi
} > "$OUT/SUPPLY-licenses.txt"

# --- Live-host probes (only if EVIDENCE_HOST set and reachable) ---
if [ -n "$HOST" ]; then
  { hdr "LIVE — security headers (curl -sI $HOST)"
    if curl -skI --max-time 8 "$HOST/" >/dev/null 2>&1; then
      curl -skI --max-time 8 "$HOST/" | grep -iE 'x-frame-options|x-content-type|content-security|strict-transport|referrer-policy' || echo "(no security headers on response!)"
    else
      echo "(host $HOST unreachable — skipped)"
    fi
  } > "$OUT/LIVE-headers.txt"

  { hdr "LIVE — fail-closed route gating ($HOST)"
    for p in /api/node/status /api/config/ /api/users /api/health; do
      S=$(curl -sk --max-time 8 -o /dev/null -w '%{http_code}' "$HOST$p" 2>/dev/null || echo "ERR")
      echo "$p -> $S  (expect 401/403 for privileged, 200 for /api/health)"
    done
  } > "$OUT/LIVE-route-gating.txt"
else
  { hdr "LIVE probes"; echo "(EVIDENCE_HOST not set — live-host evidence skipped; set EVIDENCE_HOST=https://backup-dev.eight.ly to capture)"; } > "$OUT/LIVE-skipped.txt"
fi

echo "Evidence collected to $OUT/ ($(ls "$OUT" | wc -l | tr -d ' ') files) at $TS ($HEAD)"
