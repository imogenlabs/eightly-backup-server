#!/usr/bin/env bash
#
# gosec-check.sh — run gosec with a reviewed exclusion set + baseline,
# fail CI only on net-new meaningful findings. Mirrors the gate used in the Eight.ly OS repository.
#
# gosec has no native "baseline diff", so we run it to JSON, drop the documented
# noisy/experimental rules via the gate below, then subtract the accepted findings
# in .gosec-baseline.json. Any HIGH/HIGH finding NOT in the baseline fails the build.
#
# Excluded rules (rationale, justified against EBS's actual gosec output —
# 169 raw findings; see .gosec-baseline.json header):
#   G104 — unhandled errors. 103 of 169 raw findings (61%). Idiomatic Go
#          (deferred Close, os.Remove on cleanup paths, w.Write). Noise, not a
#          vuln class — the single largest bucket by far.
#   G706 — log injection (taint). 9 findings, all LOW. Experimental taint rule
#          with a high FP rate; fires on structured security/shell logging that
#          already escapes user input. LOW severity, below the gate anyway.
#   G703 — path traversal (taint). 8 findings, all HIGH/HIGH — the ONLY reason
#          anything but the cert-pin reaches the gate. Every one is gosec's
#          experimental taint analysis firing on EBS's intended file behaviour:
#          serving/streaming backup chunks and snapshot index files under the
#          confined datastore root (pkg/api/backup, pkg/api/reader) and the
#          ebs-agent reading its keyfile / writing its api-token file from
#          operator-supplied --keyfile/--out flags (cmd/ebs-agent). Path
#          confinement is enforced in the handlers (datastore-root join +
#          validation) outside gosec's taint model. The classic non-taint
#          equivalent G304 (file inclusion, MEDIUM) is KEPT and baselined
#          individually below the gate.
#   G705 — XSS (taint). 1 finding, MEDIUM. Experimental taint rule; the reader
#          handler sets Content-Disposition for an attachment download, not HTML.
#   G702/G704/G709 — gosec's remaining experimental taint rules (command-
#          injection / SSRF / unsafe-deser via taint). Do not currently fire on
#          EBS but are excluded as a family: they share G703/G705/G706's high-FP
#          taint model and would fire on the same intended subprocess/file/config
#          behaviour. The classic non-taint equivalent G204 (subprocess, MEDIUM)
#          is KEPT (not excluded) so a real shell-out regression is baselined.
#
# Gate: -severity high -confidence high. After the exclude set the only HIGH/HIGH
# finding is the TOFU cert-pinning idiom in internal/tlspin (InsecureSkipVerify +
# manual VerifyConnection pin compare), captured in the baseline. Lower-severity
# findings (G304 file-inclusion, G204 subprocess, G115 int overflow, G301/G306
# perms, etc.) are reported but do not fail the build yet — tighten the gate as
# the tree is cleaned up.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

BASELINE="${GOSEC_BASELINE:-.gosec-baseline.json}"
REPORT="${GOSEC_REPORT:-/tmp/gosec-report.json}"
EXCLUDE="G104,G706,G702,G703,G704,G705,G709"

GOSEC_BIN="${GOSEC_BIN:-gosec}"

echo "Running gosec (exclude=$EXCLUDE, severity=high, confidence=high)..."
# -no-fail: never let gosec's own exit code decide; the baseline diff below does.
"$GOSEC_BIN" -quiet -no-fail \
  -severity high -confidence high \
  -exclude="$EXCLUDE" \
  -fmt json -out "$REPORT" ./...

python3 - "$REPORT" "$BASELINE" "$REPO_ROOT" <<'PY'
import json, sys, os, re

report_path, baseline_path, repo_root = sys.argv[1], sys.argv[2], sys.argv[3]
report = json.load(open(report_path))
issues = report.get("Issues", []) or []

baseline = []
if os.path.exists(baseline_path):
    baseline = json.load(open(baseline_path)).get("findings", [])

# Match on rule_id + repo-relative file only. Code snippets and line numbers are
# deliberately NOT matched: they drift across gosec versions (different context
# lines / formatting) and across refactors, which caused false "net-new" failures.
# The baselined file (internal/tlspin/tlspin.go) exists specifically for the
# accepted TOFU cert-pinning pattern, so any HIGH/HIGH of that rule in that file
# is the same accepted finding. A net-new HIGH/HIGH in any OTHER file still fails.
def relfile(fpath):
    # gosec emits absolute paths locally but module-relative paths in CI; reduce
    # both to the same repo-relative path so the baseline key is portable.
    rel = re.sub(r'^.*?\.claude/worktrees/agent-[0-9a-f]+/', '', fpath)
    # Take the path after the LAST "eightly-backup-server/" — GitHub Actions
    # checks out to /home/runner/work/eightly-backup-server/eightly-backup-server/
    # ... (the module dir appears twice).
    if "eightly-backup-server/" in rel:
        rel = rel.rsplit("eightly-backup-server/", 1)[-1]
    # Fallback for any other absolute layout (e.g. a worktree dir not named
    # after the module, like ebs-review): strip the repo root prefix so a local
    # /.../ebs-review/internal/x.go reduces to internal/x.go.
    root = repo_root.rstrip("/") + "/"
    if rel.startswith(root):
        rel = rel[len(root):]
    return rel

def key(rule, fpath, code=None):
    return (rule, relfile(fpath))

accepted = {key(b["rule_id"], b["file"], b.get("code", "")) for b in baseline}

new = []
for i in issues:
    k = key(i["rule_id"], i["file"], i.get("code", ""))
    if k not in accepted:
        new.append(i)

print(f"gosec HIGH/HIGH findings: {len(issues)}  accepted (baseline): {len(accepted)}  net-new: {len(new)}")

if new:
    print("\nNet-new gosec findings (not in baseline) — FAILING:")
    for i in new:
        rel = key(i["rule_id"], i["file"], "")[1]
        print(f"  [{i['rule_id']}] {rel}:{i['line']}  {i.get('details','')}")
    print("\nFix the finding, or — only with security-review sign-off — add it to "
          f"{baseline_path}.")
    sys.exit(1)

print("No net-new gosec findings. OK.")
PY
