#!/usr/bin/env bash
# Prove the EBS binder regenerates identically: build twice, compare the content
# hashes of every file except the legitimately time-varying ones.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

# EOS-2470: no machine-specific defaults; GOCACHE falls back to Go's own.
export TMPDIR="${TMPDIR:-${RUNNER_TEMP:-/tmp}}"

# Time-varying files we exclude from the byte-for-byte comparison, with why:
#   - manifest.sha256   : hashes of the excluded time-varying files below
#   - attestation.json  : build_time_utc
#   - index.html        : rendered build timestamp
#   - evidence/*.txt    : each carries a `# timestamp=` header line (and govul/
#                         vet output ordering can vary); the binder docs + SBOM
#                         are the reproducible core we assert on.
EXCLUDES='-not -name manifest.sha256 -not -name attestation.json -not -name index.html -not -path */evidence/*'

snap() { # $1=dir  $2=files-out  $3=hashes-out
  ( cd "$1" && find . -type f $EXCLUDES | sort > "$2" )
  ( cd "$1" && find . -type f $EXCLUDES -print0 | sort -z | xargs -0 shasum -a 256 | sort > "$3" )
}

echo "Reproducibility test: building EBS binder twice..."

bash compliance/build-binder.sh > /dev/null 2>&1
ZIP1=$(ls -t compliance/dist/*.zip 2>/dev/null | head -1); DIR1="${ZIP1%.zip}"
[ -d "${DIR1}" ] || { echo "FAIL: first build produced no output"; exit 1; }
snap "${DIR1}" "${TMPDIR}/ebs-repro-files-1" "${TMPDIR}/ebs-repro-hashes-1"

bash compliance/build-binder.sh > /dev/null 2>&1
ZIP2=$(ls -t compliance/dist/*.zip 2>/dev/null | head -1); DIR2="${ZIP2%.zip}"
[ -d "${DIR2}" ] || { echo "FAIL: second build produced no output"; exit 1; }
snap "${DIR2}" "${TMPDIR}/ebs-repro-files-2" "${TMPDIR}/ebs-repro-hashes-2"

echo
echo "Excluded from comparison (legitimately time-varying): manifest.sha256, attestation.json, index.html, evidence/*"
echo

if ! diff -q "${TMPDIR}/ebs-repro-files-1" "${TMPDIR}/ebs-repro-files-2" > /dev/null; then
  echo "FAIL: file lists differ between builds"; diff "${TMPDIR}/ebs-repro-files-1" "${TMPDIR}/ebs-repro-files-2"; exit 1
fi
if ! diff -q "${TMPDIR}/ebs-repro-hashes-1" "${TMPDIR}/ebs-repro-hashes-2" > /dev/null; then
  echo "FAIL: content hashes differ between builds"; diff "${TMPDIR}/ebs-repro-hashes-1" "${TMPDIR}/ebs-repro-hashes-2"; exit 1
fi

echo "OK: EBS binder is reproducible (framework docs + SBOM identical across builds, modulo timestamped fields)"
