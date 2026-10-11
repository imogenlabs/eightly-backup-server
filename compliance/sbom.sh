#!/usr/bin/env bash
# Generate a CycloneDX SBOM (with per-module license evidence) for EBS.
#
# Online: run cyclonedx-gomod directly. The license-detection pass (-licenses)
# walks each module's source for its LICENSE file, so the module cache must be
# populated (it is, after `go mod download`).
#
# Honor the workspace cache dirs so the root volume doesn't fill.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

# EOS-2470: no machine-specific defaults; GOCACHE falls back to Go's own.
export TMPDIR="${TMPDIR:-${RUNNER_TEMP:-/tmp}}"
mkdir -p "$GOCACHE" "$TMPDIR"

OUT="compliance/sbom.cdx.json"

echo "Generating CycloneDX SBOM -> $OUT"
go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@latest \
    mod -json -licenses -output "$OUT"

COMPONENTS=$(grep -c '"bom-ref"' "$OUT" || echo 0)
echo "SBOM written: $OUT ($COMPONENTS components, CycloneDX $(grep -o '"specVersion": "[^"]*"' "$OUT" | head -1))"
echo "Refresh the license gate next: bash compliance/collect-evidence.sh"
