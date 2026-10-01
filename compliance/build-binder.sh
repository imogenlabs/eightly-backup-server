#!/usr/bin/env bash
# Assemble a reproducible, attestable EBS compliance binder under
# compliance/dist/binder-<date>-<sha>/ and zip it.
#
# Pipeline: collect-evidence.sh (real command snapshots) -> copy framework
# binders + SBOM + license gate -> render index.html -> render attestation.json
# -> SHA-256 manifest covering everything -> zip.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

# EOS-2470: no machine-specific defaults; GOCACHE falls back to Go's own.
export TMPDIR="${TMPDIR:-${RUNNER_TEMP:-/tmp}}"

DATE=$(date -u +%Y-%m-%d)
SHA=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")
ID="binder-${DATE}-${SHA}"
DIST="compliance/dist/${ID}"

echo "Building EBS compliance binder: ${ID}"
rm -rf "${DIST}"
mkdir -p "${DIST}/evidence" "${DIST}/binders"

# 1. Generate the SBOM if missing (license gate depends on it).
if [ ! -f compliance/sbom.cdx.json ]; then
  echo "  SBOM missing — generating..."
  bash compliance/sbom.sh || echo "  (SBOM generation failed — license gate will read stale/none)"
fi

# 2. Collect live evidence into the binder's evidence dir.
echo "  Collecting evidence..."
OUT="${DIST}/evidence" bash compliance/collect-evidence.sh >/dev/null 2>&1 || echo "  (evidence collection had warnings)"

# 3. Copy framework binders + supply-chain docs.
echo "  Copying framework binders..."
cp compliance/cis-docker-v1.6.0.md      "${DIST}/binders/"
cp compliance/owasp-asvs-v4.0.3-L2.md   "${DIST}/binders/"
cp compliance/nist-csf-2.0.md           "${DIST}/binders/"
cp compliance/licenses.md               "${DIST}/binders/"
cp compliance/posture.md                "${DIST}/binders/"
cp compliance/update-cadence.md         "${DIST}/binders/" 2>/dev/null || true
cp compliance/sbom.cdx.json             "${DIST}/binders/" 2>/dev/null || true

# 4. Render index.
echo "  Rendering index..."
node compliance/render-binder-index.cjs "${DIST}" > "${DIST}/index.html"

# 5. Attestation (before manifest so the manifest covers it).
echo "  Generating attestation..."
node compliance/render-attestation.cjs "${DIST}" > "${DIST}/attestation.json"

# 6. SHA-256 manifest over every content file.
echo "  Computing manifest..."
( cd "${DIST}" && find . -type f -not -name manifest.sha256 -print0 | sort -z | xargs -0 shasum -a 256 > manifest.sha256 )

# 7. Zip. Use Python's stdlib zipper (present on every runner) rather than the
# `zip` binary, which isn't installed on the self-hosted runners (was exit 127).
echo "  Zipping..."
( cd compliance/dist && rm -f "${ID}.zip" && python3 -m zipfile -c "${ID}.zip" "${ID}" )

echo ""
echo "Binder built: compliance/dist/${ID}.zip"
echo "Index:        compliance/dist/${ID}/index.html"
echo "Manifest:     compliance/dist/${ID}/manifest.sha256"
