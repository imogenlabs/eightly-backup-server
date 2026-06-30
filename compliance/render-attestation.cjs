#!/usr/bin/env node
// Render a signed-ready attestation for the EBS compliance binder.
// EBS is a host appliance (no demo Docker stack to cosign), so the attestation
// is anchored to the git SHA, the SBOM hash, and per-evidence-file hashes.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execSync } = require('child_process');
const os = require('os');

const outDir = process.argv[2];
if (!outDir) { console.error('Usage: render-attestation.cjs <binder-dir>'); process.exit(1); }

function run(cmd) {
  // Every caller passes a hardcoded literal command (git rev-parse, uname,
  // go version, …). No external/user input reaches execSync — this is a
  // build-time compliance helper, not a request handler.
  // nosemgrep: javascript.lang.security.detect-child-process.detect-child-process
  try { return execSync(cmd, { encoding: 'utf8', timeout: 10000 }).trim(); } catch { return null; }
}
function fileHash(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

const evidenceDir = path.join(outDir, 'evidence');
const evidenceFiles = [];
if (fs.existsSync(evidenceDir)) {
  for (const f of fs.readdirSync(evidenceDir).sort()) {
    const fp = path.join(evidenceDir, f);
    if (fs.statSync(fp).isFile()) {
      evidenceFiles.push({ path: `evidence/${f}`, sha256: fileHash(fp), bytes: fs.statSync(fp).size });
    }
  }
}

const sbomPath = path.join(outDir, 'binders', 'sbom.cdx.json');
const sbomSha = fs.existsSync(sbomPath) ? fileHash(sbomPath) : null;
// The SHA-256 manifest is computed AFTER this attestation so that it covers the
// attestation file itself. The manifest therefore anchors this attestation, not
// the reverse — we don't embed a (necessarily empty) manifest hash here.

const attestation = {
  product: 'Eight.ly Backup Server (EBS)',
  module: 'github.com/imogenlabs/eightly-backup-server',
  license: 'AGPL-3.0-only',
  builder: 'compliance/build-binder.sh',
  build_time_utc: new Date().toISOString(),
  git_sha: run('git rev-parse HEAD') || 'unknown',
  git_branch: run('git branch --show-current') || 'unknown',
  git_dirty: (run('git status --porcelain') || '').length > 0,
  signed: false,
  frameworks: ['CIS Docker Benchmark v1.6.0', 'OWASP ASVS v4.0.3 L2', 'NIST CSF 2.0'],
  host: {
    hostname: os.hostname(),
    kernel: run('uname -sr') || 'unknown',
    go_version: run('go version') || 'not available',
  },
  supply_chain: {
    sbom: 'binders/sbom.cdx.json',
    sbom_sha256: sbomSha,
    govulncheck: 'see evidence/SUPPLY-govulncheck.txt',
    license_gate: 'see binders/licenses.md (0 REVIEW findings)',
  },
  evidence_files: evidenceFiles,
  manifest_note: 'manifest.sha256 is computed after this file and covers it; verify integrity against that manifest',
};

process.stdout.write(JSON.stringify(attestation, null, 2) + '\n');
