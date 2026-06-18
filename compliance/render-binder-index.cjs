#!/usr/bin/env node
// Render index.html for the EBS compliance binder: framework docs, evidence
// files, and the headline supply-chain gate results parsed from real evidence.
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const outDir = process.argv[2];
if (!outDir) { console.error('Usage: render-binder-index.cjs <binder-dir>'); process.exit(1); }

const sha = (() => { try { return execSync('git rev-parse --short HEAD').toString().trim(); } catch { return 'unknown'; } })();

function read(rel) { try { return fs.readFileSync(path.join(outDir, rel), 'utf8'); } catch { return null; } }
function list(rel) { try { return fs.readdirSync(path.join(outDir, rel)).sort(); } catch { return []; } }
function esc(s) { return String(s).replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c])); }

// --- Parse headline gates from real evidence ---
const govuln = read('evidence/SUPPLY-govulncheck.txt') || '';
const govulnOk = /0 vulnerabilities/i.test(govuln) || /No vulnerabilities found/i.test(govuln);

const lic = read('evidence/SUPPLY-licenses.txt') || '';
const licMatch = lic.match(/Non-permissive \(review\):\s*(\d+)/);
const licReview = licMatch ? parseInt(licMatch[1], 10) : null;
const licOk = licReview === 0;

const vet = read('evidence/SUPPLY-govet.txt') || '';
const vetOk = /clean \(exit 0\)/.test(vet);

const ci = read('evidence/SUPPLY-ci-controls.txt') || '';
const ciOk = /all SHA-pinned/.test(ci);

function badge(ok) {
  const c = ok === null ? '#a1a1aa' : (ok ? '#22c55e' : '#ef4444');
  const t = ok === null ? 'N/A' : (ok ? 'PASS' : 'FAIL');
  return `<span style="background:${c};color:#fff;padding:2px 10px;border-radius:4px;font-weight:600;font-size:12px">${t}</span>`;
}

const binders = list('binders');
const evidence = list('evidence');

const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>EBS Compliance Binder — ${esc(sha)}</title>
<style>
 body{font-family:Inter,system-ui,sans-serif;max-width:880px;margin:40px auto;padding:0 20px;color:#18181b;line-height:1.5}
 h1{margin-bottom:4px} .muted{color:#71717a;font-size:14px}
 table{border-collapse:collapse;width:100%;margin:16px 0} td,th{border:1px solid #e4e4e7;padding:8px 10px;text-align:left;font-size:14px}
 th{background:#f4f4f5} code{background:#f4f4f5;padding:1px 5px;border-radius:3px;font-size:13px}
 .gate{display:flex;gap:10px;align-items:center;margin:6px 0}
</style></head><body>
<h1>Eight.ly Backup Server — Compliance Evidence Binder</h1>
<p class="muted">Self-attested · git <code>${esc(sha)}</code> · AGPL-3.0-only · frameworks: CIS Docker v1.6.0, OWASP ASVS v4.0.3 L2, NIST CSF 2.0</p>

<h2>Supply-chain gates (from real evidence)</h2>
<div class="gate">${badge(govulnOk)} <span>govulncheck — 0 reachable vulnerabilities</span></div>
<div class="gate">${badge(licOk)} <span>License gate — ${licReview === null ? 'unknown' : licReview} non-permissive (review) findings</span></div>
<div class="gate">${badge(vetOk)} <span>go vet ./... — clean</span></div>
<div class="gate">${badge(ciOk)} <span>CI actions — all SHA-pinned</span></div>

<h2>Framework binders &amp; supply-chain docs</h2>
<table><tr><th>Document</th></tr>
${binders.map(b => `<tr><td><a href="binders/${esc(b)}">${esc(b)}</a></td></tr>`).join('\n')}
</table>

<h2>Evidence snapshots (${evidence.length})</h2>
<table><tr><th>File</th></tr>
${evidence.map(e => `<tr><td><a href="evidence/${esc(e)}">${esc(e)}</a></td></tr>`).join('\n')}
</table>

<h2>Attestation</h2>
<p>See <a href="attestation.json">attestation.json</a> (git SHA, SBOM hash, per-evidence-file SHA-256) and <a href="manifest.sha256">manifest.sha256</a> (covers every file in this binder).</p>
</body></html>`;

process.stdout.write(html);
