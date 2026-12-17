#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const { auditTelemetry, diffSchemas, inventoryMarkdown } = require('../src/core.cjs');

const HELP = `playtrace-guard — privacy audit for game telemetry schemas

Usage:
  playtrace-guard audit <schema.json> [--json] [--fail-on error|warning|never]
  playtrace-guard diff <before.json> <after.json> [--json]
  playtrace-guard inventory <schema.json>

Exit codes: 0 = clean, 1 = findings at/above --fail-on (default: error), 2 = usage/IO error.
A verification aid, not legal advice.`;

function readJson(path) {
  try { return JSON.parse(fs.readFileSync(path, 'utf8')); }
  catch (e) { console.error(`error: cannot read ${path}: ${e.message}`); process.exit(2); }
}
function printFindings(findings) {
  for (const f of findings) console.log(`${f.severity.toUpperCase().padEnd(7)} ${f.code} ${f.path} — ${f.message}\n        fix: ${f.remediation}`);
}
function main(argv) {
  const [cmd, ...rest] = argv;
  const json = rest.includes('--json');
  const args = rest.filter((a) => !a.startsWith('--'));
  const failOnIdx = rest.indexOf('--fail-on');
  const failOn = failOnIdx >= 0 ? rest[failOnIdx + 1] : 'error';
  if (!cmd || cmd === '--help' || cmd === '-h') { console.log(HELP); return cmd ? 0 : 2; }
  if (cmd === 'audit' && args[0]) {
    const report = auditTelemetry(readJson(args[0]));
    if (json) console.log(JSON.stringify(report, null, 2));
    else {
      printFindings(report.findings);
      console.log(`\nscore ${report.score}/100 · ${report.summary.errors} error(s), ${report.summary.warnings} warning(s), ${report.summary.personalFields} personal field(s)`);
    }
    if (failOn === 'never') return 0;
    if (failOn === 'warning') return report.findings.length ? 1 : 0;
    return report.ok ? 0 : 1;
  }
  if (cmd === 'diff' && args[0] && args[1]) {
    const report = diffSchemas(readJson(args[0]), readJson(args[1]));
    if (json) console.log(JSON.stringify(report, null, 2));
    else { printFindings(report.findings); console.log(report.findings.length ? `\n${report.findings.length} privacy regression(s)` : 'no privacy regressions'); }
    return report.ok ? 0 : 1;
  }
  if (cmd === 'inventory' && args[0]) { process.stdout.write(inventoryMarkdown(readJson(args[0]))); return 0; }
  console.error(HELP); return 2;
}
process.exit(main(process.argv.slice(2)));
