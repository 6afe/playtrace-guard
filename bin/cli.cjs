#!/usr/bin/env node
'use strict';
const fs = require('node:fs');
const { auditTelemetry, diffSchemas, inventoryMarkdown } = require('../src/core.cjs');

const HELP = `playtrace-guard — privacy audit for game telemetry schemas

Usage:
  playtrace-guard audit <schema.json> [--json] [--fail-on error|warning|never] [--ignore PT015,PT018]
  playtrace-guard diff <before.json> <after.json> [--json] [--fail-on error|warning|never] [--ignore PT111]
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
  if (!cmd || cmd === '--help' || cmd === '-h') { console.log(HELP); return cmd ? 0 : 2; }
  let json = false, failOn = 'error', ignore = [];
  const args = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    const val = (name) => (a === name ? rest[++i] : a.slice(name.length + 1));
    if (a === '--json') json = true;
    else if (a === '--fail-on' || a.startsWith('--fail-on=')) failOn = val('--fail-on');
    else if (a === '--ignore' || a.startsWith('--ignore=')) ignore = ignore.concat(String(val('--ignore') || '').split(',').map((c) => c.trim()).filter(Boolean));
    else if (a.startsWith('--')) { console.error(`error: unknown option ${a}`); return 2; }
    else args.push(a);
  }
  if (!['error', 'warning', 'never'].includes(failOn)) { console.error(`error: --fail-on must be error, warning or never (got ${failOn})`); return 2; }
  const gate = (report) => (failOn === 'never' ? 0 : failOn === 'warning' ? (report.findings.length ? 1 : 0) : (report.ok ? 0 : 1));
  if (cmd === 'audit' && args[0]) {
    const report = auditTelemetry(readJson(args[0]), { ignore });
    if (json) console.log(JSON.stringify(report, null, 2));
    else {
      printFindings(report.findings);
      console.log(`\nscore ${report.score}/100 · ${report.summary.errors} error(s), ${report.summary.warnings} warning(s), ${report.summary.personalFields} personal field(s)${report.summary.suppressed ? `, ${report.summary.suppressed} suppressed` : ''}`);
    }
    return gate(report);
  }
  if (cmd === 'diff' && args[0] && args[1]) {
    const report = diffSchemas(readJson(args[0]), readJson(args[1]), { ignore });
    if (json) console.log(JSON.stringify(report, null, 2));
    else { printFindings(report.findings); console.log(report.findings.length ? `\n${report.findings.length} privacy regression(s)` : 'no privacy regressions'); }
    return gate(report);
  }
  if (cmd === 'inventory' && args[0]) { process.stdout.write(inventoryMarkdown(readJson(args[0]))); return 0; }
  console.error(HELP); return 2;
}
process.exit(main(process.argv.slice(2)));
