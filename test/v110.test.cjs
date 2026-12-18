'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { auditTelemetry, diffSchemas, classifyField, validateSchemaShape } = require('../src/core.cjs');

const codes = (r) => r.findings.map((f) => f.code);
const kidsSchema = (events, over = {}) => ({
  audience: { minAge: 9, directedToChildren: true }, consent: { mode: 'parental', beforeCollection: true },
  rights: { deletion: true }, events, ...over,
});
const ev = (fields, over = {}) => ({ name: 'e', purpose: 'gameplay', retentionDays: 30, fields, ...over });

test('counters, flags and durations of sensitive things are gameplay, not personal data', () => {
  for (const name of ['chat_enabled', 'chat_messages_count', 'voice_clip_duration_ms', 'is_voice_chat_enabled', 'username_length', 'hasEmail', 'faceCount'])
    assert.equal(classifyField({ name }), 'gameplay', name);
  assert.equal(classifyField({ name: 'allowChat', type: 'boolean' }), 'gameplay');
});
test('real content fields stay personal; explicit category and freeText win', () => {
  assert.equal(classifyField({ name: 'chat_text' }), 'chat_text');
  assert.equal(classifyField({ name: 'voice_clip' }), 'voice');
  assert.equal(classifyField({ name: 'parentEmail' }), 'email');
  assert.equal(classifyField({ name: 'chat_count', category: 'chat_text' }), 'chat_text');
  assert.equal(classifyField({ name: 'chat_count', freeText: true }), 'chat_text');
  assert.equal(classifyField({ name: 'lat' }), 'precise_location');
});
test('a kids game logging chat_enabled no longer gets a false PT005', () => {
  const r = auditTelemetry(kidsSchema([ev([{ name: 'chat_enabled' }, { name: 'chat_messages_sent_count' }])]));
  assert.ok(!codes(r).includes('PT005'));
  assert.equal(r.summary.personalFields, 0);
});

test('null / malformed events, fields and sdks do not crash and are reported', () => {
  const r = auditTelemetry({ events: [null, { name: 'a', fields: [null, 5, { name: 'x' }] }], sdks: [null] });
  assert.equal(r.ok, false);
  assert.ok(r.findings.some((f) => f.code === 'PT000' && /events\[0\]/.test(f.message)));
  assert.ok(r.findings.some((f) => f.code === 'PT000' && /fields\[0\]/.test(f.message)));
  assert.doesNotThrow(() => diffSchemas({ events: [null] }, { events: [{ name: 'a', fields: [null] }] }));
});
test('bad retentionDays values are errors instead of silently passing', () => {
  for (const bad of ['90', -1, NaN, {}]) {
    const p = validateSchemaShape({ events: [{ name: 'a', retentionDays: bad }] });
    assert.ok(p.some((m) => /retentionDays/.test(m)), String(bad));
  }
  assert.deepEqual(validateSchemaShape({ events: [{ name: 'a', retentionDays: 'indefinite' }, { name: 'b', retentionDays: 0 }, { name: 'c' }] }), []);
});

test('suppression with a reason moves the finding to report.suppressed and fixes the score', () => {
  const s = kidsSchema([ev([{ name: 'username' }])], { consent: { mode: 'none' } });
  const before = auditTelemetry(s);
  assert.ok(codes(before).includes('PT001'));
  s.suppressions = [{ code: 'PT001', path: 'events[0]', reason: 'Parent-set nickname, parental consent captured out of band (ticket 12).' }];
  const after = auditTelemetry(s);
  assert.ok(!codes(after).includes('PT001'));
  assert.ok(after.suppressed.some((f) => f.code === 'PT001' && /ticket 12/.test(f.suppressedBy)));
  assert.equal(after.summary.suppressed, after.suppressed.length);
  assert.ok(after.score > before.score);
});
test('suppression without a reason is ignored and warned about; PT000 cannot be suppressed', () => {
  const s = kidsSchema([ev([{ name: 'username' }])], { consent: { mode: 'none' }, suppressions: [{ code: 'PT001' }, { code: 'PT000', reason: 'nope' }] });
  const r = auditTelemetry(s);
  assert.ok(codes(r).includes('PT001'));
  assert.ok(r.findings.some((f) => f.code === 'PT000' && /no reason/.test(f.message)));
});
test('suppression path does not leak across events[1] vs events[10]', () => {
  const events = Array.from({ length: 11 }, (_, i) => ev([{ name: 'username' }], { name: `e${i}` }));
  const r = auditTelemetry(kidsSchema(events, { consent: { mode: 'none' }, suppressions: [{ code: 'PT001', path: 'events[1]', reason: 'only event 1' }] }));
  assert.equal(r.suppressed.filter((f) => f.code === 'PT001').length, 1);
  assert.ok(r.findings.filter((f) => f.code === 'PT001').length >= 10);
});
test('options.ignore drops codes but keeps them visible in suppressed', () => {
  const r = auditTelemetry(kidsSchema([ev([{ name: 'username' }])], { consent: { mode: 'none' } }), { ignore: ['PT001'] });
  assert.ok(!codes(r).includes('PT001'));
  assert.ok(r.suppressed.some((f) => f.code === 'PT001' && f.suppressedBy === '--ignore'));
});

test('PT018: recipient not declared in sdks[] (only when sdks[] is modelled)', () => {
  const s = kidsSchema([ev([{ name: 'level_id' }], { thirdParties: ['AdsCo', 'KnownSdk'] })]);
  assert.ok(!codes(auditTelemetry(s)).includes('PT018'));
  s.sdks = [{ name: 'knownsdk', purpose: 'analytics', consentGated: true }];
  const r = auditTelemetry(s);
  const f = r.findings.filter((x) => x.code === 'PT018');
  assert.equal(f.length, 1);
  assert.match(f[0].message, /AdsCo/);
});
test('SDK collects accepts raw names like IDFA / deviceId, not just category names', () => {
  const r = auditTelemetry(kidsSchema([ev([])], { consent: { mode: 'none' }, sdks: [{ name: 'S', purpose: 'gameplay', collects: ['IDFA', 'deviceId'], consentGated: true }] }));
  assert.ok(r.findings.some((f) => f.code === 'PT014' && /IDFA/.test(f.message)));
});

const adult = (over = {}) => ({
  audience: { minAge: 16, mixedAudience: true, ageGate: true }, consent: { mode: 'opt-in', beforeCollection: true },
  rights: { deletion: true, export: true, correction: true },
  sdks: [{ name: 'Metrics', collects: ['session_id'], consentGated: true }],
  events: [{ name: 'a', purpose: 'analytics', lawfulBasis: 'consent', retentionDays: 30, fields: [{ name: 'level_id' }] }], ...over,
});
test('diff: audience turned child-directed, age gate removed, collection before consent', () => {
  const after = adult({ audience: { minAge: 9, directedToChildren: true, mixedAudience: true }, consent: { mode: 'opt-in', beforeCollection: false } });
  const c = diffSchemas(adult(), after).findings.map((f) => f.code);
  assert.ok(c.includes('PT107')); assert.ok(c.includes('PT108')); assert.ok(c.includes('PT109'));
});
test('diff: dropped deletion/export rights are errors', () => {
  const r = diffSchemas(adult(), adult({ rights: { deletion: false, export: true } }));
  assert.equal(r.ok, false);
  assert.deepEqual(r.findings.map((f) => f.path), ['rights.deletion', 'rights.correction']);
});
test('diff: new SDK warns; new collects or lost consent gate errors', () => {
  const grew = adult({ sdks: [{ name: 'Metrics', collects: ['session_id', 'advertising_id'], consentGated: false }, { name: 'NewSdk' }] });
  const r = diffSchemas(adult(), grew);
  const sev = Object.fromEntries(r.findings.filter((f) => f.code === 'PT111').map((f) => [f.message.slice(0, 12), f.severity]));
  assert.equal(r.findings.filter((f) => f.code === 'PT111').length, 3);
  assert.equal(r.ok, false);
  assert.ok(sev['New SDK "New'] === 'warning');
});
test('diff: brand-new event that shares with third parties is flagged', () => {
  const after = adult(); after.events.push({ name: 'b', purpose: 'analytics', thirdParties: ['AdsCo'], fields: [] });
  assert.ok(diffSchemas(adult(), after).findings.some((f) => f.code === 'PT104' && f.path === 'b'));
});
test('diff: identical rich schemas stay clean; ignore works', () => {
  assert.deepEqual(diffSchemas(adult(), adult()).findings, []);
  const r = diffSchemas(adult(), adult({ rights: { deletion: false, export: true, correction: true } }), { ignore: ['PT110'] });
  assert.equal(r.ok, true);
});

// ---- CLI ----
const cli = path.join(__dirname, '..', 'bin', 'cli.cjs');
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ptg-'));
const write = (n, o) => { const p = path.join(tmp, n); fs.writeFileSync(p, JSON.stringify(o)); return p; };
test('CLI: --fail-on value is not treated as a file; bad value is a usage error', () => {
  const good = write('good.json', adult());
  assert.deepEqual(auditTelemetry(adult()).findings, []);
  assert.equal(run('audit', good, '--fail-on', 'warning').status, 0);
  const bad = run('audit', good, '--fail-on', 'bogus');
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /--fail-on/);
  assert.equal(run('audit', good, '--nope').status, 2);
});
test('CLI: --ignore (comma list and = form) changes exit code; diff honours --fail-on', () => {
  const bad = write('bad.json', kidsSchema([ev([{ name: 'username' }])], { consent: { mode: 'none' } }));
  assert.equal(run('audit', bad).status, 1);
  const codesToIgnore = [...new Set(auditTelemetry(JSON.parse(fs.readFileSync(bad, 'utf8'))).findings.map((f) => f.code))].join(',');
  assert.equal(run('audit', bad, '--ignore', codesToIgnore).status, 0);
  assert.equal(run('audit', bad, `--ignore=${codesToIgnore}`, '--fail-on=error').status, 0);
  const a = write('a.json', adult()), b = write('b.json', adult({ rights: { deletion: false } }));
  assert.equal(run('diff', a, b).status, 1);
  assert.equal(run('diff', a, b, '--fail-on', 'never').status, 0);
  assert.equal(run('diff', a, b, '--ignore', 'PT110').status, 0);
});
test('CLI: json output includes suppressed list', () => {
  const bad = write('bad2.json', kidsSchema([ev([{ name: 'username' }])], { consent: { mode: 'none' } }));
  const out = JSON.parse(run('audit', bad, '--json', '--ignore', 'PT001').stdout);
  assert.ok(out.suppressed.length >= 1);
});
