'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { auditTelemetry, diffSchemas, inventoryMarkdown, classifyField, validateSchemaShape } = require('../src/core.cjs');

const codes = (r) => r.findings.map((f) => f.code);
const base = (over = {}) => ({
  audience: { minAge: 16 }, consent: { mode: 'opt-in', beforeCollection: true },
  rights: { deletion: true, export: true },
  events: [{ name: 'level_done', purpose: 'analytics', lawfulBasis: 'consent', retentionDays: 90, fields: [{ name: 'level_id' }] }],
  ...over,
});
const kids = (events, over = {}) => base({
  audience: { minAge: 9, directedToChildren: true },
  consent: { mode: 'none' }, rights: { deletion: true }, events, ...over,
});
const ev = (fields, over = {}) => ({ name: 'e', purpose: 'analytics', lawfulBasis: 'consent', retentionDays: 90, fields, ...over });

test('clean schema scores 100 and is ok', () => { const r = auditTelemetry(base()); assert.equal(r.ok, true); assert.equal(r.score, 100); });
test('classifyField infers categories from names', () => {
  assert.equal(classifyField({ name: 'parent_email' }), 'email');
  assert.equal(classifyField({ name: 'idfa' }), 'advertising_id');
  assert.equal(classifyField({ name: 'gps_lat' }), 'precise_location');
  assert.equal(classifyField({ name: 'level_id' }), 'gameplay');
  assert.equal(classifyField({ name: 'x', category: 'voice' }), 'voice');
});
test('shape problems are errors, not crashes', () => {
  assert.ok(validateSchemaShape(null).length);
  assert.equal(auditTelemetry({}).ok, false);
  assert.equal(auditTelemetry(null).ok, false);
});
test('PT001 direct identifier from children without parental consent', () => {
  assert.ok(codes(auditTelemetry(kids([ev([{ name: 'email' }])]))).includes('PT001'));
});
test('parental consent clears PT001', () => {
  const r = auditTelemetry(kids([ev([{ name: 'email' }])], { consent: { mode: 'parental', beforeCollection: true } }));
  assert.ok(!codes(r).includes('PT001'));
});
test('PT002 persistent id shared for kids; PT006 ads purpose for kids', () => {
  const r = auditTelemetry(kids([ev([{ name: 'device_id' }], { purpose: 'advertising', thirdParties: ['AdsCo'] })]));
  assert.ok(codes(r).includes('PT002')); assert.ok(codes(r).includes('PT006')); assert.ok(codes(r).includes('PT007'));
});
test('PT003 precise location, PT004 voice, PT005 chat text', () => {
  const r = auditTelemetry(kids([ev([{ name: 'latitude' }, { name: 'voice_clip' }, { name: 'chat_text' }])]));
  for (const c of ['PT003', 'PT004', 'PT005']) assert.ok(codes(r).includes(c), c);
});
test('PT008 indefinite retention is an error for kids, warning for adults', () => {
  assert.equal(auditTelemetry(kids([ev([], { retentionDays: 'indefinite' })])).findings.find((f) => f.code === 'PT008').severity, 'error');
  assert.equal(auditTelemetry(base({ events: [ev([], { retentionDays: null })] })).findings.find((f) => f.code === 'PT008').severity, 'warning');
});
test('PT008 long retention warnings', () => {
  assert.ok(codes(auditTelemetry(kids([ev([], { retentionDays: 400 })]))).includes('PT008'));
  assert.ok(codes(auditTelemetry(base({ events: [ev([], { retentionDays: 900 })] }))).includes('PT008'));
});
test('PT009 collection before consent and opt-out for kids', () => {
  assert.ok(codes(auditTelemetry(base({ consent: { mode: 'opt-in', beforeCollection: false } }))).includes('PT009'));
  assert.ok(codes(auditTelemetry(kids([ev([])], { consent: { mode: 'opt-out', beforeCollection: true } }))).includes('PT009'));
});
test('PT010 missing purpose / lawful basis', () => {
  const r = auditTelemetry(base({ events: [{ name: 'x', retentionDays: 10, fields: [] }, ev([] , { lawfulBasis: undefined })] }));
  assert.equal(r.findings.filter((f) => f.code === 'PT010').length, 2);
});
test('PT011 missing deletion/export rights', () => {
  const r = auditTelemetry(base({ rights: {}, events: [ev([{ name: 'user_id' }])] }));
  assert.equal(r.findings.filter((f) => f.code === 'PT011').length, 2);
});
test('PT012 hashed id marked anonymous is pseudonymous', () => {
  assert.ok(codes(auditTelemetry(base({ events: [ev([{ name: 'device_id', hashed: true, anonymous: true }])] }))).includes('PT012'));
});
test('PT013 mixed audience without age gate', () => {
  const r = auditTelemetry(base({ audience: { mixedAudience: true }, events: [ev([{ name: 'user_id' }])] }));
  assert.ok(codes(r).includes('PT013'));
});
test('PT014 risky SDK for kids and ungated SDK', () => {
  const r = auditTelemetry(kids([ev([])], { sdks: [{ name: 'Ads', purpose: 'advertising', collects: ['advertising_id'], consentGated: false }] }));
  assert.equal(r.findings.filter((f) => f.code === 'PT014').length, 2);
});
test('PT015 direct identifier on analytics event; PT017 exact birthdate', () => {
  const r = auditTelemetry(base({ events: [ev([{ name: 'email' }, { name: 'date_of_birth' }])] }));
  assert.ok(codes(r).includes('PT015')); assert.ok(codes(r).includes('PT017'));
});
test('PT016 duplicate event and field names', () => {
  const r = auditTelemetry(base({ events: [ev([{ name: 'a' }, { name: 'a' }]), ev([])] }));
  assert.equal(r.findings.filter((f) => f.code === 'PT016').length, 2);
});
test('score drops with findings and floors at 0', () => {
  const r = auditTelemetry(kids([ev([{ name: 'email' }, { name: 'voice_clip' }], { purpose: 'advertising', retentionDays: null, thirdParties: ['X'] })], { rights: {} }));
  assert.ok(r.score < 50 && r.score >= 0);
});
test('diff: new personal field, retention increase, new third party, purpose change, weaker consent', () => {
  const before = base();
  const after = base({ consent: { mode: 'opt-out' }, events: [{ name: 'level_done', purpose: 'advertising', lawfulBasis: 'consent', retentionDays: 900, thirdParties: ['AdsCo'], fields: [{ name: 'level_id' }, { name: 'email' }] }] });
  const c = codes(diffSchemas(before, after));
  for (const code of ['PT101', 'PT103', 'PT104', 'PT105', 'PT106']) assert.ok(c.includes(code), code);
});
test('diff: identical schemas are clean', () => { assert.equal(diffSchemas(base(), base()).ok, true); assert.equal(diffSchemas(base(), base()).findings.length, 0); });
test('inventory markdown contains table and disclaimer', () => {
  const md = inventoryMarkdown(base({ name: 'demo' }));
  assert.match(md, /Telemetry data inventory — demo/); assert.match(md, /not legal advice/);
});
test('ESM entry re-exports the API', async () => {
  const m = await import('../src/index.mjs');
  assert.equal(typeof m.auditTelemetry, 'function');
});
