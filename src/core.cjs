'use strict';
/**
 * playtrace-guard — privacy audit for game telemetry schemas.
 * Verification aid only: it flags risk patterns in a declared schema.
 * It is NOT legal advice and cannot certify COPPA/GDPR compliance.
 */

const CATEGORY_RULES = [
  ['email', /(^|_)(e[-_]?mail|parent_email)(_|$)/i],
  ['phone', /(^|_)(phone|mobile_number|sms)(_|$)/i],
  ['precise_location', /(^|_)(lat|latitude|lng|lon|longitude|gps|precise_location|geolocation)(_|$)/i],
  ['coarse_location', /(^|_)(country|region|city|coarse_location|locale_region)(_|$)/i],
  ['ip_address', /(^|_)(ip|ip_address|remote_addr)(_|$)/i],
  ['advertising_id', /(^|_)(idfa|gaid|advertising_id|ad_id|appsflyer_id|adjust_id)(_|$)/i],
  ['device_id', /(^|_)(device_id|deviceid|hardware_id|machine_id|fingerprint)(_|$)/i],
  ['persistent_id', /(^|_)(user_id|player_id|account_id|persistent_id|cross_session_id|visitor_id)(_|$)/i],
  ['session_id', /(^|_)(session_id|match_id|server_id)(_|$)/i],
  ['voice', /(^|_)(voice|audio_recording|microphone|voice_clip)(_|$)/i],
  ['biometric', /(^|_)(face|facial|biometric|fingerprint_template|voiceprint|selfie)(_|$)/i],
  ['chat_text', /(^|_)(chat|message_text|free_text|player_text|comment_text|display_name_text)(_|$)/i],
  ['username', /(^|_)(username|display_name|player_name|screen_name)(_|$)/i],
  ['birthdate', /(^|_)(birth|dob|date_of_birth|exact_age)(_|$)/i],
  ['age_band', /(^|_)(age_band|age_group|age_range|is_under_13|is_child)(_|$)/i],
  ['purchase', /(^|_)(purchase|receipt|transaction_id|spend|payment)(_|$)/i],
  ['contact', /(^|_)(contact|address|postal|school_name)(_|$)/i],
];

const DIRECT_IDENTIFIERS = new Set(['email','phone','contact','birthdate','username']);
const PERSISTENT_IDENTIFIERS = new Set(['ip_address','advertising_id','device_id','persistent_id']);
const SENSITIVE = new Set(['precise_location','voice','biometric','chat_text','birthdate']);
const PERSONAL = new Set([...DIRECT_IDENTIFIERS, ...PERSISTENT_IDENTIFIERS, ...SENSITIVE, 'coarse_location','purchase','age_band']);
const NON_ESSENTIAL_PURPOSES = new Set(['analytics','advertising','marketing','personalization','profiling','product_analytics','monetization']);
const AD_PURPOSES = new Set(['advertising','marketing','profiling']);

function classifyField(field) {
  if (!field || typeof field !== 'object') return 'unknown';
  if (field.category) return String(field.category);
  const hay = `${field.name || ''}_${field.type || ''}`.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
  for (const [cat, re] of CATEGORY_RULES) if (re.test(hay)) return cat;
  if (field.freeText) return 'chat_text';
  return 'gameplay';
}

function isPersonalCategory(cat) { return PERSONAL.has(cat); }

function finding(code, severity, path, message, remediation) {
  return { code, severity, path, message, remediation };
}

function validateSchemaShape(schema) {
  const problems = [];
  if (!schema || typeof schema !== 'object' || Array.isArray(schema))
    return ['schema must be a JSON object'];
  if (!Array.isArray(schema.events)) problems.push('schema.events must be an array');
  else schema.events.forEach((e, i) => {
    if (!e || typeof e !== 'object') problems.push(`events[${i}] must be an object`);
    else {
      if (!e.name) problems.push(`events[${i}].name is required`);
      if (e.fields !== undefined && !Array.isArray(e.fields)) problems.push(`events[${i}].fields must be an array`);
    }
  });
  if (schema.sdks !== undefined && !Array.isArray(schema.sdks)) problems.push('schema.sdks must be an array');
  return problems;
}

function auditTelemetry(schema, options = {}) {
  const shape = validateSchemaShape(schema);
  const findings = shape.map((m) => finding('PT000', 'error', '$', m, 'Fix the schema shape; see README for the format.'));
  const events = Array.isArray(schema && schema.events) ? schema.events : [];
  const audience = (schema && schema.audience) || {};
  const consent = (schema && schema.consent) || {};
  const rights = (schema && schema.rights) || {};
  const minAge = typeof audience.minAge === 'number' ? audience.minAge : null;
  const childAudience = audience.directedToChildren === true || (minAge !== null && minAge < 13);
  const minorAudience = childAudience || (minAge !== null && minAge < 18) || audience.mixedAudience === true;
  const parentalConsent = consent.mode === 'parental' || audience.parentalConsent === true;
  const inventory = [];
  let personalFieldCount = 0;

  const seenEvents = new Set();
  events.forEach((event, ei) => {
    const epath = `events[${ei}]${event.name ? ` (${event.name})` : ''}`;
    if (event.name) {
      if (seenEvents.has(event.name))
        findings.push(finding('PT016', 'warning', epath, `Duplicate event name "${event.name}".`, 'Merge the definitions or rename one; duplicate names make retention and consent rules ambiguous.'));
      seenEvents.add(event.name);
    }
    const purpose = String(event.purpose || '').toLowerCase();
    if (!purpose)
      findings.push(finding('PT010', 'warning', epath, 'Event has no declared purpose.', 'Declare a purpose (gameplay, analytics, safety, advertising, …); purpose drives consent and retention rules.'));
    if (!event.lawfulBasis && purpose && purpose !== 'gameplay')
      findings.push(finding('PT010', 'warning', epath, 'Non-gameplay event has no declared lawful basis.', 'Record the GDPR lawful basis (consent, contract, legitimate interests, …) or remove the event.'));
    if (AD_PURPOSES.has(purpose) && childAudience)
      findings.push(finding('PT006', 'error', epath, 'Advertising/profiling purpose in a child-directed game.', 'Do not use child data for behavioral advertising or profiling; use contextual ads only.'));
    else if (AD_PURPOSES.has(purpose) && minorAudience)
      findings.push(finding('PT006', 'warning', epath, 'Advertising/profiling purpose with a possible minor audience.', 'Gate personalized advertising by verified age; default minors to non-personalized ads.'));

    const retention = event.retentionDays;
    if (retention === undefined || retention === null || retention === 'indefinite') {
      findings.push(finding('PT008', childAudience ? 'error' : 'warning', epath,
        'No finite retention period declared.', 'Set retentionDays and delete or aggregate after it; indefinite retention is a minimization failure.'));
    } else if (typeof retention === 'number') {
      if (childAudience && retention > 365)
        findings.push(finding('PT008', 'warning', epath, `Retention of ${retention} days for child data exceeds one year.`, 'Shorten retention for child data or document why it is strictly necessary.'));
      else if (retention > 730)
        findings.push(finding('PT008', 'warning', epath, `Retention of ${retention} days exceeds two years.`, 'Shorten retention or aggregate/anonymize earlier.'));
    }

    const thirdParties = Array.isArray(event.thirdParties) ? event.thirdParties : [];
    if (thirdParties.length && childAudience && !parentalConsent)
      findings.push(finding('PT007', 'error', epath, `Event is shared with third parties (${thirdParties.join(', ')}) in a child-directed game without parental consent.`, 'Remove third-party sharing for children or obtain verifiable parental consent and disclose each recipient.'));
    else if (thirdParties.length && event.disclosedInPrivacyPolicy !== true)
      findings.push(finding('PT007', 'warning', epath, `Event is shared with third parties (${thirdParties.join(', ')}) but not marked as disclosed.`, 'List every recipient in the privacy notice and set disclosedInPrivacyPolicy: true.'));

    if (NON_ESSENTIAL_PURPOSES.has(purpose)) {
      if (consent.beforeCollection === false)
        findings.push(finding('PT009', 'error', epath, 'Non-essential telemetry is collected before consent.', 'Do not fire this event until the player (or parent) has consented.'));
      else if (!consent.mode || consent.mode === 'none')
        findings.push(finding('PT009', childAudience ? 'error' : 'warning', epath, 'Non-essential telemetry with no consent mechanism declared.', 'Declare consent.mode (opt-in / parental) and gate the event on it.'));
      else if (consent.mode === 'opt-out' && childAudience)
        findings.push(finding('PT009', 'error', epath, 'Opt-out consent is not sufficient for child-directed non-essential telemetry.', 'Use verifiable parental consent before collection.'));
    }

    const seenFields = new Set();
    (Array.isArray(event.fields) ? event.fields : []).forEach((field, fi) => {
      const cat = classifyField(field);
      const fpath = `${epath}.fields[${fi}]${field.name ? ` (${field.name})` : ''}`;
      inventory.push({ event: event.name || `#${ei}`, field: field.name || `#${fi}`, category: cat, purpose: purpose || null, retentionDays: retention ?? null, thirdParties });
      if (field.name) {
        if (seenFields.has(field.name))
          findings.push(finding('PT016', 'warning', fpath, `Duplicate field name "${field.name}" in one event.`, 'Remove the duplicate definition.'));
        seenFields.add(field.name);
      }
      if (!PERSONAL.has(cat)) return;
      personalFieldCount++;

      if (DIRECT_IDENTIFIERS.has(cat) && childAudience && !parentalConsent)
        findings.push(finding('PT001', 'error', fpath, `Direct identifier (${cat}) collected from children without parental consent.`, 'Remove the field, or collect it only with verifiable parental consent for a stated purpose.'));
      if (PERSISTENT_IDENTIFIERS.has(cat) && childAudience && (AD_PURPOSES.has(purpose) || thirdParties.length))
        findings.push(finding('PT002', 'error', fpath, `Persistent identifier (${cat}) used for advertising/sharing with a child audience.`, 'Persistent identifiers for children must stay within internal operations; never for ads or third-party profiling.'));
      else if (cat === 'advertising_id' && minorAudience)
        findings.push(finding('PT002', 'warning', fpath, 'Advertising ID collected with a possible minor audience.', 'Do not collect advertising IDs from minors; gate by age or drop the field.'));
      if (cat === 'precise_location')
        findings.push(finding('PT003', childAudience ? 'error' : 'warning', fpath, 'Precise geolocation in telemetry.', childAudience ? 'Remove precise location for children; coarse region is almost always enough.' : 'Downgrade to coarse location unless precise coordinates are strictly necessary and consented.'));
      if ((cat === 'voice' || cat === 'biometric')) {
        const longRetention = typeof retention !== 'number' || retention > 30;
        findings.push(finding('PT004', childAudience || longRetention ? 'error' : 'warning', fpath,
          `${cat === 'voice' ? 'Voice' : 'Biometric'} data in telemetry${longRetention ? ' without short retention' : ''}.`,
          'Voice/biometric data is personal information for children; process transiently, retain briefly for a stated safety purpose, and never train models on it without explicit consent.'));
      }
      if (cat === 'chat_text' || field.freeText)
        findings.push(finding('PT005', childAudience ? 'error' : 'warning', fpath, 'Free-text / chat content in telemetry.', 'Telemetry should carry counts and categories, not raw player text — especially from children. Moderate in the chat pipeline, not analytics.'));
      if (cat === 'birthdate')
        findings.push(finding('PT017', 'warning', fpath, 'Exact birthdate collected where an age band would do.', 'Store an age band or an is_child flag instead of a full date of birth.'));
      if (field.anonymous === true && (field.hashed === true || PERSISTENT_IDENTIFIERS.has(cat) || DIRECT_IDENTIFIERS.has(cat)))
        findings.push(finding('PT012', 'warning', fpath, 'Field is marked anonymous but is a (possibly hashed) identifier — that is pseudonymous, not anonymous.', 'Treat hashed IDs as personal data: consent, retention, deletion and disclosure rules still apply.'));
      if (DIRECT_IDENTIFIERS.has(cat) && NON_ESSENTIAL_PURPOSES.has(purpose))
        findings.push(finding('PT015', 'warning', fpath, `Direct identifier (${cat}) attached to a ${purpose} event.`, 'Data minimization: analytics rarely needs to know who the player is. Use a rotating session ID.'));
    });
  });

  (Array.isArray(schema && schema.sdks) ? schema.sdks : []).forEach((sdk, si) => {
    const spath = `sdks[${si}]${sdk.name ? ` (${sdk.name})` : ''}`;
    const collects = Array.isArray(sdk.collects) ? sdk.collects : [];
    const risky = collects.filter((c) => PERSISTENT_IDENTIFIERS.has(c) || DIRECT_IDENTIFIERS.has(c) || SENSITIVE.has(c));
    if (risky.length && childAudience && !parentalConsent)
      findings.push(finding('PT014', 'error', spath, `SDK collects ${risky.join(', ')} in a child-directed game.`, 'Use a child-safe SDK configuration, disable identifier collection, or remove the SDK for child accounts.'));
    if (sdk.consentGated !== true && NON_ESSENTIAL_PURPOSES.has(String(sdk.purpose || '').toLowerCase()))
      findings.push(finding('PT014', 'warning', spath, 'Non-essential SDK is not marked consent-gated.', 'Initialize the SDK only after consent; many SDKs phone home on init.'));
    if (sdk.shared === true && sdk.disclosedInPrivacyPolicy !== true)
      findings.push(finding('PT007', 'warning', spath, 'SDK shares data but is not marked as disclosed.', 'Disclose the SDK and what it receives in the privacy notice.'));
  });

  if (personalFieldCount > 0) {
    if (audience.mixedAudience === true && audience.ageGate !== true)
      findings.push(finding('PT013', 'warning', 'audience', 'Mixed-audience game collects personal data with no age gate declared.', 'Add a neutral age screen so child protections apply before collection, not after.'));
    if (rights.deletion !== true)
      findings.push(finding('PT011', childAudience ? 'error' : 'warning', 'rights', 'Personal data is collected but no deletion path is declared.', 'Provide deletion (parental deletion for children) covering telemetry stores and third parties.'));
    if (rights.export !== true && !childAudience)
      findings.push(finding('PT011', 'warning', 'rights', 'Personal data is collected but no export/access path is declared.', 'Support data access/export requests for telemetry tied to a player.'));
  }

  const errors = findings.filter((f) => f.severity === 'error').length;
  const warnings = findings.filter((f) => f.severity === 'warning').length;
  const score = Math.max(0, 100 - errors * 15 - warnings * 4);
  return {
    ok: errors === 0,
    score,
    summary: { errors, warnings, events: events.length, personalFields: personalFieldCount, childAudience, minorAudience },
    findings,
    inventory,
  };
}

function fieldKey(e, f) { return `${e.name || ''}.${f.name || ''}`; }

function diffSchemas(before, after) {
  const findings = [];
  const index = (s) => {
    const map = new Map();
    for (const e of (s && s.events) || []) for (const f of e.fields || []) map.set(fieldKey(e, f), { event: e, field: f, category: classifyField(f) });
    return map;
  };
  const a = index(before), b = index(after);
  for (const [key, cur] of b) {
    const prev = a.get(key);
    if (!prev) {
      if (PERSONAL.has(cur.category))
        findings.push(finding('PT101', SENSITIVE.has(cur.category) || DIRECT_IDENTIFIERS.has(cur.category) ? 'error' : 'warning', key,
          `New personal field (${cur.category}) added.`, 'Review consent, disclosure and retention before shipping this field.'));
      continue;
    }
    if (prev.category !== cur.category && PERSONAL.has(cur.category))
      findings.push(finding('PT102', 'warning', key, `Field category changed ${prev.category} -> ${cur.category}.`, 'Re-review this field under its new category.'));
  }
  const eventsOf = (s) => new Map(((s && s.events) || []).map((e) => [e.name, e]));
  const ea = eventsOf(before), eb = eventsOf(after);
  for (const [name, cur] of eb) {
    const prev = ea.get(name);
    if (!prev) continue;
    const ra = prev.retentionDays, rb = cur.retentionDays;
    if (typeof ra === 'number' && (typeof rb !== 'number' || rb > ra))
      findings.push(finding('PT103', 'warning', name, `Retention increased (${ra} -> ${rb ?? 'indefinite'} days).`, 'Longer retention needs a documented reason and a privacy-notice update.'));
    const newParties = (cur.thirdParties || []).filter((p) => !(prev.thirdParties || []).includes(p));
    if (newParties.length)
      findings.push(finding('PT104', 'error', name, `New third-party recipients: ${newParties.join(', ')}.`, 'Disclose new recipients and re-check child-data sharing rules.'));
    if (!AD_PURPOSES.has(String(prev.purpose || '').toLowerCase()) && AD_PURPOSES.has(String(cur.purpose || '').toLowerCase()))
      findings.push(finding('PT105', 'error', name, `Purpose changed to ${cur.purpose}.`, 'Purpose change to advertising/profiling needs fresh consent and age gating.'));
  }
  const consentRank = { parental: 3, 'opt-in': 2, 'opt-out': 1, none: 0 };
  const ca = consentRank[(before && before.consent && before.consent.mode) || 'none'] ?? 0;
  const cb = consentRank[(after && after.consent && after.consent.mode) || 'none'] ?? 0;
  if (cb < ca)
    findings.push(finding('PT106', 'error', 'consent', 'Consent mechanism weakened.', 'Do not weaken consent without legal review.'));
  return { ok: !findings.some((f) => f.severity === 'error'), findings };
}

function inventoryMarkdown(schema) {
  const report = auditTelemetry(schema);
  const lines = [
    `# Telemetry data inventory${schema && schema.name ? ` — ${schema.name}` : ''}`,
    '',
    `Score: ${report.score}/100 · Errors: ${report.summary.errors} · Warnings: ${report.summary.warnings}`,
    '',
    '| Event | Field | Category | Purpose | Retention (days) | Third parties |',
    '|---|---|---|---|---|---|',
  ];
  for (const row of report.inventory)
    lines.push(`| ${row.event} | ${row.field} | ${row.category} | ${row.purpose || '—'} | ${row.retentionDays ?? '—'} | ${row.thirdParties.join(', ') || '—'} |`);
  if (report.findings.length) {
    lines.push('', '## Findings', '');
    for (const f of report.findings) lines.push(`- **${f.severity.toUpperCase()} ${f.code}** \`${f.path}\` — ${f.message} _Fix:_ ${f.remediation}`);
  }
  lines.push('', '_Generated by playtrace-guard. A verification aid, not legal advice._');
  return lines.join('\n') + '\n';
}

module.exports = { auditTelemetry, diffSchemas, inventoryMarkdown, classifyField, isPersonalCategory, validateSchemaShape };
