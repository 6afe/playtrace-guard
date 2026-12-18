# playtrace-guard

**Privacy audit for game telemetry schemas — built for kids and mixed-audience games.**

Declare what your game collects (events, fields, purposes, retention, third
parties, SDKs, audience age, consent model) and playtrace-guard flags the
risk patterns that get game studios in trouble under COPPA and GDPR:
direct identifiers from children, persistent IDs shared with ad SDKs,
precise location, voice/biometric data, raw chat text in analytics,
indefinite retention, collection before consent, missing deletion paths,
and "anonymous" hashed IDs that are really pseudonymous. It can also diff
two schema versions and fail CI on a privacy regression, and generate a
Markdown data inventory for your privacy notice / records of processing.

Zero dependencies. ESM + CJS. Node ≥ 18.

> **Honest scope:** this is a verification aid over a *declared* schema. It
> cannot see what an SDK actually transmits, and it is **not legal advice**
> and cannot certify COPPA/GDPR compliance. It catches the mechanical
> mistakes early so a human (and, for a kids game, a lawyer) reviews a
> short list instead of a raw event dump.

## Why this exists (gap evidence)

Checked 2026-12-17 on npm, GitHub and the web:

- The guidance layer is crowded — compliance guides for gaming platforms
  (e.g. https://www.strapdata.com/gdpr-coppa-compliance-gaming/) and agent
  skills that *plan* a telemetry taxonomy
  (https://affpapa.org/en/nevibecode/skills/game-analytics-setup) — but
  they produce documents, not a runnable check.
- Analytics SDKs (GameAnalytics, Unity Analytics, PostHog, …) collect and
  chart events; none audits your event schema against child-privacy rules
  before you ship it. On Roblox, custom analytics fields are free-form
  dictionaries, so nothing stops a developer putting a device ID or chat
  text into an event.
- `npm search "game telemetry privacy"` returns framework telemetry
  packages (e.g. `@nuxt/telemetry`), not a game telemetry privacy checker.
  No equivalent zero-dependency schema auditor + regression differ was
  found.

playtrace-guard fills that specific hole: an offline, CI-friendly auditor
for the schema itself, with kids-game rules first-class.

## Install

```sh
npm install playtrace-guard
# or run once:
npx playtrace-guard audit telemetry.schema.json
```

## Quick start

```json
{
  "name": "my-game",
  "audience": { "minAge": 9, "directedToChildren": true, "ageGate": true },
  "consent": { "mode": "opt-out", "beforeCollection": false },
  "rights": { "deletion": false },
  "events": [
    { "name": "level_completed", "purpose": "analytics", "retentionDays": "indefinite",
      "thirdParties": ["ExampleAds"],
      "fields": [{ "name": "level_id" }, { "name": "device_id" }, { "name": "chat_text", "freeText": true }] }
  ],
  "sdks": [{ "name": "ExampleAds", "purpose": "advertising", "collects": ["advertising_id"], "consentGated": false }]
}
```

```sh
$ npx playtrace-guard audit telemetry.schema.json
ERROR   PT008 … No finite retention period declared.
ERROR   PT007 … shared with third parties in a child-directed game without parental consent.
ERROR   PT009 … Non-essential telemetry is collected before consent.
ERROR   PT002 … Persistent identifier (device_id) used for advertising/sharing with a child audience.
ERROR   PT005 … Free-text / chat content in telemetry.
ERROR   PT014 … SDK collects advertising_id in a child-directed game.
ERROR   PT011 … no deletion path is declared.
score 0/100 · 7 error(s), 2 warning(s)   (exit code 1)
```

See `examples/kids-game.schema.json` (fails) and `examples/clean.schema.json` (passes).

## CLI

```sh
playtrace-guard audit <schema.json> [--json] [--fail-on error|warning|never] [--ignore PT015,PT018]
playtrace-guard diff <before.json> <after.json> [--json] [--fail-on ...] [--ignore ...]   # privacy-regression gate for CI
playtrace-guard inventory <schema.json>                    # Markdown data inventory
```

Exit codes: `0` clean, `1` findings at/above `--fail-on` (default `error`),
`2` usage/IO error.

## Library

```js
import { auditTelemetry, diffSchemas, inventoryMarkdown, classifyField } from 'playtrace-guard';
// or: const { auditTelemetry } = require('playtrace-guard');

const report = auditTelemetry(schema);
// { ok, score, summary: { errors, warnings, events, personalFields, childAudience, minorAudience },
//   findings: [{ code, severity, path, message, remediation }], inventory: [...] }

const regressions = diffSchemas(oldSchema, newSchema); // new personal fields, longer retention,
// new third parties, purpose change to advertising, weakened consent
```

Field categories are inferred from names (`parent_email` → `email`,
`idfa` → `advertising_id`, `gps_lat` → `precise_location`, `voice_clip` →
`voice`, …) or set explicitly with `"category"`. Known categories include
`email`, `phone`, `precise_location`, `coarse_location`, `ip_address`,
`advertising_id`, `device_id`, `persistent_id`, `session_id`, `voice`,
`biometric`, `chat_text`, `username`, `birthdate`, `age_band`, `purchase`,
`contact`, and `gameplay` (the default for unrecognized fields).

## Rules

| Code | Flags |
|---|---|
| PT001 | Direct identifier from children without parental consent |
| PT002 | Persistent identifier used for ads/sharing with children; ad ID with minors |
| PT003 | Precise geolocation in telemetry |
| PT004 | Voice/biometric data, especially with long retention |
| PT005 | Free-text / chat content in telemetry |
| PT006 | Advertising/profiling purpose with a child/minor audience |
| PT007 | Third-party sharing without consent or disclosure |
| PT008 | Missing/indefinite or excessive retention |
| PT009 | Non-essential collection before consent; opt-out for children |
| PT010 | Missing purpose or lawful basis |
| PT011 | No deletion / export path for personal data |
| PT012 | Hashed identifier claimed to be "anonymous" (it is pseudonymous) |
| PT013 | Mixed audience, personal data, no age gate |
| PT014 | SDK collecting identifiers from children; ungated non-essential SDK |
| PT015 | Direct identifier attached to an analytics/ads event (minimization) |
| PT016 | Duplicate event/field names |
| PT017 | Exact birthdate where an age band would do |
| PT018 | Event recipient not declared in `sdks[]` (only checked when `sdks[]` is present) |
| PT101–106 | Diff regressions: new personal field, category change, longer retention, new third party (also on brand-new events), purpose → advertising, weaker consent |
| PT107–111 | Diff regressions: audience became child-directed, age gate removed, collection before consent, deletion/export/correction right dropped, new SDK / SDK collects more / SDK no longer consent-gated |

Severity adapts to the audience: the same field is a warning in an
adult game and an error in a child-directed one.

## Accepted risks (suppressions)

Some findings are decisions, not bugs. Record them in the schema with a written
reason so reviewers see why. They move to `report.suppressed` and out of the
score. A suppression without a `reason` is ignored (and warned about), and
`PT000` shape errors cannot be suppressed.

```json
"suppressions": [
  { "code": "PT015", "path": "events[2]", "reason": "Parent-chosen nickname, parental consent captured in the parent portal." }
]
```

`path` is optional (omit it to suppress the code everywhere); it matches an event
or field path prefix. For a quick CI override use `--ignore PT015,PT018`; those
findings are still listed under `suppressed` in `--json`. Suppressions in the
*after* schema also apply to `diff`.

Field names that are counters, flags or durations of a sensitive thing
(`chat_enabled`, `chat_messages_count`, `voice_clip_duration_ms`, `username_length`)
are classified `gameplay`, not personal data. Set `category` explicitly to override.

## Schema format

Only `events` is required; everything else sharpens the rules.

- `audience`: `{ minAge, directedToChildren, mixedAudience, ageGate, parentalConsent }`
- `consent`: `{ mode: "parental" | "opt-in" | "opt-out" | "none", beforeCollection, granular }`
- `rights`: `{ deletion, export, correction }`
- `events[]`: `{ name, purpose, lawfulBasis, retentionDays, thirdParties[], disclosedInPrivacyPolicy, fields[] }`
  — `purpose` examples: `gameplay`, `analytics`, `safety`, `advertising`, `personalization`.
- `events[].fields[]`: `{ name, type?, category?, freeText?, hashed?, anonymous? }`
- `sdks[]`: `{ name, purpose, collects[] (categories or raw names like "IDFA"), consentGated, shared, disclosedInPrivacyPolicy }`
- `suppressions[]`: `{ code, path?, reason }` (see above)

## Limitations

- Audits the schema you declare; a lying or incomplete schema audits clean.
  Pair it with a payload capture from a real build.
- Category inference is name-based; set `category` explicitly for accuracy.
- Rules encode widely published COPPA/GDPR risk patterns, not jurisdiction-
  specific legal determinations. Get counsel for a kids game.

## License

MIT
