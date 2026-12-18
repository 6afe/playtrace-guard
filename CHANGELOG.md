# Changelog

## 1.1.0 — 2026-12-17 (unpublished; 1.0.0 was never published to npm either)

### Fixed
- Counters/flags/durations of sensitive things (`chat_enabled`, `chat_messages_count`, `voice_clip_duration_ms`, `username_length`) were classified as personal data and produced false PT005/PT004/PT001 errors. They are now `gameplay` (explicit `category` or `freeText` still wins).
- `audit`/`diff` crashed on `null` events/fields/SDKs; now reported as `PT000` shape errors.
- A non-numeric/negative `retentionDays` (e.g. `"90"`) was silently ignored; now a `PT000` error.
- CLI: option values (`--fail-on warning`) no longer leak into file arguments; unknown options and bad `--fail-on` values exit 2; `diff` now honours `--fail-on`.
- SDK `collects` entries given as raw names (`IDFA`, `deviceId`) are now classified instead of only exact category names.

### Added
- Suppressions: schema `suppressions[{code, path?, reason}]` and `--ignore` / `options.ignore`. Suppressed findings are kept in `report.suppressed`; a suppression without a reason is ignored and warned.
- PT018: event `thirdParties` not declared in `sdks[]`.
- Diff rules PT107–PT111 (audience became child-directed, age gate removed, collection before consent, deletion/export/correction dropped, SDK added / collects more / lost consent gate) and PT104 for brand-new events that share data.
- TypeScript types for suppressions, `ignore` options and `report.suppressed`.

Public API is backwards compatible: new report fields (`suppressed`, `summary.suppressed`) are additive.

## 1.0.0
Initial release.
