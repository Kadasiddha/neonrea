# Changelog

All notable changes to NeonREA are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-19

### Added
- Authorization records with a validity window, scope rules and allowed observation types; analysis is refused without a valid record.
- Local fixture observer: static DOM, navigation and resource metadata (sizes and hashes only).
- HTTP observer for authorized origins:
  - GET only, without cookies, credentials or environment proxies
  - redirect hops validated, never followed automatically
  - robots.txt per RFC 9309
  - request, page and redirect budgets, a total per-request deadline, a size cap and a minimum interval
  - certificates always verified; `--ca-file` selects trusted roots
- `--allow-network` gate: network observation of public targets is off by default.
- Optional Playwright observation (`neonrea[browser]`):
  - isolated context, with every request and redirect hop scope-checked
  - GET only, WebSockets blocked, request budget
  - owner-listed `seed_routes`
  - no clicks or typing
- Optional external-executor integration through a read-only plan-v1 CLI contract (`--executor`).
- Redaction of secrets and personal data before storage and again before output. Response headers are recorded from an allowlist; for cookies only flags are kept.
- Analyzer: findings labeled observed or inferred (with a basis) and linked to evidence, explicit unknowns, and suggestions for an independent implementation.
- JSON and Markdown reports with a validator (`neonrea validate`).
- Original fixtures, a demo app and reproducible sample reports (`scripts/make_samples.py`).
- Test suite (unit, integration, loopback HTTP, real-browser and security regressions), coverage and benchmark scripts.
- `local_repo` target: read-only static audit of a local source repository. It covers structure, license files and dependency manifests (npm, Python, Go, Cargo). Symlinks are not followed, secret-like files are never opened, and credentials in dependency URLs are removed.
- `neonrea export` with HTML, CSV and SARIF 2.1.0 output. Only validated reports are exported, and they are redacted again first.
- Suggestion templates: each suggestion now carries a `template_id`, a `category` and a `checklist`. The report schema stays backward compatible.
- Sample repository audit with HTML, CSV and SARIF exports (`samples/repo/`).
- CI on Ubuntu, Windows and macOS with Python 3.11 and 3.13, plus a Linux Chromium job.

### Fixed
- CI checks out with plain git, because `actions/checkout` cannot fetch from SHA-256 repositories.
- A Windows-only test bug (strict `os.fsdecode`).

### Security
- Fixed before release, each with a regression test:
  - deny-rule bypasses through symlinks, letter case, `//` prefixes and `;` path parameters
  - query strings, URL userinfo and data URIs leaking into reports
  - slow-body timeouts
  - robots.txt longest-match and wildcard handling
  - asset links being downloaded
  - unchecked browser redirect hops

[Unreleased]: https://github.com/Kadasiddha/neonrea/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Kadasiddha/neonrea/releases/tag/v0.1.0
