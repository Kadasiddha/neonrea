# NeonREA

Authorized, evidence-grounded analysis of web applications you own or are allowed to observe. NeonREA records what it can see (DOM, navigation, HTTP metadata and, optionally, a rendered browser view), labels every claim **observed** or **inferred** and lists everything else as **unknown**, cites evidence IDs for each finding, and suggests how to build an *independent* implementation. It is not a clone generator, scanner or crawler.

**Status:** 0.1.0 (pre-release). The core uses only the Python standard library; browser rendering is an optional extra.

## Install
Requires Python 3.11 or newer.
```sh
# From GitHub (core only, no runtime dependencies)
pip install "git+https://github.com/Kadasiddha/neonrea.git@main"

# Optional browser observation
pip install "neonrea[browser] @ git+https://github.com/Kadasiddha/neonrea.git@main"
playwright install chromium

# From a clone, for development
git clone https://github.com/Kadasiddha/neonrea.git && cd neonrea
python3 -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```
After the 0.1.0 release, replace `@main` with `@v0.1.0` to pin the release.

## Quick start
```sh
neonrea analyze --auth fixtures/authorization.json --out out/fixture --now 2026-12-19T12:00:00Z
neonrea validate out/fixture/report.json
neonrea export out/fixture/report.json --format html --out out/fixture/report.html   # or csv, sarif
```
Without installing, run `PYTHONPATH=src python3 -m neonrea …` from a clone. Each run writes `report.json` (scope, evidence, findings, unknowns, suggestions, denials) and `report.md`. See [samples/](samples/) for reports generated from the bundled original fixtures, and regenerate them with `python3 scripts/make_samples.py`.

## Authorization
Every run needs an authorization record: who owns the target, what is allowed, and a validity window. Without a valid record the run is refused (exit code 2). Templates are in [targets/](targets/). Keep real records and reports private; `.gitignore` excludes them.

| Target kind | What is observed | Network |
|---|---|---|
| `local_fixture` | A folder of static files: DOM, links, resource sizes and hashes | none |
| `local_app` | Your own app on loopback (`127.0.0.1`, `::1`, `localhost`) over HTTP | loopback only |
| `public_url` | One https origin, within path rules and budgets | only with `--allow-network` |
| `local_repo` | A source repository on disk: structure, license files and dependency manifests (static only) | none |

```sh
neonrea analyze --auth targets/my-app.json --out out/app [--browser]
neonrea analyze --auth targets/public-site.json --out out/site --allow-network [--ca-file BUNDLE.pem]
neonrea analyze --auth targets/my-app.json --out out/app --executor /path/to/executor   # optional, see below
```
URL records set:
- the origin (https, or plain http on loopback only), the entry page, and allowed and denied path globs
- budgets: `max_pages`, `max_requests`, `max_redirects`, `timeout_s` (total per request), `max_bytes`, `min_interval_s` (at least 0.5 s for public targets), `browser_max_requests`
- optional owner-listed `seed_routes` such as `#/settings`

Repository records (`local_repo`) set a `root` folder, optional `allowed_paths` and `deny_paths`, and the `max_files` and `max_file_bytes` budgets. See [fixtures/repo_authorization.json](fixtures/repo_authorization.json).

## Verified capabilities
Each item below is covered by the test suite, which runs in CI on all platforms in the table below. Browser items are exercised with real Chromium only in the Linux CI job and in local macOS runs.
- **Scope:** origin, path and deny rules are enforced. Path traversal, `//` prefixes, `;` parameters, URL userinfo, symlinks and letter case cannot bypass them.
- **HTTP:**
  - GET only, with no cookies or credentials sent and environment proxies ignored
  - every redirect hop is validated, and redirects are never followed automatically
  - TLS certificates are always verified
- **robots.txt:** RFC 9309 (longest match, `*` and `$`) is applied before any page request, including browser and executor runs.
- **Limits:** request, page and redirect budgets, a total per-request deadline (slow bodies included), a response size cap and a minimum interval between requests.
- **No downloads:** scripts, styles, images and other assets are recorded as references only. Non-HTML bodies are not read.
- **Privacy:**
  - secrets and personal data are redacted before storage and again before output
  - headers are recorded from an allowlist, and only flags are kept for cookies
  - form values, query strings and page text from executors are never stored
- **Browser (optional):**
  - an isolated Chromium context; every request and redirect hop is scope-checked
  - non-GET requests, other origins, WebSockets and over-budget requests are blocked
  - no clicks or typing; client rendering and hash routes are detected
- **Repository audit:**
  - reads only within `root`, without following symlinks
  - skips `.git`, `node_modules`, virtual environments and build output
  - never opens secret-like files (`.env*`, keys, `*secret*`, `*credential*`); it reports that they exist
  - parses `package.json`, `pyproject.toml`, `requirements*.txt`, `go.mod` and `Cargo.toml`, recording dependency names and version specifiers only
  - strips credentials from dependency URLs
  - detects license files heuristically from their first 2 KB
- **Suggestions:** generated from original templates, each with a category and a short checklist, and linked to the findings that triggered them. Every template is for building your own implementation, never for reproducing the observed one.
- **Exports:** `neonrea export` writes a validated report as:
  - self-contained HTML: no scripts, no external resources, a restrictive Content-Security-Policy, and every value escaped
  - CSV, with spreadsheet formula injection neutralized
  - SARIF 2.1.0 for code-scanning tools
- **Reports:** a validator checks that every finding cites existing evidence, that inferences state a basis, and that suggestions link to findings.

## Tested platforms
All CI jobs passed on 2026-12-19 (GitHub-hosted runners; versions as reported by Python at run time):

| Runner | OS (as reported) | Architecture | Python |
|---|---|---|---|
| ubuntu-latest | Linux 7.0.0 (azure kernel) | x86_64 | CPython 3.11.18, 3.13.18; real Chromium job on 3.13.18 |
| windows-latest | Windows Server 2025 (reported as "Windows 10" by Python 3.11) | AMD64 | CPython 3.11.9, 3.13.17 |
| macos-latest | Darwin 25.6.0 | arm64 | CPython 3.11.9, 3.13.17 |
| local development | macOS | arm64 (Apple M1) | CPython 3.13.5, with Playwright 1.66.1 and Chromium |

Browser tests run with real Chromium on Linux in CI and locally on macOS. They are skipped on the Windows and macOS CI jobs because Playwright is not installed there. Not tested: Windows on ARM, Linux on ARM, macOS on x86_64, Python 3.12.

## External executor contract (optional)
`--executor EXE` replays a read-only plan through an external browser executor. No executor is bundled or required. NeonREA:
1. runs `EXE validate plan.json`, then `EXE run plan.json --adapter playwright|fake --out runs/<task_id>`, as subprocesses without a shell, in a fresh temporary directory;
2. sends only `navigate` actions (to in-scope URLs) and `read_text` actions, never `fill` or `click`, and refuses the plan if robots.txt or the authorization does not allow it;
3. reads `runs/<task_id>/receipts.jsonl` and keeps `action_id`, `type`, `status`, `reason`, `risk`, `duration_ms` and sanitized URLs. Page text is untrusted: only its length and SHA-256 are kept.

Exit codes: 0 ok, 1 failed, 2 invalid plan or arguments, 3 policy denied, 4 limits reached, 5 needs human review. Plan schema version 1: `schema_version`, `task_id`, `allowed_origins`, `max_steps`, `timeout_s`, `actions[]` (`action_id`, `type`, `target`, `args`, `idempotent`). The contract is tested in `tests/test_executor.py`.

## Limitations
- JavaScript runs only with `--browser`. Even then the browser never clicks or types, so routes reachable only through buttons appear only if listed in `seed_routes`.
- Assets are never downloaded, so their sizes, versions and licenses are reported as unknown. WebRTC traffic is not controlled.
- Redaction is pattern-based and can miss unusual secret formats. Review reports before sharing them.
- robots.txt `crawl-delay` is not used; `min_interval_s` sets the pace.
- No model-assisted synthesis yet. No scanning, exploitation, form submission or access-control bypass, by design.

## Development
See [CONTRIBUTING.md](CONTRIBUTING.md). The quick checks are:
```sh
PYTHONPATH=src python -m unittest discover -s tests -v   # browser tests skip without Playwright
uvx ruff@0.8.4 check src tests scripts
python scripts/bench.py                                  # fixture observer benchmark
```

## Security and responsible use
Use NeonREA only on targets you own or are authorized to observe. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License
Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). Optional third-party components keep their own licenses: see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
