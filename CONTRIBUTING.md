# Contributing to NeonREA

Thank you for helping. NeonREA analyzes applications only with explicit authorization, so contributions must keep these guarantees intact.

## Ground rules
- **Authorized targets only.** Tests and examples use the original fixtures in `fixtures/` and loopback servers. Never add tests, samples or reports that touch third-party sites.
- **No real data.** Never commit authorization records for real targets, raw reports, receipts, credentials, `.env` files or personal data. Fake planted secrets in fixtures must be obviously fake (for example `AKIAEXAMPLEFAKE12345`).
- **No copying.** Do not contribute code, UI, text or assets copied from other products. Reference projects may inspire ideas, never code.
- **Standard-library core.** `src/neonrea` must import only the Python standard library. Playwright stays an optional extra and is imported lazily.
- **Evidence first.** Every finding must cite evidence IDs and be labeled observed or inferred (inferences need a basis). Anything else belongs in `unknowns`.

## Development setup
```sh
git clone https://github.com/Kadasiddha/neonrea.git
cd neonrea
python3 -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"                             # optional: pip install -e ".[browser]" && playwright install chromium
```

## Checks to run before a pull request
```sh
PYTHONPATH=src python -m unittest discover -s tests -v   # browser tests skip without Playwright
python -m coverage run --concurrency=thread --source=src/neonrea -m unittest discover -s tests && python -m coverage report
uvx ruff@0.8.4 check src tests scripts
python scripts/make_samples.py                           # only if your change affects reports
```
CI runs the suite on Ubuntu, Windows and macOS with Python 3.11 and 3.13, plus a Linux job with real Chromium.

## Pull requests
- Keep each change small and focused, and add tests. Security-relevant changes (scope, redaction, HTTP or browser behavior) need a regression test that fails without the fix.
- Describe what changed, why, and how you tested it. Do not paste real reports or hosts.
- By contributing, you agree that your contribution is licensed under the Apache License 2.0 (see `LICENSE`).

## Reporting security issues
See [SECURITY.md](SECURITY.md). Please do not open public issues for vulnerabilities.
