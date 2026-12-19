# Third-party notices

NeonREA's core uses only the Python standard library (PSF-2.0, part of the interpreter). No third-party code is vendored or bundled in this repository.

Optional components are installed by the user and stay under their own licenses. Their obligations, including the NOTICE files of Apache-2.0 packages, apply when you redistribute them:

| Component | Version | License | Scope | Source |
|---|---|---|---|---|
| playwright (Python) | 1.66.1 | Apache-2.0 | optional `browser` extra | https://github.com/microsoft/playwright-python |
| greenlet (Playwright dependency) | 3.5.6 | MIT AND PSF-2.0 | optional, transitive | https://github.com/python-greenlet/greenlet |
| Chromium headless shell (downloaded by `playwright install`) | build bundled with Playwright 1.66.1 | BSD-3-Clause and others (see Chromium's credits) | optional, never committed | https://www.chromium.org/ |
| coverage.py | 7.18.0 | Apache-2.0 | development only | https://github.com/nedbat/coveragepy |
| ruff | 0.8.4 | MIT | development only (lint, via `uvx`) | https://github.com/astral-sh/ruff |

Versions and licenses were taken from installed package metadata on 2026-12-19. Check them again before each release.

Optional external executors are called only through a command-line contract (see README); none is included or required.

No code from reference or third-party projects is copied into NeonREA.
