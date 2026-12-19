# Third-party notices

NeonREA's core uses only the Python standard library (PSF-2.0, part of the interpreter). The only vendored third-party files are the NeonSkydive JSON schemas listed below; no third-party code is bundled.

Optional components are installed by the user and stay under their own licenses. Their obligations, including the NOTICE files of Apache-2.0 packages, apply when you redistribute them:

| Component | Version | License | Scope | Source |
|---|---|---|---|---|
| playwright (Python) | 1.66.1 | Apache-2.0 | optional `browser` extra | https://github.com/microsoft/playwright-python |
| greenlet (Playwright dependency) | 3.5.6 | MIT AND PSF-2.0 | optional, transitive | https://github.com/python-greenlet/greenlet |
| Chromium headless shell (downloaded by `playwright install`) | build bundled with Playwright 1.66.1 | BSD-3-Clause and others (see Chromium's credits) | optional, never committed | https://www.chromium.org/ |
| coverage.py | 7.18.0 | Apache-2.0 | development only | https://github.com/nedbat/coveragepy |
| ruff | 0.8.4 | MIT | development only (lint, via `uvx`) | https://github.com/astral-sh/ruff |

Versions and licenses were taken from installed package metadata on 2026-12-19. Check them again before each release.

NeonSkydive (https://github.com/Kadasiddha/neonskydive) is an optional sibling project, called only through its command-line interface. No NeonSkydive code is included or required.

Vendored NeonSkydive schema files (unmodified copies, shipped as package data):

| File in NeonREA | Upstream path | Version | License | Source |
|---|---|---|---|---|
| `src/neonrea/schemas/neonskydive/evidence_bundle.v1.schema.json` | `src/neonskydive/reports/evidence_bundle.schema.json` | schema_version 1, commit `96ddef9834f00fa6274ceb031cbb128c734021df` | Apache-2.0 | https://github.com/Kadasiddha/neonskydive |

NeonSkydive NOTICE: "NeonSkydive. Copyright 2026 NeonSkydive contributors. This product includes original code licensed under the Apache License, Version 2.0." The Apache-2.0 license text is in this repository's `LICENSE`.

No other code from reference or third-party projects is copied into NeonREA.
