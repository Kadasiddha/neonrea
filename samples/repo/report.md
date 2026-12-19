# NeonREA analysis report: sample_repo

- Generated: 2026-12-19T12:00:00+00:00
- Observed: 2026-12-19T12:00:00+00:00
- Authorization: `auth-repo-001` (NeonREA maintainers (fixture is original and owned by this repository)), valid 2026-12-01T00:00:00+00:00 to 2027-12-01T00:00:00+00:00
- Statement: The repository owner authorizes read-only static audit of the bundled sample repository for testing.
- Allowed observations: repo_manifest, repo_structure; deny rules: private/*
- Tool: neonrea 0.1.0 (schema neonrea.report/0.1)

## Policy

- Observations were limited to the authorized scope listed below; denied targets were not read.
- Secret-like and personal data were redacted before storage; form values were never recorded.
- Resource contents (scripts, styles, images) were not copied; only size, hash and timestamps were recorded.
- Suggestions are for an independent implementation. Do not reproduce the observed interface, text, levels or assets.
- No scanning, exploit execution, form submission or model inference was performed.
- Repository audit: files were listed without following symbolic links; secret-like files were recorded by name only and never opened.
- Only dependency names and version specifiers were taken from manifests; URLs were reduced to host and path with credentials removed.

## Findings

| ID | Category | Confidence | Claim | Evidence |
|---|---|---|---|---|
| F001 | architecture | observed | 10 file(s) were listed across 4 top-level director(ies); most common extensions: .js (2), (none) (1), .json (1), .jsx (1), .md (1). | E0004 |
| F002 | quality | observed | Test directories are present: tests. | E0004 |
| F003 | quality | observed | CI workflows present: .github/workflows/ci.yml. | E0004 |
| F004 | licensing | observed | License file LICENSE declares MIT. | E0004 |
| F005 | quality | observed | A README is present: README.md. | E0004 |
| F006 | dependencies | observed | package.json declares 2 dev, 4 runtime dependenc(ies); specifiers: 1 exact, 3 range, 2 unbounded. | E0001 |
| F007 | dependencies | observed | 2 dependenc(ies) in package.json are unpinned with no version bound: tiny-plot-helper (*), eslint (latest). | E0001 |
| F008 | dependencies | observed | No npm lockfile was found for package.json, so resolved versions are not recorded in the repository. | E0004, E0001 |
| F009 | architecture | observed | package.json defines script(s): build, dev, test. | E0001 |
| F010 | architecture | observed | package.json declares runtime requirement(s): node >=20. | E0001 |
| F011 | dependencies | observed | pyproject.toml declares 1 optional:dev, 3 runtime dependenc(ies); specifiers: 1 exact, 2 range, 1 unbounded. | E0002 |
| F012 | dependencies | observed | 1 dependenc(ies) in pyproject.toml are unpinned with no version bound: click ((none)). | E0002 |
| F013 | dependencies | observed | No python lockfile was found for pyproject.toml, so resolved versions are not recorded in the repository. | E0004, E0002 |
| F014 | architecture | observed | pyproject.toml declares runtime requirement(s): Python >=3.11. | E0002 |
| F015 | architecture | observed | pyproject.toml declares build backend hatchling.build. | E0002 |
| F016 | dependencies | observed | requirements.txt declares 3 runtime dependenc(ies); specifiers: 1 exact, 1 range, 1 url. | E0003 |
| F017 | security | observed | 2 URL(s) in requirements.txt embed credentials (garden-shared, --extra-index-url); the credentials were removed before storage. | E0003 |
| F018 | architecture | inferred | The repository is likely a React application or library. *Basis: 'react' is a runtime dependency in package.json* | E0001 |

## Unknowns

- **runtime behaviour**: Nothing was executed, built or installed; behaviour, performance and network use are not observable statically.
- **transitive dependencies and their licenses**: Only direct dependencies declared in manifests were read; dependency trees and their licenses were not resolved (no network access).
- **vulnerabilities**: No advisory database was consulted; dependency versions were not checked for known vulnerabilities.
- **source code quality and test results**: Source files were counted, not read; tests and CI were not run.
- **version control history**: Git metadata was skipped, so authorship, history and ignore rules were not examined.

## Independent implementation suggestions

- **S01 Bound dependency versions** (F007, F012): Replace '*', 'latest' and unconstrained entries with explicit version ranges or exact pins so installs are reproducible.
- **S02 Commit a lockfile** (F008, F013): Generate and commit the ecosystem's lockfile so builds resolve the same versions and can be audited.
- **S03 Remove credentials from dependency URLs** (F017): Rotate any token that appeared in a manifest, then use a credential helper, environment variable or package-registry auth instead of embedding it in URLs.
- **S04 Review dependency licenses and advisories** (F006, F011, F016): Resolve the full dependency tree with the ecosystem's tools, record each license, and run an advisory scan; this report covers direct declarations only.

## Denied targets

- None.

## Evidence

| ID | Type | Target | Source time | Summary | Redactions |
|---|---|---|---|---|---|
| E0001 | repo_manifest | `package.json` | n/a | package.json manifest package.json: 6 dependency entries | - |
| E0002 | repo_manifest | `pyproject.toml` | n/a | pyproject.toml manifest pyproject.toml: 4 dependency entries | - |
| E0003 | repo_manifest | `requirements.txt` | n/a | requirements.txt manifest requirements.txt: 3 dependency entries | - |
| E0004 | repo_structure | `.` | n/a | Repository tree: 10 files in 4 top-level directories; 1 CI config(s), 1 license file(s), 0 lockfile(s), 0 secret-like file(s) not read | - |

## Limitations

- Folders named .git, .tox, .venv, __pycache__, build, dist, node_modules, venv were skipped and symbolic links were not followed.
- License ids are a heuristic match on the first 2 KB of each license file.
- Only dependency names, version specifiers and selected metadata were recorded.
- Only names, sizes and SHA-256 hashes of notable files were recorded; source contents were not copied.
- Static listing only; no code was executed, built or installed.
