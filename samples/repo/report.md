# NeonREA analysis report: sample_repo

- Generated: 2026-12-19T12:00:00+00:00
- Observed: 2026-12-19T12:00:00+00:00
- Authorization: `auth-repo-001` (NeonREA maintainers (fixture is original and owned by this repository)), valid 2026-12-01T00:00:00+00:00 to 2027-12-01T00:00:00+00:00
- Statement: The repository owner authorizes read-only static audit of the bundled sample repository for testing.
- Allowed observations: repo_manifest, repo_structure; deny rules: private/*
- Tool: neonrea 0.2.0.dev0 (schema neonrea.report/0.1)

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
| F001 | architecture | observed | 16 file(s) were listed across 4 top-level director(ies); most common extensions: (none) (5), .js (2), .yml (2), .json (1), .jsx (1). | E0010 |
| F002 | quality | observed | Test directories are present: tests. | E0010 |
| F003 | quality | observed | CI workflows present: .github/workflows/ci.yml. | E0010 |
| F004 | licensing | observed | License file LICENSE declares MIT. | E0010 |
| F005 | quality | observed | A README is present: README.md. | E0010 |
| F006 | dependencies | observed | Gemfile declares 2 runtime, 1 test dependenc(ies); specifiers: 1 exact, 1 range, 1 unbounded. | E0002 |
| F007 | dependencies | observed | 1 dependenc(ies) in Gemfile are unpinned with no version bound: puma ((none)). | E0002 |
| F008 | dependencies | observed | No ruby lockfile was found for Gemfile, so resolved versions are not recorded in the repository. | E0010, E0002 |
| F009 | architecture | observed | Gemfile declares runtime requirement(s): Ruby 3.3.0. | E0002 |
| F010 | dependencies | observed | package.json declares 2 dev, 4 runtime dependenc(ies); specifiers: 1 exact, 3 range, 2 unbounded. | E0005 |
| F011 | dependencies | observed | 2 dependenc(ies) in package.json are unpinned with no version bound: tiny-plot-helper (*), eslint (latest). | E0005 |
| F012 | dependencies | observed | No npm lockfile was found for package.json, so resolved versions are not recorded in the repository. | E0010, E0005 |
| F013 | architecture | observed | package.json defines script(s): build, dev, test. | E0005 |
| F014 | architecture | observed | package.json declares runtime requirement(s): node >=20. | E0005 |
| F015 | dependencies | observed | pom.xml declares 2 runtime, 1 test dependenc(ies); specifiers: 2 exact, 1 other. | E0006 |
| F016 | architecture | observed | pom.xml declares runtime requirement(s): Java 21. | E0006 |
| F017 | dependencies | observed | pyproject.toml declares 1 optional:dev, 3 runtime dependenc(ies); specifiers: 1 exact, 2 range, 1 unbounded. | E0007 |
| F018 | dependencies | observed | 1 dependenc(ies) in pyproject.toml are unpinned with no version bound: click ((none)). | E0007 |
| F019 | dependencies | observed | No python lockfile was found for pyproject.toml, so resolved versions are not recorded in the repository. | E0010, E0007 |
| F020 | architecture | observed | pyproject.toml declares runtime requirement(s): Python >=3.11. | E0007 |
| F021 | architecture | observed | pyproject.toml declares build backend hatchling.build. | E0007 |
| F022 | dependencies | observed | requirements.txt declares 3 runtime dependenc(ies); specifiers: 1 exact, 1 range, 1 url. | E0008 |
| F023 | security | observed | 2 URL(s) in requirements.txt embed credentials (garden-shared, --extra-index-url); the credentials were removed before storage. | E0008 |
| F024 | architecture | inferred | The repository is likely a React application or library. *Basis: 'react' is a runtime dependency in package.json* | E0005 |
| F025 | architecture | inferred | The repository is likely a Sinatra web application (Ruby). *Basis: 'sinatra' is a runtime dependency in Gemfile* | E0002 |
| F026 | architecture | observed | Dockerfile has 2 build stage(s) from: node:latest (unpinned), python:3.12-slim (version tag); the final stage switches to a non-root USER; it exposes port(s) 8000. | E0001 |
| F027 | security | observed | Dockerfile builds from base image(s) without a version tag or digest: node:latest. ':latest' and untagged references can resolve to different images between builds. | E0001 |
| F028 | architecture | observed | docker-compose.yml defines 2 service(s): app (lantern/garden-app:0.3.0, version tag), cache (redis, unpinned). | E0004 |
| F029 | security | observed | docker-compose.yml runs service image(s) without a version tag or digest: cache: redis. | E0004 |
| F030 | security | observed | .github/workflows/ci.yml references 2 action(s) or reusable workflow(s): 1 pinned to a tag or branch, 1 pinned to a full commit SHA. | E0009 |
| F031 | security | observed | 1 action reference(s) in .github/workflows/ci.yml are not pinned to a full commit SHA or image digest: actions/setup-python@v5. Tags and branches can be moved to different code. | E0009 |
| F032 | security | observed | .github/workflows/ci.yml has no top-level permissions block, so jobs without their own block receive the repository's default GITHUB_TOKEN permissions. | E0009 |
| F033 | quality | observed | Project hygiene files present: .editorconfig (.editorconfig). | E0010 |
| F034 | quality | observed | Not found: .gitignore, security policy (SECURITY.md), contributing guide, changelog, CODEOWNERS, automated dependency updates (Dependabot or Renovate). | E0010 |
| F035 | quality | observed | Lint, format and type-check tooling is configured or declared: ESLint: dev dependency in package.json. | E0005, E0010 |
| F036 | quality | inferred | Tests are probably run with: JUnit 5, RSpec, pytest, the 'npm test' script. *Basis: JUnit 5: 'org.junit.jupiter:junit-jupiter' is declared in pom.xml; RSpec: 'rspec' is declared in Gemfile; pytest: 'pytest' is declared in pyproject.toml; the 'npm test' script: script 'test' in package.json* | E0002, E0005, E0006, E0007 |
| F037 | architecture | observed | Makefile defines target(s): build, test. | E0003 |
| F038 | architecture | observed | Files by language (by extension): JavaScript (3), Python (1). | E0010 |

## Unknowns

- **container image contents**: Base images were not pulled or scanned; their packages, vulnerabilities and default user are unknown.
- **CI workflow behaviour**: Workflows were read for action references, permissions and triggers only; their steps, secrets use and results were not examined.
- **runtime behaviour**: Nothing was executed, built or installed; behaviour, performance and network use are not observable statically.
- **transitive dependencies and their licenses**: Only direct dependencies declared in manifests were read; dependency trees and their licenses were not resolved (no network access).
- **vulnerabilities**: No advisory database was consulted; dependency versions were not checked for known vulnerabilities.
- **source code quality and test results**: Source files were counted, not read; tests and CI were not run.
- **version control history**: Git metadata was skipped, so authorship, history and ignore rules were not examined.

## Independent implementation suggestions

- **S01 Bound dependency versions** (F007, F011, F018): Replace '*', 'latest' and unconstrained entries with explicit version ranges or exact pins so installs are reproducible.
- **S02 Commit a lockfile** (F008, F012, F019): Generate and commit the ecosystem's lockfile so builds resolve the same versions and can be audited.
- **S03 Remove credentials from dependency URLs** (F023): Rotate any token that appeared in a manifest, then use a credential helper, environment variable or package-registry auth instead of embedding it in URLs.
- **S04 Review dependency licenses and advisories** (F006, F010, F015, F017, F022): Resolve the full dependency tree with the ecosystem's tools, record each license, and run an advisory scan; this report covers direct declarations only.
- **S05 Pin container base images** (F027, F029): Give every base and service image an explicit version tag and, for reproducible builds, a digest (image:tag@sha256:…); let a dependency-update tool propose new pins.
- **S06 Pin CI actions to commit SHAs** (F031): Reference third-party actions by full commit SHA (keep the tag in a comment) and let Dependabot or Renovate update the pins.
- **S07 Declare least-privilege workflow permissions** (F032): Add a top-level 'permissions:' block (for example 'contents: read') to each workflow and grant write scopes only to the jobs that need them.
- **S08 Add a security policy** (F034): Add SECURITY.md describing supported versions and how to report a vulnerability privately.
- **S09 Add contributor and maintenance files** (F034): Add the missing files listed in the finding (for example .gitignore, CONTRIBUTING, a changelog, CODEOWNERS, and Dependabot or Renovate configuration) as they fit the project.

## Denied targets

- None.

## Evidence

| ID | Type | Target | Source time | Summary | Redactions |
|---|---|---|---|---|---|
| E0001 | repo_manifest | `Dockerfile` | n/a | Dockerfile Dockerfile: 2 stage(s), 1 exposed port(s) | - |
| E0002 | repo_manifest | `Gemfile` | n/a | Gemfile manifest Gemfile: 3 dependency entries | - |
| E0003 | repo_manifest | `Makefile` | n/a | Makefile Makefile: 2 target name(s) | - |
| E0004 | repo_manifest | `docker-compose.yml` | n/a | Compose file docker-compose.yml: 2 service(s) | - |
| E0005 | repo_manifest | `package.json` | n/a | package.json manifest package.json: 6 dependency entries | - |
| E0006 | repo_manifest | `pom.xml` | n/a | pom.xml manifest pom.xml: 3 dependency entries | - |
| E0007 | repo_manifest | `pyproject.toml` | n/a | pyproject.toml manifest pyproject.toml: 4 dependency entries | - |
| E0008 | repo_manifest | `requirements.txt` | n/a | requirements.txt manifest requirements.txt: 3 dependency entries | - |
| E0009 | repo_manifest | `.github/workflows/ci.yml` | n/a | Workflow .github/workflows/ci.yml: 2 action reference(s) | - |
| E0010 | repo_structure | `.` | n/a | Repository tree: 16 files in 4 top-level directories; 1 CI config(s), 1 license file(s), 0 lockfile(s), 0 secret-like file(s) not read | - |

## Limitations

- Folders named .git, .tox, .venv, __pycache__, build, dist, node_modules, venv were skipped and symbolic links were not followed.
- Hygiene and tooling files were detected by conventional names and locations only.
- License ids are a heuristic match on the first 2 KB of each license file.
- Only action references, permissions blocks and triggers were recorded; run steps and secrets were not.
- Only base image references, exposed ports and whether a USER is set were recorded; ENV, ARG, RUN and COPY values were not.
- Only dependency names, version specifiers and selected metadata were recorded.
- Only names, sizes and SHA-256 hashes of notable files were recorded; source contents were not copied.
- Only service names, image references and build/privileged flags were recorded; environment values, secrets, volumes and commands were not.
- Only target or recipe names were recorded; their commands were not read or run.
- Static listing only; no code was executed, built or installed.
