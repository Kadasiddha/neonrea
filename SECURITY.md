# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |
| < 0.1 | No |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report privately through GitHub: on this repository, open **Security → Report a vulnerability** (private vulnerability reporting). Please include:

- the NeonREA version or commit, your operating system and Python version
- the authorization record you used (with owner, hosts and secrets removed)
- minimal steps to reproduce, and what you expected compared with what happened

We aim to acknowledge reports within 7 days and to agree on a disclosure timeline with you. Please give us a reasonable chance to fix the problem before you disclose it publicly.

Out of scope: findings that require running NeonREA against targets you are not authorized to observe, social engineering, and denial of service against third parties.

## Security properties we treat as bugs

Report any of these as a vulnerability:

- a request leaving the authorized origin, or bypassing path or deny rules, robots.txt, the redirect checks or the request budgets
- TLS verification being weakened or skipped
- secrets, cookies, credentials, form values or personal data appearing in `report.json` or `report.md`
- asset or bundle contents being downloaded or stored by the HTTP observer, or saved by the browser observer
- the browser observer clicking, typing, submitting forms or sending non-GET requests
- an external executor being run with a shell, outside a temporary directory, or with a plan that is not read-only

## Responsible use

NeonREA is for applications you own or are explicitly authorized to observe. It performs no scanning, exploitation, credential capture or access-control bypass, and it must not be used to copy proprietary interfaces, code or assets. Keep authorization records and raw reports of real targets private: the default `.gitignore` excludes them.
