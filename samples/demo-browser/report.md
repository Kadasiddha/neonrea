# NeonREA analysis report: http://127.0.0.1:8799

- Generated: 2026-12-19T12:00:00+00:00
- Observed: 2026-12-19T12:00:00+00:00
- Authorization: `auth-demo-app-001` (NeonREA maintainers (the demo app is original and part of this repository)), valid 2026-12-01T00:00:00+00:00 to 2036-12-01T00:00:00+00:00
- Statement: Read-only observation of the bundled demo app served on loopback by scripts/make_samples.py.
- Allowed observations: browser_render, dom, http_response, navigation, resource_metadata; deny rules: /admin/*
- Tool: neonrea 0.1.0 (schema neonrea.report/0.1)

## Policy

- Observations were limited to the authorized scope listed below; denied targets were not read.
- Secret-like and personal data were redacted before storage; form values were never recorded.
- Resource contents (scripts, styles, images) were not copied; only size, hash and timestamps were recorded.
- Suggestions are for an independent implementation. Do not reproduce the observed interface, text, levels or assets.
- No scanning, exploit execution, form submission or model inference was performed.

## Findings

| ID | Category | Confidence | Claim | Evidence |
|---|---|---|---|---|
| F001 | navigation | observed | robots.txt was checked before any page request and its policy was applied. | E0001 |
| F002 | navigation | observed | 1 page(s) are reachable through static links from the entry page. | E0006 |
| F003 | interface | observed | 0/1 page(s) contain a <nav> landmark and 0/1 contain <main>. | E0003 |
| F004 | dependencies | observed | 2 same-origin resource(s) are referenced; they were not downloaded: /assets/demo.css, /assets/demo.js | E0004, E0005 |
| F005 | architecture | inferred | Part of the interface is probably rendered on the client into an empty mount container. *Basis: /: empty element id=root and 1 script tag(s)* | E0003 |
| F006 | interface | observed | HTTP responses: / 200. | E0002 |
| F007 | security_headers | observed | Successful responses include: referrer-policy, x-content-type-options; absent from every observed response: strict-transport-security, content-security-policy, x-frame-options, permissions-policy. | E0002 |
| F008 | security_headers | observed | 1 cookie(s) were set; 1 lack Secure or HttpOnly. Cookie names and values were not recorded. | E0002 |
| F009 | architecture | observed | On 4 rendered page(s) (http://127.0.0.1:8799/, http://127.0.0.1:8799/#/, http://127.0.0.1:8799/#/board, http://127.0.0.1:8799/#/settings), JavaScript filled the container(s) root, which were empty in the static HTML: the interface is rendered on the client. *Basis: Static HTML and the browser-rendered DOM were compared.* | E0003, E0007, E0008, E0009, E0010 |
| F010 | navigation | observed | Client-side hash routes found in the rendered pages: #/, #/board, #/settings | E0003, E0007, E0008, E0009, E0010 |
| F011 | dependencies | observed | Browser network requests were limited to the authorized origin; requests to other origins were blocked and counted. | E0011 |
| F012 | architecture | inferred | The server identifies itself as: NeonREA-demo-server. This header is self-reported and may name a proxy or CDN rather than the application server. *Basis: HTTP Server response header.* | E0002 |

## Unknowns

- **framework or build tool**: No generator declaration was found and framework fingerprints are not guessed.
- **application backend technology**: Only the Server header was seen; it may describe a proxy or CDN.
- **data storage**: Storage is not observable from HTML or headers; browser storage was not read.

## Independent implementation suggestions

- **S01 Design your own information architecture** (F002): Plan routes from your product's own goals. The observed site has 1 page(s), which only indicates scale; do not reuse its page names, copy or layout.
- **S02 Use semantic landmarks consistently** (F003): Give every page header, nav, main and footer regions so assistive technology can navigate. Write your own markup and styles.
- **S03 Choose and record licensed dependencies** (F004): Pick dependencies for your own needs, pin their versions, and record each license; self-host where privacy matters. Do not copy the observed bundles.
- **S04 Set security headers deliberately** (F006, F007, F008): Decide your own Content-Security-Policy, HSTS, framing and referrer policies and test them; the observed values are not a baseline to copy.
- **S05 Plan client-side routing and rendering on purpose** (F009, F010, F011): If you render on the client, give each route a real URL, handle direct loads, and keep a server-rendered or static fallback for content that must be indexable.
- **S06 Pick an architecture for your requirements** (F005, F012): The inferred rendering model is a data point, not a template. Choose server-rendered, static or client-rendered based on your content and team.

## Denied targets

- None.

## Evidence

| ID | Type | Target | Source time | Summary | Redactions |
|---|---|---|---|---|---|
| E0001 | http_response | `http://127.0.0.1:8799/robots.txt` | 2026-12-19T06:32:47+00:00 | robots.txt answered 200; policy applied: parsed | - |
| E0002 | http_response | `http://127.0.0.1:8799/` | 2026-12-19T06:32:47+00:00 | GET http://127.0.0.1:8799/ -> 200; text/html; 437 bytes | - |
| E0003 | dom | `http://127.0.0.1:8799/` | 2026-12-19T06:32:47+00:00 | Page 'Orbit Tasks (NeonREA demo)' parsed: 0 links, 0 forms, 1 scripts, landmarks [] | - |
| E0004 | resource_metadata | `http://127.0.0.1:8799/assets/demo.css` | n/a | Same-origin stylesheet referenced: http://127.0.0.1:8799/assets/demo.css (not downloaded) | - |
| E0005 | resource_metadata | `http://127.0.0.1:8799/assets/demo.js` | n/a | Same-origin script referenced: http://127.0.0.1:8799/assets/demo.js (not downloaded) | - |
| E0006 | navigation | `http://127.0.0.1:8799/` | n/a | Navigation from http://127.0.0.1:8799/: 1 page(s) fetched, 0 internal link(s), 0 in-scope URL(s) left unfetched, 2/8 requests used | - |
| E0007 | dom | `http://127.0.0.1:8799/` | n/a | Rendered Page 'Orbit Tasks (NeonREA demo)' parsed: 4 links, 0 forms, 1 scripts, landmarks ['header', 'main', 'nav'] | - |
| E0008 | dom | `http://127.0.0.1:8799/#/` | n/a | Rendered Page 'Orbit Tasks (NeonREA demo)' parsed: 4 links, 0 forms, 1 scripts, landmarks ['header', 'main', 'nav'] | - |
| E0009 | dom | `http://127.0.0.1:8799/#/board` | n/a | Rendered Page 'Orbit Tasks (NeonREA demo)' parsed: 4 links, 0 forms, 1 scripts, landmarks ['header', 'main', 'nav', 'section'] | - |
| E0010 | dom | `http://127.0.0.1:8799/#/settings` | n/a | Rendered Page 'Orbit Tasks (NeonREA demo)' parsed: 4 links, 1 forms, 1 scripts, landmarks ['header', 'main', 'nav'] | - |
| E0011 | browser_render | `http://127.0.0.1:8799` | n/a | Browser made 12 in-scope request(s) for 4 page(s); blocked 4 request(s) | - |

## Limitations

- Application bundles and assets are never downloaded; size, version and license are unknown.
- Browser storage, cookies and response bodies were not read.
- DOM after load and network idle; content behind interaction (clicks, typing) was not observed.
- Only links in static HTML are followed; script-driven routes need browser observation.
- Only request metadata is kept; bundles and response bodies are not stored.
- Response body is not stored; only its size and SHA-256 are kept.
- Static HTML from the HTTP response; JavaScript was not executed.
- WebSockets are blocked when Playwright supports route_web_socket; WebRTC is not controlled.
- robots.txt content is applied, not stored; only its size and hash are kept.
