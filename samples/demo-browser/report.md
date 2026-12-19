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

- **S01 Design your own information architecture** [architecture] (F002): Plan routes from your product's own goals. The observed site has 1 page(s), which only indicates scale; do not reuse its page names, copy or layout.
  - List the tasks your users need to complete before naming any page.
  - Draft a route map from those tasks and review it with real users or stakeholders.
  - Give every route a stable, descriptive URL you are willing to support long term.
  - Write your own page titles and labels in your product's voice.
- **S02 Use semantic landmarks consistently** [accessibility] (F003): Give every page header, nav, main and footer regions so assistive technology can navigate. Write your own markup and styles.
  - Create one shared page shell with header, nav, main and footer regions.
  - Ensure each page has exactly one main region and a skip link to it.
  - Add a test that fails when a page renders without its main landmark.
- **S03 Choose and record licensed dependencies** [dependencies] (F004): Pick dependencies for your own needs, pin their versions, and record each license; self-host where privacy matters. Do not copy the observed bundles.
  - Write down the need each dependency meets before adding it.
  - Pin exact versions with a lockfile and review updates deliberately.
  - Record each dependency's license and keep a third-party notices file.
  - Self-host fonts and scripts where third-party requests would leak user data.
- **S04 Set security headers deliberately** [security] (F006, F007, F008): Decide your own Content-Security-Policy, HSTS, framing and referrer policies and test them; the observed values are not a baseline to copy.
  - Start from a restrictive Content-Security-Policy and relax it only with a recorded reason.
  - Serve everything over HTTPS and enable HSTS once that is stable.
  - Set framing, referrer and content-type-sniffing policies explicitly.
  - Mark session cookies Secure, HttpOnly and SameSite, and add a test that checks the headers.
- **S05 Plan client-side routing and rendering on purpose** [architecture] (F009, F010, F011): If you render on the client, give each route a real URL, handle direct loads, and keep a server-rendered or static fallback for content that must be indexable.
  - Map every client route to a URL that loads correctly on a direct request.
  - Provide a server-rendered or static fallback for content that must be indexable.
  - Show a useful message when scripts fail to load.
  - Manage focus and the document title on each route change.
- **S06 Pick an architecture for your requirements** [architecture] (F005, F012): The inferred rendering model is a data point, not a template. Choose server-rendered, static or client-rendered based on your content and team.
  - List your content types, how often each changes and who edits it.
  - Compare server-rendered, static and client-rendered options against that list.
  - Record the decision and its trade-offs in an architecture decision record.
- **S07 Test and observe your own routes** [operations] (F002, F005, F012): Treat each of your planned routes as something to verify and monitor. The 1 observed page(s) only indicate scale; build your test list from your own route map.
  - Add a smoke test that loads every route you define and checks its status.
  - Add a link checker to CI so broken internal links fail the build.
  - Log requests with a request id and without personal data.
  - Track error rates and response times per route and alert on regressions.
- **S08 Set a performance budget for your own assets** [operations] (F004): Decide size and request limits for your own pages before choosing libraries, and enforce them automatically.
  - Set a byte and request budget per page type.
  - Measure bundle sizes in CI and fail when a budget is exceeded.
  - Load non-critical scripts lazily and compress text assets.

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
