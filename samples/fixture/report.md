# NeonREA analysis report: sample_app

- Generated: 2026-12-19T12:00:00+00:00
- Observed: 2026-12-19T12:00:00+00:00
- Authorization: `auth-fixture-001` (NeonREA maintainers (fixture is original and owned by this repository)), valid 2026-12-01T00:00:00+00:00 to 2027-12-01T00:00:00+00:00
- Statement: The repository owner authorizes read-only observation of the bundled sample app for testing.
- Allowed observations: dom, navigation, resource_metadata; deny rules: admin/*
- Tool: neonrea 0.2.0.dev0 (schema neonrea.report/0.1)

## Policy

- Observations were limited to the authorized scope listed below; denied targets were not read.
- Secret-like and personal data were redacted before storage; form values were never recorded.
- Resource contents (scripts, styles, images) were not copied; only size, hash and timestamps were recorded.
- Suggestions are for an independent implementation. Do not reproduce the observed interface, text, levels or assets.
- No scanning, exploit execution, form submission or model inference was performed.

## Findings

| ID | Category | Confidence | Claim | Evidence |
|---|---|---|---|---|
| F001 | navigation | observed | 4 page(s) are reachable through static links from the entry page. | E0011 |
| F002 | navigation | observed | 1 internal link(s) point to missing files: archive.html | E0003 |
| F003 | navigation | observed | Pages link to external origins that were not followed: https://docs.example.org | E0002 |
| F004 | navigation | observed | 2 target(s) were denied by the authorization scope and not observed. *Basis: See the denials list in the report; no content from denied targets is recorded.* | E0011 |
| F005 | interface | observed | 4/4 page(s) contain a <nav> landmark and 4/4 contain <main>. | E0001, E0004, E0005, E0006 |
| F006 | interface | observed | Form on contact.html uses POST to '/contact' with 2 field(s) of type(s) text, textarea. | E0006 |
| F007 | interface | observed | Form on login.html uses POST to '/session' with 3 field(s) of type(s) email, hidden, password. | E0005 |
| F008 | accessibility | observed | Images without alt attributes on: index.html | E0001 |
| F009 | accessibility | observed | Pages without an html lang attribute: contact.html | E0006 |
| F010 | accessibility | observed | Form fields without an id, aria-label or placeholder on: contact.html | E0006 |
| F011 | dependencies | observed | 3 local resource(s) totalling 390 bytes are referenced. | E0007, E0008, E0009 |
| F012 | dependencies | observed | External resources are loaded from: https://fonts.example.com/css | E0010 |
| F013 | dependencies | observed | Inline scripts are present on: index.html | E0001 |
| F014 | architecture | inferred | The application is likely a multi-page site in which each page is a separate HTML document. *Basis: 4 distinct HTML files are linked with plain anchors.* | E0011 |
| F015 | architecture | inferred | Part of the interface is probably rendered on the client into an empty mount container. *Basis: index.html: empty element id=root and 2 script tag(s)* | E0001 |
| F016 | architecture | inferred | The pages declare generator(s): handwritten-fixture 1.0. The tooling may be this, but the meta tag is self-reported. *Basis: <meta name=generator> content.* | E0001 |

## Unknowns

- **external dependency versions and licenses**: External resources were not fetched.
- **server or backend technology**: Static files were observed; no server response or headers exist for a local fixture.
- **runtime API calls and data flow**: JavaScript was not executed and no browser network traffic was captured.
- **data storage**: Storage is not observable from HTML or headers; browser storage was not read.
- **authentication mechanism**: A password field exists, but how credentials are verified cannot be observed without submitting the form, which is not done.

## Independent implementation suggestions

- **S01 Design your own information architecture** [architecture] (F001): Plan routes from your product's own goals. The observed site has 4 page(s), which only indicates scale; do not reuse its page names, copy or layout.
  - List the tasks your users need to complete before naming any page.
  - Draft a route map from those tasks and review it with real users or stakeholders.
  - Give every route a stable, descriptive URL you are willing to support long term.
  - Write your own page titles and labels in your product's voice.
- **S02 Use semantic landmarks consistently** [accessibility] (F005): Give every page header, nav, main and footer regions so assistive technology can navigate. Write your own markup and styles.
  - Create one shared page shell with header, nav, main and footer regions.
  - Ensure each page has exactly one main region and a skip link to it.
  - Add a test that fails when a page renders without its main landmark.
- **S03 Build forms with server-side validation** [security] (F006, F007): Define fields from your own data model. Validate on the server, protect state-changing requests against CSRF, and never pre-fill sensitive fields.
  - Derive each field and its constraints from your own data model.
  - Validate every submission on the server, even when the client validates too.
  - Require a CSRF token or same-site protections on state-changing requests.
  - Return errors next to the field they concern, in text and not only colour.
- **S04 Use a vetted authentication library** [security] (F006, F007): Do not write credential handling yourself. Use a maintained, licensed library with rate limiting and secure password hashing.
  - Choose a maintained authentication library with a compatible license.
  - Store passwords only with a modern adaptive hash such as Argon2id or bcrypt.
  - Rate-limit sign-in attempts per account and per client.
  - Offer multi-factor authentication and a safe account-recovery flow.
- **S05 Fix accessibility gaps in your own build** [accessibility] (F008, F009, F010): Add alt text, a lang attribute and labeled inputs from the start; check with an accessibility linter.
  - Set the document language on every page template.
  - Write meaningful alt text for informative images and empty alt for decorative ones.
  - Associate a visible label with every input.
  - Run an automated accessibility check in CI and test key flows with a keyboard.
- **S06 Choose and record licensed dependencies** [dependencies] (F011, F012): Pick dependencies for your own needs, pin their versions, and record each license; self-host where privacy matters. Do not copy the observed bundles.
  - Write down the need each dependency meets before adding it.
  - Pin exact versions with a lockfile and review updates deliberately.
  - Record each dependency's license and keep a third-party notices file.
  - Self-host fonts and scripts where third-party requests would leak user data.
- **S07 Pick an architecture for your requirements** [architecture] (F014, F015, F016): The inferred rendering model is a data point, not a template. Choose server-rendered, static or client-rendered based on your content and team.
  - List your content types, how often each changes and who edits it.
  - Compare server-rendered, static and client-rendered options against that list.
  - Record the decision and its trade-offs in an architecture decision record.
- **S08 Test and observe your own routes** [operations] (F001, F014, F015, F016): Treat each of your planned routes as something to verify and monitor. The 4 observed page(s) only indicate scale; build your test list from your own route map.
  - Add a smoke test that loads every route you define and checks its status.
  - Add a link checker to CI so broken internal links fail the build.
  - Log requests with a request id and without personal data.
  - Track error rates and response times per route and alert on regressions.
- **S09 Collect only the data you need** [privacy] (F006, F007): For every form you design, justify each field against a purpose of your own and decide how long its data is kept before you build it.
  - Write the purpose of each field; drop fields that have none.
  - Set a retention period for submitted data and automate deletion.
  - Keep submitted values out of logs, analytics and error reports.
  - Explain near the form what is collected and why.
- **S10 Set a performance budget for your own assets** [operations] (F011, F012): Decide size and request limits for your own pages before choosing libraries, and enforce them automatically.
  - Set a byte and request budget per page type.
  - Measure bundle sizes in CI and fail when a budget is exceeded.
  - Load non-critical scripts lazily and compress text assets.

## Denied targets

- `members.html`: page declares restricted access; content not recorded
- `admin/secret.html`: path matches deny rule 'admin/*'

## Evidence

| ID | Type | Target | Source time | Summary | Redactions |
|---|---|---|---|---|---|
| E0001 | dom | `index.html` | 2026-12-19T05:07:09.435736+00:00 | Page 'Lantern Notes' parsed: 9 links, 0 forms, 2 scripts, landmarks ['footer', 'header', 'main', 'nav'] | - |
| E0002 | navigation | `https://docs.example.org` | n/a | External link to https://docs.example.org found on index.html; not followed (outside authorized scope) | - |
| E0003 | navigation | `archive.html` | n/a | Link from index.html to archive.html points to a missing file | - |
| E0004 | dom | `about.html` | 2026-12-19T05:07:09.460651+00:00 | Page 'About Lantern Notes' parsed: 2 links, 0 forms, 0 scripts, landmarks ['header', 'main', 'nav'] | - |
| E0005 | dom | `login.html` | 2026-12-19T05:07:09.479915+00:00 | Page 'Sign in' parsed: 1 links, 1 forms, 0 scripts, landmarks ['header', 'main', 'nav'] | - |
| E0006 | dom | `contact.html` | 2026-12-19T05:07:09.503010+00:00 | Page 'Contact' parsed: 1 links, 1 forms, 0 scripts, landmarks ['main', 'nav'] | EMAIL |
| E0007 | resource_metadata | `assets/app.js` | 2026-12-19T05:07:09.552588+00:00 | Local script assets/app.js: 187 bytes | - |
| E0008 | resource_metadata | `assets/logo.svg` | 2026-12-19T05:07:09.606878+00:00 | Local image assets/logo.svg: 114 bytes | - |
| E0009 | resource_metadata | `assets/style.css` | 2026-12-19T05:07:09.585101+00:00 | Local stylesheet assets/style.css: 89 bytes | - |
| E0010 | resource_metadata | `https://fonts.example.com/css` | n/a | External stylesheet referenced: https://fonts.example.com/css (not fetched) | - |
| E0011 | navigation | `index.html` | n/a | Navigation graph from index.html: 4 pages, 11 internal links, 1 broken, 1 external origins | - |

## Limitations

- External origins are never fetched.
- External resources are not fetched; size, version and license are unknown.
- Metadata only; file contents are not copied into the report.
- Only links present in static HTML are followed; script-driven routes are not observed.
- Static HTML only; JavaScript was not executed, so runtime-rendered content is not observed.
