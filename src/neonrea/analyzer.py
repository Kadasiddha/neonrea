"""Rule-based analyzer: turns evidence into findings labeled observed / inferred / unknown.

Every finding cites evidence IDs. Inferences say what they rest on. Anything the
evidence cannot support goes to `unknowns` and is never guessed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

from .evidence import EvidenceStore
from .observe_fixture import SiteModel
from .redact import redact_text

MOUNT_IDS = {"root", "app", "__next", "__nuxt", "svelte", "main-app"}


@dataclass
class Finding:
    id: str
    category: str  # navigation | interface | dependencies | architecture | accessibility
    claim: str
    confidence: str  # observed | inferred
    evidence_ids: list[str]
    basis: str = ""
    limitations: list[str] = field(default_factory=list)


@dataclass
class Unknown:
    topic: str
    reason: str


@dataclass
class Suggestion:
    id: str
    title: str
    detail: str
    based_on: list[str]


@dataclass
class Analysis:
    findings: list[Finding] = field(default_factory=list)
    unknowns: list[Unknown] = field(default_factory=list)
    suggestions: list[Suggestion] = field(default_factory=list)

    def finding(self, **kw) -> str:
        fid = f"F{len(self.findings) + 1:03d}"
        # Claims may quote page data (e.g. form actions), so redact them like evidence.
        for key in ("claim", "basis"):
            if kw.get(key):
                kw[key] = redact_text(kw[key])[0]
        self.findings.append(Finding(id=fid, **kw))
        return fid

    def suggest(self, title: str, detail: str, based_on: list[str]) -> None:
        self.suggestions.append(Suggestion(f"S{len(self.suggestions) + 1:02d}", title, detail, based_on))

    def to_dict(self) -> dict:
        return {
            "findings": [asdict(f) for f in self.findings],
            "unknowns": [asdict(u) for u in self.unknowns],
            "suggestions": [asdict(s) for s in self.suggestions],
        }


def analyze(site: SiteModel, store: EvidenceStore) -> Analysis:
    a = Analysis()
    pages = site.pages
    page_ids = [p["evidence"] for p in pages.values()]
    n = len(pages)

    if n == 0:
        a.unknowns.append(Unknown("everything", "No page could be observed within the authorized scope."))
        return a

    if site.robots_evidence:
        a.finding(category="navigation", claim="robots.txt was checked before any page request and its policy was applied.", confidence="observed", evidence_ids=[site.robots_evidence])
    if site.not_fetched:
        a.finding(category="navigation", claim=f"{len(site.not_fetched)} in-scope URL(s) were discovered but not fetched because the page or request budget was reached.", confidence="observed", evidence_ids=[site.nav_evidence] if site.nav_evidence else page_ids, limitations=["Pages that were not fetched are not described in this report."])

    # --- navigation -----------------------------------------------------
    nav_ids = [site.nav_evidence] if site.nav_evidence else page_ids
    f_nav = a.finding(
        category="navigation",
        claim=f"{n} page(s) are reachable through static links from the entry page.",
        confidence="observed",
        evidence_ids=nav_ids,
        limitations=["Routes created only by JavaScript are not visible to this observer."],
    )
    if site.broken_links:
        a.finding(
            category="navigation",
            claim=f"{len(site.broken_links)} internal link(s) point to missing files: "
            + ", ".join(sorted({t for _, t, _ in site.broken_links})),
            confidence="observed",
            evidence_ids=[e for _, _, e in site.broken_links],
        )
    if site.external_origins:
        a.finding(
            category="navigation",
            claim="Pages link to external origins that were not followed: " + ", ".join(sorted(site.external_origins)),
            confidence="observed",
            evidence_ids=list(site.external_origins.values()),
        )
    if store.denials:
        a.finding(
            category="navigation",
            claim=f"{len(store.denials)} target(s) were denied by the authorization scope and not observed.",
            confidence="observed",
            evidence_ids=nav_ids,
            basis="See the denials list in the report; no content from denied targets is recorded.",
        )

    # --- interface ------------------------------------------------------
    with_nav = [p for p, v in pages.items() if v["model"].landmarks.get("nav")]
    with_main = [p for p, v in pages.items() if v["model"].landmarks.get("main")]
    f_layout = a.finding(
        category="interface",
        claim=f"{len(with_nav)}/{n} page(s) contain a <nav> landmark and {len(with_main)}/{n} contain <main>.",
        confidence="observed",
        evidence_ids=page_ids,
    )
    form_fids: list[str] = []
    has_password = False
    for path, v in sorted(pages.items()):
        for form in v["model"].forms:
            types = sorted({f["type"] for f in form["fields"]})
            has_password |= "password" in types
            form_fids.append(
                a.finding(
                    category="interface",
                    claim=f"Form on {path} uses {form['method'].upper()} to '{form['action'] or '(same page)'}' "
                    f"with {len(form['fields'])} field(s) of type(s) {', '.join(types) or 'none'}.",
                    confidence="observed",
                    evidence_ids=[v["evidence"]],
                    limitations=["Field values are never recorded; the form was not submitted."],
                )
            )

    # --- accessibility --------------------------------------------------
    missing_alt = [(p, v["evidence"]) for p, v in pages.items() if any(not i["has_alt"] for i in v["model"].images)]
    no_lang = [(p, v["evidence"]) for p, v in pages.items() if not v["model"].lang]
    unlabeled = [
        (p, v["evidence"])
        for p, v in pages.items()
        if any(not f["has_label_hint"] and f["type"] not in {"hidden", "submit"} for fm in v["model"].forms for f in fm["fields"])
    ]
    a11y_fids = []
    if missing_alt:
        a11y_fids.append(a.finding(category="accessibility", claim="Images without alt attributes on: " + ", ".join(sorted(p for p, _ in missing_alt)), confidence="observed", evidence_ids=[e for _, e in missing_alt]))
    if no_lang:
        a11y_fids.append(a.finding(category="accessibility", claim="Pages without an html lang attribute: " + ", ".join(sorted(p for p, _ in no_lang)), confidence="observed", evidence_ids=[e for _, e in no_lang]))
    if unlabeled:
        a11y_fids.append(a.finding(category="accessibility", claim="Form fields without an id, aria-label or placeholder on: " + ", ".join(sorted(p for p, _ in unlabeled)), confidence="observed", evidence_ids=[e for _, e in unlabeled]))

    # --- dependencies ---------------------------------------------------
    local = {k: r for k, r in site.resources.items() if not r["external"] and not r.get("missing") and not r.get("not_fetched")}
    referenced = {k: r for k, r in site.resources.items() if not r["external"] and r.get("not_fetched")}
    external = {k: r for k, r in site.resources.items() if r["external"]}
    missing = {k: r for k, r in site.resources.items() if r.get("missing")}
    dep_fids = []
    if local:
        total = sum(r["bytes"] for r in local.values())
        dep_fids.append(a.finding(category="dependencies", claim=f"{len(local)} local resource(s) totalling {total} bytes are referenced.", confidence="observed", evidence_ids=[r["evidence"] for r in local.values()]))
    if referenced:
        dep_fids.append(a.finding(category="dependencies", claim=f"{len(referenced)} same-origin resource(s) are referenced; they were not downloaded: " + ", ".join(sorted(urlparse(k).path for k in referenced)), confidence="observed", evidence_ids=[r["evidence"] for r in referenced.values()], limitations=["Bundles are not downloaded, so their size, framework and licenses are unknown."]))
    if external:
        dep_fids.append(a.finding(category="dependencies", claim="External resources are loaded from: " + ", ".join(sorted(external)), confidence="observed", evidence_ids=[r["evidence"] for r in external.values()], limitations=["Versions and licenses of external resources are unknown."]))
        a.unknowns.append(Unknown("external dependency versions and licenses", "External resources were not fetched."))
    if missing:
        a.finding(category="dependencies", claim="Referenced resources are missing: " + ", ".join(sorted(missing)), confidence="observed", evidence_ids=[r["evidence"] for r in missing.values()])
    inline = [(p, v["evidence"]) for p, v in pages.items() if any(not s["src"] and s["inline_bytes"] for s in v["model"].scripts)]
    if inline:
        a.finding(category="dependencies", claim="Inline scripts are present on: " + ", ".join(sorted(p for p, _ in inline)), confidence="observed", evidence_ids=[e for _, e in inline], limitations=["Only size and hash of inline code were recorded."])

    # --- architecture (inferences) --------------------------------------
    arch_fids = []
    if n > 1 and site.edges:
        arch_fids.append(a.finding(category="architecture", claim="The application is likely a multi-page site in which each page is a separate HTML document.", confidence="inferred", evidence_ids=nav_ids, basis=f"{n} distinct HTML files are linked with plain anchors."))
    # Only infer client rendering when the same page has both an empty mount container and a script.
    mounts = [
        (p, v["evidence"], c, len(v["model"].scripts))
        for p, v in pages.items()
        if v["model"].scripts
        for c in v["model"].empty_containers
        if c in MOUNT_IDS
    ]
    if mounts:
        basis = "; ".join(f"{p}: empty element id={c} and {k} script tag(s)" for p, _, c, k in sorted(mounts))
        arch_fids.append(a.finding(category="architecture", claim="Part of the interface is probably rendered on the client into an empty mount container.", confidence="inferred", evidence_ids=sorted({m[1] for m in mounts}), basis=basis))
    generators = {(v["model"].meta["generator"], v["evidence"]) for v in pages.values() if v["model"].meta.get("generator")}
    if generators:
        names = sorted({g for g, _ in generators})
        arch_fids.append(a.finding(category="architecture", claim="The pages declare generator(s): " + ", ".join(names) + ". The tooling may be this, but the meta tag is self-reported.", confidence="inferred", evidence_ids=sorted({e for _, e in generators}), basis="<meta name=generator> content."))
    else:
        a.unknowns.append(Unknown("framework or build tool", "No generator declaration was found and framework fingerprints are not guessed."))

    http_fids = _http_findings(a, site)
    browser_fids = _browser_findings(a, site)
    servers = {(h["headers"]["server"], h["evidence"]) for h in site.http.values() if h["headers"].get("server")}
    if servers:
        arch_fids.append(a.finding(category="architecture", claim="The server identifies itself as: " + ", ".join(sorted({v for v, _ in servers})) + ". This header is self-reported and may name a proxy or CDN rather than the application server.", confidence="inferred", evidence_ids=sorted({e for _, e in servers}), basis="HTTP Server response header."))
        a.unknowns.append(Unknown("application backend technology", "Only the Server header was seen; it may describe a proxy or CDN."))
    elif site.kind == "local_fixture":
        a.unknowns.append(Unknown("server or backend technology", "Static files were observed; no server response or headers exist for a local fixture."))
    else:
        a.unknowns.append(Unknown("server or backend technology", "No Server header was returned and fingerprinting is not attempted."))
    if not site.browser:
        a.unknowns.append(Unknown("runtime API calls and data flow", "JavaScript was not executed and no browser network traffic was captured."))
    a.unknowns.append(Unknown("data storage", "Storage is not observable from HTML or headers; browser storage was not read."))
    if has_password:
        a.unknowns.append(Unknown("authentication mechanism", "A password field exists, but how credentials are verified cannot be observed without submitting the form, which is not done."))

    # --- independent implementation suggestions -------------------------
    a.suggest("Design your own information architecture", f"Plan routes from your product's own goals. The observed site has {n} page(s), which only indicates scale; do not reuse its page names, copy or layout.", [f_nav])
    a.suggest("Use semantic landmarks consistently", "Give every page header, nav, main and footer regions so assistive technology can navigate. Write your own markup and styles.", [f_layout])
    if form_fids:
        a.suggest("Build forms with server-side validation", "Define fields from your own data model. Validate on the server, protect state-changing requests against CSRF, and never pre-fill sensitive fields.", form_fids)
    if has_password:
        a.suggest("Use a vetted authentication library", "Do not write credential handling yourself. Use a maintained, licensed library with rate limiting and secure password hashing.", form_fids)
    if a11y_fids:
        a.suggest("Fix accessibility gaps in your own build", "Add alt text, a lang attribute and labeled inputs from the start; check with an accessibility linter.", a11y_fids)
    if dep_fids:
        a.suggest("Choose and record licensed dependencies", "Pick dependencies for your own needs, pin their versions, and record each license; self-host where privacy matters. Do not copy the observed bundles.", dep_fids)
    if http_fids:
        a.suggest("Set security headers deliberately", "Decide your own Content-Security-Policy, HSTS, framing and referrer policies and test them; the observed values are not a baseline to copy.", http_fids)
    if browser_fids:
        a.suggest("Plan client-side routing and rendering on purpose", "If you render on the client, give each route a real URL, handle direct loads, and keep a server-rendered or static fallback for content that must be indexable.", browser_fids)
    if arch_fids:
        a.suggest("Pick an architecture for your requirements", "The inferred rendering model is a data point, not a template. Choose server-rendered, static or client-rendered based on your content and team.", arch_fids)
    return a


def _http_findings(a: Analysis, site: SiteModel) -> list[str]:
    fids: list[str] = []
    pages_http = [(u, h) for u, h in site.http.items() if h["status"] is not None]
    if not pages_http:
        return fids
    statuses = ", ".join(f"{urlparse(u).path or '/'} {h['status']}" for u, h in pages_http)
    fids.append(a.finding(category="interface", claim=f"HTTP responses: {statuses}.", confidence="observed", evidence_ids=[h["evidence"] for _, h in pages_http]))
    ok = [(u, h) for u, h in pages_http if 200 <= h["status"] < 300]
    if ok:
        present = sorted({k for _, h in ok for k in h["headers"] if k in _SECURITY})
        missing = [k for k in _SECURITY if k not in present]
        fids.append(a.finding(category="security_headers", claim=f"Successful responses include: {', '.join(present) or 'none of the common security headers'}; absent from every observed response: {', '.join(missing) or 'none'}.", confidence="observed", evidence_ids=[h["evidence"] for _, h in ok], limitations=["Only the responses fetched in this run were checked; other routes may differ."]))
        if all(h["https"] for _, h in ok):
            fids.append(a.finding(category="security_headers", claim="All observed pages were served over HTTPS.", confidence="observed", evidence_ids=[h["evidence"] for _, h in ok]))
    cookies = [(u, h) for u, h in pages_http if h["cookies"]]
    if cookies:
        n = sum(len(h["cookies"]) for _, h in cookies)
        insecure = sum(1 for _, h in cookies for c in h["cookies"] if not (c["secure"] and c["httponly"]))
        fids.append(a.finding(category="security_headers", claim=f"{n} cookie(s) were set; {insecure} lack Secure or HttpOnly. Cookie names and values were not recorded.", confidence="observed", evidence_ids=[h["evidence"] for _, h in cookies]))
    return fids


def _browser_findings(a: Analysis, site: SiteModel) -> list[str]:
    fids: list[str] = []
    rendered = [(u, b) for u, b in sorted(site.browser.items()) if b.get("rendered_containers")]
    if rendered:
        containers = sorted({c for _, b in rendered for c in b["rendered_containers"]})
        shown = ", ".join(u for u, _ in rendered[:10]) + (" …" if len(rendered) > 10 else "")
        fids.append(a.finding(category="architecture", claim=f"On {len(rendered)} rendered page(s) ({shown}), JavaScript filled the container(s) {', '.join(containers)}, which were empty in the static HTML: the interface is rendered on the client.", confidence="observed", evidence_ids=sorted({e for _, b in rendered for e in b["evidence_ids"]}), basis="Static HTML and the browser-rendered DOM were compared."))
    button_nav = [(u, b) for u, b in sorted(site.browser.items()) if b.get("links", 0) == 0 and b.get("buttons", 0) > 0]
    if button_nav:
        ids = sorted({e for _, b in button_nav for e in b["evidence_ids"]})
        fids.append(a.finding(category="navigation", claim=f"{len(button_nav)} rendered page(s) contain buttons but no links, so navigation probably happens in script when a button is clicked.", confidence="inferred", evidence_ids=ids, basis="Rendered DOM had 0 <a href> elements and " + ", ".join(str(b["buttons"]) for _, b in button_nav) + " button(s)."))
        a.unknowns.append(Unknown("routes reachable only through buttons", "The observer never clicks; routes not linked with <a href> are seen only if the authorization lists them in seed_routes."))
    seeded = sorted(u for u, b in site.browser.items() if b.get("seeded"))
    if seeded:
        ids = sorted({e for u in seeded for e in site.browser[u]["evidence_ids"]})
        fids.append(a.finding(category="navigation", claim=f"{len(seeded)} owner-listed route(s) were rendered: " + ", ".join(u.split("#", 1)[1] for u in seeded[:20]), confidence="observed", evidence_ids=ids, limitations=["These routes come from the authorization's seed_routes, not from discovery."]))
    routes = sorted({r for b in site.browser.values() for r in b.get("hash_routes", [])})
    if routes:
        ids = sorted({e for b in site.browser.values() for e in b["evidence_ids"]})
        fids.append(a.finding(category="navigation", claim=f"Client-side hash routes found in the rendered pages: {', '.join(routes[:20])}" + (" …" if len(routes) > 20 else ""), confidence="observed", evidence_ids=ids))
    if site.executor_evidence:
        fids.append(a.finding(category="navigation", claim=f"An external executor replayed a read-only plan and produced {len(site.executor_evidence) - 1} receipt(s); see the evidence for each step's status.", confidence="observed", evidence_ids=site.executor_evidence))
    if site.browser_requests_evidence:
        fids.append(a.finding(category="dependencies", claim="Browser network requests were limited to the authorized origin; requests to other origins were blocked and counted.", confidence="observed", evidence_ids=[site.browser_requests_evidence], limitations=["Response bodies of browser requests were not stored."]))
    return fids


_SECURITY = (
    "strict-transport-security", "content-security-policy", "x-content-type-options",
    "x-frame-options", "referrer-policy", "permissions-policy",
)
