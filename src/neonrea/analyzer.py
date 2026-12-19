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
from .templates import select as select_templates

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
    template_id: str = ""
    category: str = ""
    checklist: list[str] = field(default_factory=list)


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

    def suggest(self, title: str, detail: str, based_on: list[str], **extra) -> None:
        self.suggestions.append(Suggestion(f"S{len(self.suggestions) + 1:02d}", title, detail, based_on, **extra))

    def to_dict(self) -> dict:
        return {
            "findings": [asdict(f) for f in self.findings],
            "unknowns": [asdict(u) for u in self.unknowns],
            "suggestions": [asdict(s) for s in self.suggestions],
        }


def analyze(site: SiteModel, store: EvidenceStore) -> Analysis:
    a = Analysis()
    if site.kind == "local_repo":
        _repo_findings(a, site)  # repository audits share no page-based rules
        return a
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
    # Finding groups activate templates in templates.py. Keys no template names
    # (e.g. future "repo_*" groups) are ignored by the selector.
    groups: dict[str, list[str]] = {
        "nav": [f_nav],
        "layout": [f_layout],
        "forms": form_fids,
        "auth": form_fids if has_password else [],
        "a11y": a11y_fids,
        "deps": dep_fids,
        "http_headers": http_fids,
        "client_render": browser_fids,
        "architecture": arch_fids,
    }
    context = {"page_count": n}
    for tpl, based_on in select_templates(groups, context):
        a.suggest(tpl.title, tpl.render_detail(context), based_on, template_id=tpl.id, category=tpl.category, checklist=list(tpl.checklist))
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
    if site.browser:
        a.unknowns.append(Unknown("behaviour behind interactions (clicks/typing)", "Pages were loaded and read only; nothing was clicked, typed or submitted, so requests and views that need interaction were not observed."))
    net = site.browser_network
    if net:
        fids.extend(_browser_network_findings(a, net))
    return fids


def _kb(n: int) -> str:
    return f"{n} B" if n < 1024 else f"{n / 1024:.1f} KiB"


def _browser_network_findings(a: Analysis, net: dict) -> list[str]:
    """Findings from the browser resource inventory and API surface (observe_browser.record_network)."""
    fids: list[str] = []
    inv, surf = [net["inventory_evidence"]], [net["surface_evidence"]]
    by_type = net["by_type"]
    if by_type:
        counts = ", ".join(f"{t} {v['count']}" + (f" ({v['blocked']} blocked)" if v["blocked"] else "") for t, v in by_type.items())
        fids.append(a.finding(category="dependencies", claim=f"While rendering, the browser requested {net['total_requests']} resource(s) by type: {counts}.", confidence="observed", evidence_ids=inv))
    measured = {t: v for t, v in by_type.items() if v["measured"]}
    if measured:
        sizes = ", ".join(f"{t} {_kb(v['bytes'])} in {v['measured']}" for t, v in measured.items())
        total = sum(v["bytes"] for v in measured.values())
        fids.append(a.finding(category="dependencies", claim=f"Measured response sizes of in-scope resources: {sizes}; total {_kb(total)}.", confidence="observed", evidence_ids=inv, limitations=["Bytes delivered to the browser after decompression, or Content-Length; transfer size and caching are not reflected."]))
        a.unknowns[:] = [u for u in a.unknowns if "asset size" not in u.topic.lower()]
    hosts = net["cross_origin_hosts"]
    if hosts:
        fids.append(a.finding(category="dependencies", claim=f"The rendered pages tried to contact {len(hosts)} other host(s): " + _listed(sorted(hosts)) + ". These requests were blocked.", confidence="observed", evidence_ids=inv, limitations=["Only scheme and host were recorded; paths and queries of other origins were not."]))
    blocked = net["blocked_by_reason"]
    if blocked:
        reasons = ", ".join(f"{r} {n}" for r, n in sorted(blocked.items(), key=lambda kv: (-kv[1], kv[0])))
        fids.append(a.finding(category="dependencies", claim=f"{sum(blocked.values())} browser request(s) were blocked: {reasons}.", confidence="observed", evidence_ids=inv))
    endpoints = net["endpoints"]
    if endpoints:
        shown = [f"{e['method']} {e['endpoint']} ×{e['count']} (" + ", ".join(f"{k} {v}" for k, v in sorted(e["status_classes"].items())) + (("; " + ", ".join(sorted(e["content_types"]))) if e["content_types"] else "") + ")" for e in endpoints]
        more = f" (+{net['endpoints_omitted']} request(s) to further endpoints not grouped)" if net["endpoints_omitted"] else ""
        fids.append(a.finding(category="interface", claim=f"Client script made fetch/XHR/streaming requests to {len(endpoints)} endpoint template(s): " + _listed(shown) + more + ".", confidence="observed", evidence_ids=surf, basis="Requests seen while loading pages; numeric, UUID, hex-ID and long token path segments were replaced by {id}.", limitations=["Calls triggered by interaction were not observed; bodies, headers and cookies were not recorded."]))
    hints = net["library_hints"]
    if hints:
        names = [f"{h['library']} {h['version']}" + (" (blocked)" if h["blocked"] else "") for h in hints]
        fids.append(a.finding(category="dependencies", claim="Script file names suggest these libraries and versions: " + _listed(names) + ".", confidence="inferred", evidence_ids=inv, basis="file name", limitations=["Inferred from URL file names only; script contents were not inspected, so the real version may differ."]))
    return fids


_SECURITY = (
    "strict-transport-security", "content-security-policy", "x-content-type-options",
    "x-frame-options", "referrer-policy", "permissions-policy",
)


# --- local_repo (static repository audit) -----------------------------------

# Dependency name -> what its presence suggests. Inferences only; presence is not usage.
_FRAMEWORK_HINTS = {
    "react": "a React application or library",
    "next": "a Next.js application",
    "vue": "a Vue application",
    "svelte": "a Svelte application",
    "@angular/core": "an Angular application",
    "express": "a Node.js HTTP server (Express)",
    "fastify": "a Node.js HTTP server (Fastify)",
    "electron": "an Electron desktop application",
    "django": "a Django web application",
    "flask": "a Flask web application",
    "fastapi": "a FastAPI web service",
    "actix-web": "a Rust web service (actix-web)",
    "axum": "a Rust web service (axum)",
    "github.com/gin-gonic/gin": "a Go web service (Gin)",
    "rails": "a Ruby on Rails application",
    "sinatra": "a Sinatra web application (Ruby)",
    "laravel/framework": "a Laravel application (PHP)",
    "symfony/framework-bundle": "a Symfony application (PHP)",
    "org.springframework.boot:spring-boot-starter-web": "a Spring Boot web service",
    "flutter": "a Flutter application",
}
_LOCK_ECOSYSTEMS = {"npm", "python", "cargo", "go", "ruby", "php", "dart"}


def _has_lockfile(repo, manifest_path: str, ecosystem: str) -> bool:
    """A lockfile counts if it sits in the manifest's folder or any parent (workspaces)."""
    folder = manifest_path.rsplit("/", 1)[0] if "/" in manifest_path else ""
    for lock in repo.lockfiles:
        lock_dir = lock["path"].rsplit("/", 1)[0] if "/" in lock["path"] else ""
        if lock["ecosystem"] == ecosystem and (lock_dir == "" or folder == lock_dir or folder.startswith(lock_dir + "/")):
            return True
    return False


def _nearest_license(repo, manifest_path: str) -> dict | None:
    """The license file in the manifest's folder or its closest parent."""
    folder = manifest_path.rsplit("/", 1)[0] if "/" in manifest_path else ""
    while True:
        for lic in repo.license_files:
            if (lic["path"].rsplit("/", 1)[0] if "/" in lic["path"] else "") == folder:
                return lic
        if not folder:
            return None
        folder = folder.rsplit("/", 1)[0] if "/" in folder else ""


def _listed(items: list[str], limit: int = 10) -> str:
    return ", ".join(items[:limit]) + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def _repo_findings(a: Analysis, site: SiteModel) -> list[str]:
    """Findings, unknowns and suggestions for a statically observed source repository."""
    repo = site.repo
    fids: list[str] = []
    sid = repo.structure_evidence if repo else None
    parsed = [m for m in (repo.manifests if repo else []) if m["data"].get("ecosystem")]
    manifests = [m for m in parsed if m["data"].get("role", "dependencies") == "dependencies"]
    if not sid and not parsed:
        a.unknowns.append(Unknown("everything", "No repository structure or manifest could be observed within the authorized scope."))
        return fids

    hygiene: list[str] = []
    if sid:
        exts = ", ".join(f"{k} ({v})" for k, v in list(repo.extensions.items())[:5]) or "none"
        f_tree = a.finding(category="architecture", claim=f"{repo.files} file(s) were listed across {len(repo.top_level_dirs)} top-level director(ies); most common extensions: {exts}.", confidence="observed", evidence_ids=[sid], limitations=["Skipped folders (dependencies, build output, VCS metadata) are not counted."])
        fids.append(f_tree)
        if repo.truncated:
            fids.append(a.finding(category="architecture", claim=f"The walk stopped at the max_files budget after {repo.files} file(s); later files were not listed.", confidence="observed", evidence_ids=[sid]))
        if repo.test_dirs:
            fids.append(a.finding(category="quality", claim="Test directories are present: " + _listed(repo.test_dirs) + ".", confidence="observed", evidence_ids=[sid], limitations=["Tests were not run; their coverage and status are unknown."]))
        else:
            hygiene.append(a.finding(category="quality", claim="No tests directory (tests, test, __tests__, spec) was found.", confidence="observed", evidence_ids=[sid], limitations=["Tests placed beside source files are not detected by directory name."]))
        if repo.ci_configs:
            fids.append(a.finding(category="quality", claim="CI workflows present: " + _listed([c["path"] for c in repo.ci_configs]) + ".", confidence="observed", evidence_ids=[sid], limitations=["Workflow contents were hashed, not interpreted; whether CI passes is unknown."]))
        else:
            hygiene.append(a.finding(category="quality", claim="No CI configuration was found (GitHub Actions, GitLab CI, CircleCI, Travis, Azure Pipelines, Jenkins and similar).", confidence="observed", evidence_ids=[sid]))
        if repo.license_files:
            for lic in repo.license_files:
                spdx = lic["spdx"]
                claim = f"License file {lic['path']} declares {spdx}." if spdx not in {"unrecognized", "unreadable"} else f"License file {lic['path']} is present but its license could not be identified ({spdx})."
                fids.append(a.finding(category="licensing", claim=claim, confidence="observed", evidence_ids=[sid], limitations=["Heuristic match on the first 2 KB; it is not a legal review."]))
            for m in manifests:
                declared = m["data"].get("declared_license")
                lic = _nearest_license(repo, m["path"])
                if declared and lic and not declared.startswith("file:") and lic["spdx"] not in {declared, "unrecognized", "unreadable"}:
                    fids.append(a.finding(category="licensing", claim=f"{m['path']} declares license '{declared}', which differs from {lic['path']} ({lic['spdx']}).", confidence="observed", evidence_ids=[sid, m["evidence"]]))
        if not any("/" not in lic["path"] for lic in repo.license_files):
            hygiene.append(a.finding(category="licensing", claim="No LICENSE, LICENCE or COPYING file was found at the repository root.", confidence="observed", evidence_ids=[sid]))
        if repo.readmes:
            fids.append(a.finding(category="quality", claim="A README is present: " + _listed([r["path"] for r in repo.readmes]) + ".", confidence="observed", evidence_ids=[sid]))
        if repo.secret_like:
            hygiene.append(a.finding(category="security", claim=f"{repo.secret_like_count} secret-like file(s) exist in the working tree: {_listed(repo.secret_like)}. Their contents were not read.", confidence="observed", evidence_ids=[sid], limitations=["Git metadata was not read, so whether these files are committed or ignored is unknown."]))
            a.unknowns.append(Unknown("secret-like files", "Contents were never read, so whether they hold live credentials, and whether they are committed, is unknown."))
        if repo.escaping_symlinks:
            fids.append(a.finding(category="security", claim=f"{repo.escaping_symlinks} symbolic link(s) point outside the repository root; they were not followed.", confidence="observed", evidence_ids=[sid]))

    # --- manifests ------------------------------------------------------
    dep_fids: list[str] = []
    unbounded_fids: list[str] = []
    lock_fids: list[str] = []
    cred_fids: list[str] = []
    hints: dict[str, list[tuple[str, str]]] = {}
    for m in manifests:
        d = m["data"]
        deps = d.get("dependencies", [])
        groups: dict[str, int] = {}
        for dep in deps:
            groups[dep["group"]] = groups.get(dep["group"], 0) + 1
        counts = ", ".join(f"{n} {g}" for g, n in sorted(groups.items())) or "no"
        pins: dict[str, int] = {}
        for dep in deps:
            pins[dep["pin"]] = pins.get(dep["pin"], 0) + 1
        pin_text = ", ".join(f"{n} {k}" for k, n in sorted(pins.items()))
        dep_fids.append(a.finding(category="dependencies", claim=f"{m['path']} declares {counts} dependenc(ies)" + (f"; specifiers: {pin_text}" if pin_text else "") + ".", confidence="observed", evidence_ids=[m["evidence"]], limitations=["Direct dependencies only; transitive dependencies are not resolved."]))
        unbounded = [f"{dep['name']} ({dep['spec']})" for dep in deps if dep["pin"] == "unbounded"]
        if unbounded:
            unbounded_fids.append(a.finding(category="dependencies", claim=f"{len(unbounded)} dependenc(ies) in {m['path']} are unpinned with no version bound: {_listed(unbounded)}.", confidence="observed", evidence_ids=[m["evidence"]]))
        creds = [dep["name"] for dep in deps if dep.get("credentials_removed")] + [i["option"] for i in d.get("index_urls", []) if i.get("credentials_removed")]
        if creds:
            cred_fids.append(a.finding(category="security", claim=f"{len(creds)} URL(s) in {m['path']} embed credentials ({_listed(creds)}); the credentials were removed before storage.", confidence="observed", evidence_ids=[m["evidence"]]))
        eco = d.get("ecosystem")
        lockable = eco in _LOCK_ECOSYSTEMS and m["kind"] != "requirements.txt" and eco != "go"
        if sid and lockable and deps and not _has_lockfile(repo, m["path"], eco):
            lock_fids.append(a.finding(category="dependencies", claim=f"No {eco} lockfile was found for {m['path']}, so resolved versions are not recorded in the repository.", confidence="observed", evidence_ids=[sid, m["evidence"]]))
        if d.get("script_names"):
            fids.append(a.finding(category="architecture", claim=f"{m['path']} defines script(s): {_listed(d['script_names'], 15)}.", confidence="observed", evidence_ids=[m["evidence"]], limitations=["Only script names were recorded; commands were not read or run."]))
        runtime = [(k, v) for k, v in (
            ("Python", d.get("requires_python")), ("Go", d.get("go_version")), ("Rust", d.get("rust_version")),
            ("Ruby", d.get("ruby_version")), ("PHP", d.get("php_version")), ("Java", d.get("java_version")),
            ("Dart SDK", d.get("dart_sdk")),
        ) if v]
        runtime += [(".NET", ", ".join(d["target_frameworks"]))] if d.get("target_frameworks") else []
        runtime += [(k, v) for k, v in d.get("engines", {}).items()]
        if runtime:
            fids.append(a.finding(category="architecture", claim=f"{m['path']} declares runtime requirement(s): " + ", ".join(f"{k} {v}" for k, v in runtime) + ".", confidence="observed", evidence_ids=[m["evidence"]]))
        if d.get("build_backend"):
            fids.append(a.finding(category="architecture", claim=f"{m['path']} declares build backend {d['build_backend']}.", confidence="observed", evidence_ids=[m["evidence"]]))
        for dep in deps:
            hint = _FRAMEWORK_HINTS.get(dep["name"].casefold())
            if hint and dep["group"] in {"runtime", "peer"}:
                hints.setdefault(hint, []).append((m["path"], m["evidence"], dep["name"]))
    if sid and repo.lockfiles:
        fids.append(a.finding(category="dependencies", claim="Lockfiles present: " + _listed([lf["path"] for lf in repo.lockfiles]) + ".", confidence="observed", evidence_ids=[sid]))
    arch_fids = []
    for hint, sources in sorted(hints.items()):
        basis = "; ".join(f"'{name}' is a runtime dependency in {path}" for path, _, name in sources)
        arch_fids.append(a.finding(category="architecture", claim=f"The repository is likely {hint}.", confidence="inferred", evidence_ids=sorted({e for _, e, _ in sources}), basis=basis, limitations=["A declared dependency may be unused; source code was not analysed."]))
    for m in repo.manifests if repo else []:
        if m["data"].get("parse_error"):
            if m["data"].get("role", "dependencies") == "dependencies":
                a.unknowns.append(Unknown(f"dependencies in {m['path']}", f"The manifest did not parse ({m['data']['parse_error']})."))
            else:
                a.unknowns.append(Unknown(f"contents of {m['path']}", f"The file did not parse ({m['data']['parse_error']}); it is not described in this report."))
    if not manifests:
        a.unknowns.append(Unknown("dependencies", "No supported manifest (package.json, pyproject.toml, requirements*.txt, go.mod, Cargo.toml, Gemfile, composer.json, pom.xml, build.gradle(.kts), *.csproj, deno.json, pubspec.yaml) was observed."))
    extra = _repo_extended_findings(a, repo, sid, parsed, manifests)

    a.unknowns.append(Unknown("runtime behaviour", "Nothing was executed, built or installed; behaviour, performance and network use are not observable statically."))
    a.unknowns.append(Unknown("transitive dependencies and their licenses", "Only direct dependencies declared in manifests were read; dependency trees and their licenses were not resolved (no network access)."))
    a.unknowns.append(Unknown("vulnerabilities", "No advisory database was consulted; dependency versions were not checked for known vulnerabilities."))
    a.unknowns.append(Unknown("source code quality and test results", "Source files were counted, not read; tests and CI were not run."))
    a.unknowns.append(Unknown("version control history", "Git metadata was skipped, so authorship, history and ignore rules were not examined."))

    # --- suggestions for the owner's own repository ----------------------
    if unbounded_fids:
        a.suggest("Bound dependency versions", "Replace '*', 'latest' and unconstrained entries with explicit version ranges or exact pins so installs are reproducible.", unbounded_fids)
    if lock_fids:
        a.suggest("Commit a lockfile", "Generate and commit the ecosystem's lockfile so builds resolve the same versions and can be audited.", lock_fids)
    if cred_fids:
        a.suggest("Remove credentials from dependency URLs", "Rotate any token that appeared in a manifest, then use a credential helper, environment variable or package-registry auth instead of embedding it in URLs.", cred_fids)
    if hygiene:
        a.suggest("Close repository hygiene gaps", "Add what is missing (tests, CI, a license file) and keep secret files out of the tree: ignore them, ship a placeholder example, and rotate anything that may have been committed.", hygiene)
    if dep_fids:
        a.suggest("Review dependency licenses and advisories", "Resolve the full dependency tree with the ecosystem's tools, record each license, and run an advisory scan; this report covers direct declarations only.", dep_fids)
    _repo_extended_suggestions(a, extra)
    return fids + dep_fids + unbounded_fids + lock_fids + cred_fids + hygiene + arch_fids + [f for group in extra.values() for f in group]


# --- containers, CI, hygiene and tooling (local_repo) --------------------------

_IMAGE_PIN_TEXT = {
    "digest": "pinned by digest", "tag": "version tag", "unpinned": "unpinned", "variable": "set by a build variable",
    "scratch": "empty base", "stage": "earlier stage", "other": "unrecognized reference",
}
_USER_TEXT = {
    None: "the final stage sets no USER, so it runs as root unless the runtime overrides it",
    "root": "the final stage sets USER to root",
    "non-root": "the final stage switches to a non-root USER",
    "variable": "the final stage sets USER from a build variable",
}
_HYGIENE_LABELS = {
    "gitignore": ".gitignore", "editorconfig": ".editorconfig", "codeowners": "CODEOWNERS",
    "security_policy": "security policy (SECURITY.md)", "contributing": "contributing guide",
    "changelog": "changelog", "code_of_conduct": "code of conduct", "pre_commit": "pre-commit config",
    "dependency_updates": "automated dependency updates (Dependabot or Renovate)",
}
_HYGIENE_EXPECTED = ("gitignore", "security_policy", "contributing", "changelog", "codeowners", "dependency_updates")
_TOOL_FILES = {"ruff": "ruff", "flake8": "flake8", "pylint": "pylint", "mypy": "mypy", "pyright": "pyright",
               "eslint": "ESLint", "prettier": "Prettier", "biome": "Biome", "pre_commit": "pre-commit"}
_PY_TOOL_TABLES = {"ruff": "ruff", "black": "black", "isort": "isort", "mypy": "mypy", "pyright": "pyright", "pylint": "pylint", "flake8": "flake8"}
_NPM_TOOLS = {"eslint": "ESLint", "prettier": "Prettier", "typescript": "TypeScript", "@biomejs/biome": "Biome"}
# Dependency name (casefolded) -> test framework it suggests.
_TEST_DEPS = {
    "jest": "Jest", "vitest": "Vitest", "mocha": "Mocha", "ava": "AVA", "jasmine": "Jasmine", "@playwright/test": "Playwright Test",
    "cypress": "Cypress", "pytest": "pytest", "nose2": "nose2", "hypothesis": "Hypothesis", "rspec": "RSpec", "minitest": "Minitest",
    "phpunit/phpunit": "PHPUnit", "pestphp/pest": "Pest", "junit:junit": "JUnit 4", "org.junit.jupiter:junit-jupiter": "JUnit 5",
    "org.junit.jupiter:junit-jupiter-api": "JUnit 5", "org.testng:testng": "TestNG", "xunit": "xUnit.net", "nunit": "NUnit",
    "mstest.testframework": "MSTest", "test": "package:test (Dart)", "flutter_test": "flutter_test",
}
_TEST_FILES = {"pytest": "pytest", "tox": "tox", "jest": "Jest", "vitest": "Vitest", "playwright": "Playwright Test"}


def _role(parsed: list[dict], role: str) -> list[dict]:
    return [m for m in parsed if m["data"].get("role") == role]


def _repo_extended_findings(a: Analysis, repo, sid: str | None, parsed: list[dict], manifests: list[dict]) -> dict[str, list[str]]:
    """Findings for container, Compose and CI files, hygiene, tooling, tests, entry points and language mix.
    Returns finding ids grouped for the suggestions that rest on them."""
    out: dict[str, list[str]] = {k: [] for k in (
        "containers", "unpinned_images", "root_containers", "ci", "mutable_actions", "permissions", "prt",
        "hygiene_present", "hygiene_missing", "security_policy", "tooling", "ts_not_strict", "tests", "tasks",
        "entry_points", "monorepo", "languages",
    )}
    if repo is None:
        return out

    # --- containers ---------------------------------------------------------
    dockerfiles = _role(parsed, "container")
    for m in dockerfiles:
        d = m["data"]
        stages = d.get("stages", [])
        images = ", ".join(f"{s['image']} ({_IMAGE_PIN_TEXT.get(s['pin'], s['pin'])})" for s in stages[:10])
        ports = d.get("exposed_ports", [])
        claim = f"{m['path']} has {d.get('stage_count', len(stages))} build stage(s) from: {images}; {_USER_TEXT.get(d.get('final_user'), _USER_TEXT[None])}"
        claim += (f"; it exposes port(s) {', '.join(ports[:10])}." if ports else "; it exposes no ports.")
        out["containers"].append(a.finding(category="architecture", claim=claim, confidence="observed", evidence_ids=[m["evidence"]], limitations=["Base images were not pulled; their contents, vulnerabilities and effective user are unknown."]))
        unpinned = [s["image"] for s in stages if s["pin"] == "unpinned"]
        if unpinned:
            out["unpinned_images"].append(a.finding(category="security", claim=f"{m['path']} builds from base image(s) without a version tag or digest: {_listed(unpinned)}. ':latest' and untagged references can resolve to different images between builds.", confidence="observed", evidence_ids=[m["evidence"]]))
        if d.get("final_user") in (None, "root"):
            out["root_containers"].append(a.finding(category="security", claim=f"The final stage of {m['path']} runs as root ({'USER root' if d.get('final_user') == 'root' else 'no USER instruction'}).", confidence="observed", evidence_ids=[m["evidence"]], limitations=["A runtime (Compose, Kubernetes, docker run --user) may override the user; that was not examined."]))
    for m in _role(parsed, "compose"):
        d = m["data"]
        services = d.get("services", [])
        parts = [f"{s['name']} ({s['image']}, {_IMAGE_PIN_TEXT.get(s['pin'], s['pin'])})" if s.get("image") else f"{s['name']} ({'built locally' if s.get('build') else 'no image or build'})" for s in services]
        out["containers"].append(a.finding(category="architecture", claim=f"{m['path']} defines {d.get('service_count', len(services))} service(s): {_listed(parts)}.", confidence="observed", evidence_ids=[m["evidence"]], limitations=["Only service names, image references and build/privileged flags were read; environment values, secrets, volumes and commands were not recorded.", "Flow-style YAML ({...}) is not read by the line-based parser."]))
        unpinned = [f"{s['name']}: {s['image']}" for s in services if s.get("pin") == "unpinned"]
        if unpinned:
            out["unpinned_images"].append(a.finding(category="security", claim=f"{m['path']} runs service image(s) without a version tag or digest: {_listed(unpinned)}.", confidence="observed", evidence_ids=[m["evidence"]]))
        privileged = [s["name"] for s in services if s.get("privileged")]
        if privileged:
            out["root_containers"].append(a.finding(category="security", claim=f"{m['path']} runs service(s) in privileged mode: {_listed(privileged)}.", confidence="observed", evidence_ids=[m["evidence"]]))
    if dockerfiles:
        a.unknowns.append(Unknown("container image contents", "Base images were not pulled or scanned; their packages, vulnerabilities and default user are unknown."))

    # --- CI workflows -------------------------------------------------------
    workflows = _role(parsed, "ci")
    for m in workflows:
        d = m["data"]
        pins = d.get("pin_counts", {})
        n = d.get("action_count", 0)
        if n:
            text = ", ".join(f"{v} {_ACTION_PIN_TEXT.get(k, k)}" for k, v in sorted(pins.items()))
            out["ci"].append(a.finding(category="security", claim=f"{m['path']} references {n} action(s) or reusable workflow(s): {text}.", confidence="observed", evidence_ids=[m["evidence"]], limitations=["Run steps and secrets use were not examined."]))
        mutable = [f"{x['uses']}@{x.get('ref', '')}".rstrip("@") for x in d.get("actions", []) if x["pin"] in {"ref", "unpinned", "docker-tag", "docker-unpinned"}]
        if mutable:
            out["mutable_actions"].append(a.finding(category="security", claim=f"{len(mutable)} action reference(s) in {m['path']} are not pinned to a full commit SHA or image digest: {_listed(sorted(set(mutable)))}. Tags and branches can be moved to different code.", confidence="observed", evidence_ids=[m["evidence"]]))
        if not d.get("top_level_permissions"):
            jobs = d.get("job_permissions_blocks", 0)
            out["permissions"].append(a.finding(category="security", claim=f"{m['path']} has no top-level permissions block" + (f" ({jobs} job-level block(s) found)" if jobs else "") + ", so jobs without their own block receive the repository's default GITHUB_TOKEN permissions.", confidence="observed", evidence_ids=[m["evidence"]], limitations=["The repository's default token permission setting is not visible in the source tree."]))
        if d.get("write_all"):
            out["permissions"].append(a.finding(category="security", claim=f"{m['path']} grants 'write-all' permissions to the GITHUB_TOKEN.", confidence="observed", evidence_ids=[m["evidence"]]))
        if d.get("pull_request_target"):
            out["prt"].append(a.finding(category="security", claim=f"{m['path']} is triggered by pull_request_target, which runs in the base repository's context with access to its secrets, including for pull requests from forks.", confidence="observed", evidence_ids=[m["evidence"]], limitations=["Whether the workflow checks out or runs pull-request code was not analysed."]))
    if workflows:
        a.unknowns.append(Unknown("CI workflow behaviour", "Workflows were read for action references, permissions and triggers only; their steps, secrets use and results were not examined."))

    if not sid:
        return out
    hygiene = repo.hygiene or {}

    # --- hygiene ------------------------------------------------------------
    present = [f"{label} ({_listed(hygiene[k]['paths'], 2)})" for k, label in _HYGIENE_LABELS.items() if k in hygiene]
    if present:
        out["hygiene_present"].append(a.finding(category="quality", claim="Project hygiene files present: " + "; ".join(present) + ".", confidence="observed", evidence_ids=[sid]))
    missing = [k for k in _HYGIENE_EXPECTED if k not in hygiene]
    if missing:
        fid = a.finding(category="quality", claim="Not found: " + ", ".join(_HYGIENE_LABELS[k] for k in missing) + ".", confidence="observed", evidence_ids=[sid], limitations=["Only conventional names in the root, .github/ and docs/ folders were checked; settings held by the hosting service (for example private vulnerability reporting) are not visible."])
        if "security_policy" in missing:
            out["security_policy"].append(fid)
        if any(k != "security_policy" for k in missing):
            out["hygiene_missing"].append(fid)

    # --- lint, format and type-check tooling ----------------------------------
    tools: dict[str, list[str]] = {}
    tool_ids: set[str] = {sid}
    for key, label in _TOOL_FILES.items():
        if key in hygiene:
            tools.setdefault(label, []).append(_listed(hygiene[key]["paths"], 2))
    for m in manifests:
        d = m["data"]
        for table in d.get("tools", []):
            if table.casefold() in _PY_TOOL_TABLES:
                tools.setdefault(_PY_TOOL_TABLES[table.casefold()], []).append(f"[tool.{table}] in {m['path']}")
                tool_ids.add(m["evidence"])
        for dep in d.get("dependencies", []):
            label = _NPM_TOOLS.get(dep["name"].casefold()) if d.get("ecosystem") == "npm" else None
            if label:
                tools.setdefault(label, []).append(f"{dep['group']} dependency in {m['path']}")
                tool_ids.add(m["evidence"])
        if "eslintConfig" in d.get("config_keys", []):
            tools.setdefault("ESLint", []).append(f"eslintConfig in {m['path']}")
            tool_ids.add(m["evidence"])
    for m in _role(parsed, "config"):
        tool_ids.add(m["evidence"])
        strict = m["data"].get("strict")
        tools.setdefault("TypeScript", []).append(f"{m['path']} (strict: {'on' if strict else 'off' if strict is False else 'not set'})")
        if strict is not True:
            out["ts_not_strict"].append(a.finding(category="quality", claim=f"{m['path']} does not enable compilerOptions.strict" + (" (strict is set to false)." if strict is False else "."), confidence="observed", evidence_ids=[m["evidence"]], limitations=["An extended base configuration may enable it; 'extends' targets were not followed."] if m["data"].get("extends") else []))
    if tools:
        text = "; ".join(f"{name}: {_listed(sorted(set(where)), 3)}" for name, where in sorted(tools.items()))
        out["tooling"].append(a.finding(category="quality", claim=f"Lint, format and type-check tooling is configured or declared: {text}.", confidence="observed", evidence_ids=sorted(tool_ids), limitations=["Configuration was detected by file name, manifest table or dependency; tools were not run and setup.cfg/tox.ini sections were not read."]))

    # --- test frameworks (inferred) --------------------------------------------
    tests: dict[str, list[str]] = {}
    test_ids: set[str] = set()
    for m in manifests:
        d = m["data"]
        for dep in d.get("dependencies", []):
            label = _TEST_DEPS.get(dep["name"].casefold())
            if label and not (label.startswith("package:test") and d.get("ecosystem") != "dart"):
                tests.setdefault(label, []).append(f"'{dep['name']}' is declared in {m['path']}")
                test_ids.add(m["evidence"])
        if "pytest" in [t.casefold() for t in d.get("tools", [])]:
            tests.setdefault("pytest", []).append(f"[tool.pytest] in {m['path']}")
            test_ids.add(m["evidence"])
        if "test" in d.get("script_names", []):
            tests.setdefault(f"the '{'deno task' if d.get('ecosystem') == 'deno' else 'npm'} test' script", []).append(f"script 'test' in {m['path']}")
            test_ids.add(m["evidence"])
        if d.get("ecosystem") == "cargo":
            tests.setdefault("cargo test (built into Cargo)", []).append(f"{m['path']} is a Cargo manifest")
            test_ids.add(m["evidence"])
    for key, label in _TEST_FILES.items():
        if key in hygiene:
            tests.setdefault(label, []).append(f"{_listed(hygiene[key]['paths'], 2)} present")
            test_ids.add(sid)
    if "go_test" in hygiene:
        tests.setdefault("go test", []).append(f"{hygiene['go_test']['count']} *_test.go file(s)")
        test_ids.add(sid)
    if tests:
        basis = "; ".join(f"{label}: {', '.join(sorted(set(src))[:3])}" for label, src in sorted(tests.items()))
        out["tests"].append(a.finding(category="quality", claim="Tests are probably run with: " + ", ".join(sorted(tests)) + ".", confidence="inferred", evidence_ids=sorted(test_ids), basis=basis, limitations=["Declared or configured frameworks may be unused; tests were not run."]))

    # --- task runners and entry points -------------------------------------------
    for m in _role(parsed, "tasks"):
        targets = m["data"].get("targets", [])
        if targets:
            out["tasks"].append(a.finding(category="architecture", claim=f"{m['path']} defines target(s): {_listed(targets, 15)}.", confidence="observed", evidence_ids=[m["evidence"]], limitations=["Only target names were recorded; commands were not read or run."]))
    for m in manifests:
        d = m["data"]
        commands = d.get("entry_points", []) or d.get("bin_names", [])
        if commands:
            out["entry_points"].append(a.finding(category="architecture", claim=f"{m['path']} declares command-line entry point(s): {_listed(commands, 15)}.", confidence="observed", evidence_ids=[m["evidence"]], limitations=["Only command names were recorded; the referenced modules were not read."]))
        if d.get("entry_fields"):
            out["entry_points"].append(a.finding(category="architecture", claim=f"{m['path']} declares package entry field(s): {', '.join(d['entry_fields'])}.", confidence="observed", evidence_ids=[m["evidence"]], limitations=["Field names only; the paths they point to were not recorded."]))
    mono: list[tuple[str, str]] = []
    for m in manifests:
        d = m["data"]
        if d.get("workspace_patterns"):
            mono.append((m["evidence"], f"{m['path']} declares workspaces {_listed(d['workspace_patterns'], 5)}"))
        elif d.get("workspaces") or d.get("workspace"):
            mono.append((m["evidence"], f"{m['path']} declares a workspace"))
        if d.get("module_count"):
            mono.append((m["evidence"], f"{m['path']} lists {d['module_count']} Maven module(s)"))
    if mono:
        out["monorepo"].append(a.finding(category="architecture", claim="The repository is likely a multi-package workspace (monorepo).", confidence="inferred", evidence_ids=sorted({e for e, _ in mono}), basis="; ".join(b for _, b in mono)))

    # --- language mix ------------------------------------------------------
    if repo.languages:
        langs = ", ".join(f"{k} ({v})" for k, v in list(repo.languages.items())[:10])
        out["languages"].append(a.finding(category="architecture", claim=f"Files by language (by extension): {langs}.", confidence="observed", evidence_ids=[sid], limitations=["Counted by file extension only; lines were not counted and generated files outside skipped folders are included."]))
    return out


_ACTION_PIN_TEXT = {
    "sha": "pinned to a full commit SHA", "ref": "pinned to a tag or branch", "local": "local", "expression": "set by an expression",
    "unpinned": "without a ref", "docker-digest": "Docker image(s) pinned by digest", "docker-tag": "Docker image(s) by tag",
    "docker-unpinned": "unpinned Docker image(s)",
}


def _repo_extended_suggestions(a: Analysis, f: dict[str, list[str]]) -> None:
    if f["unpinned_images"]:
        a.suggest("Pin container base images", "Give every base and service image an explicit version tag and, for reproducible builds, a digest (image:tag@sha256:…); let a dependency-update tool propose new pins.", f["unpinned_images"])
    if f["root_containers"]:
        a.suggest("Run containers as a non-root user", "Create an unprivileged user in the final image stage and switch to it with USER; avoid privileged mode and grant only the specific capabilities a service needs.", f["root_containers"])
    if f["mutable_actions"]:
        a.suggest("Pin CI actions to commit SHAs", "Reference third-party actions by full commit SHA (keep the tag in a comment) and let Dependabot or Renovate update the pins.", f["mutable_actions"])
    if f["permissions"]:
        a.suggest("Declare least-privilege workflow permissions", "Add a top-level 'permissions:' block (for example 'contents: read') to each workflow and grant write scopes only to the jobs that need them.", f["permissions"])
    if f["prt"]:
        a.suggest("Review pull_request_target workflows", "Make sure workflows triggered by pull_request_target never check out or run pull-request code with secrets available; use pull_request for untrusted code.", f["prt"])
    if f["security_policy"]:
        a.suggest("Add a security policy", "Add SECURITY.md describing supported versions and how to report a vulnerability privately.", f["security_policy"])
    if f["hygiene_missing"]:
        a.suggest("Add contributor and maintenance files", "Add the missing files listed in the finding (for example .gitignore, CONTRIBUTING, a changelog, CODEOWNERS, and Dependabot or Renovate configuration) as they fit the project.", f["hygiene_missing"])
    if f["ts_not_strict"]:
        a.suggest("Enable strict type checking", "Turn on compilerOptions.strict in tsconfig.json, fixing or suppressing the resulting errors incrementally.", f["ts_not_strict"])
