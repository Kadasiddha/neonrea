"""Read-only observer for an owned local fixture (a folder of static files).

It records DOM structure, navigation and resource *metadata* (size, hash, mtime).
It never copies script, style or image contents into the evidence, never
follows links outside the authorized root, and never records form values.
"""

from __future__ import annotations

import hashlib
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from urllib.parse import urldefrag, urljoin, urlparse

from .evidence import EvidenceStore
from .scope import AuthorizationError, Scope

SOURCE = "neonrea.observe_fixture"
LANDMARK_TAGS = {"header", "nav", "main", "footer", "aside", "section", "article", "dialog"}
META_KEEP = {"description", "generator", "viewport", "robots", "access", "color-scheme"}
SENSITIVE_INPUT_TYPES = {"password", "hidden"}
TEXT_LIMIT = 80
# Text inside these elements is not visible page text and is never captured.
SKIP_TEXT_TAGS = {"style", "textarea", "template", "noscript", "svg"}
KNOWN_ROLES = {
    "alert", "alertdialog", "application", "article", "banner", "button", "checkbox", "complementary",
    "contentinfo", "dialog", "document", "feed", "figure", "form", "grid", "group", "heading", "img",
    "link", "list", "listbox", "listitem", "main", "marquee", "menu", "menubar", "menuitem", "navigation",
    "none", "note", "option", "presentation", "progressbar", "radio", "radiogroup", "region", "row",
    "search", "searchbox", "separator", "slider", "spinbutton", "status", "switch", "tab", "table",
    "tablist", "tabpanel", "textbox", "timer", "toolbar", "tooltip", "tree", "treeitem",
}


def sanitize_url(raw: str) -> str:
    """Reduce a URL to what is safe to store: no userinfo, query, fragment or inline payload.

    Returns "#" for fragment/same-page links, "<scheme>:" for data/javascript/mailto/tel/other
    schemes, "invalid:" for unparseable values, "https://host[:port]/path" for external URLs
    and a bare path for relative ones.
    """
    raw = (raw or "").strip()
    if not raw or raw.startswith(("#", "?")):
        return "#"
    try:
        parsed = urlparse(raw if not raw.startswith("//") else "https:" + raw)
        port = parsed.port
    except ValueError:
        return "invalid:"
    scheme = parsed.scheme.lower()
    if scheme in {"http", "https"}:
        host = (parsed.hostname or "").lower()
        if not host:
            return "invalid:"
        return f"{scheme}://{host}{f':{port}' if port else ''}{parsed.path}"
    if scheme:
        return f"{scheme}:" if scheme.isalnum() else "invalid:"
    return parsed.path or "#"


def _clip(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= TEXT_LIMIT else text[: TEXT_LIMIT - 1] + "…"


@dataclass
class PageModel:
    title: str = ""
    lang: str | None = None
    meta: dict[str, str] = field(default_factory=dict)
    links: list[dict] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)
    scripts: list[dict] = field(default_factory=list)
    stylesheets: list[str] = field(default_factory=list)
    images: list[dict] = field(default_factory=list)
    landmarks: dict[str, int] = field(default_factory=dict)
    roles: dict[str, int] = field(default_factory=dict)
    headings: list[dict] = field(default_factory=list)
    buttons: list[str] = field(default_factory=list)
    empty_containers: list[str] = field(default_factory=list)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.page = PageModel()
        self._text_target: tuple[str, list[str]] | None = None
        self._link: dict | None = None
        self._form: dict | None = None
        self._script: dict | None = None
        self._container_stack: list[tuple[str, str | None, bool]] = []
        self._skip_depth = 0

    # --- helpers -------------------------------------------------------
    def _mark_parent_nonempty(self) -> None:
        if self._container_stack:
            tag, cid, _ = self._container_stack[-1]
            self._container_stack[-1] = (tag, cid, True)

    # --- parser callbacks ----------------------------------------------
    def handle_starttag(self, tag: str, attrs_list) -> None:
        attrs = {k: (v or "") for k, v in attrs_list}
        self._mark_parent_nonempty()
        if tag in SKIP_TEXT_TAGS:
            self._skip_depth += 1
        if tag == "div":
            self._container_stack.append((tag, attrs.get("id"), False))
        if tag == "html":
            self.page.lang = attrs.get("lang") or None
        elif tag == "title":
            self._text_target = ("title", [])
        elif tag == "meta":
            key = (attrs.get("name") or attrs.get("property") or "").lower()
            if key in META_KEEP:
                self.page.meta[key] = _clip(attrs.get("content", ""))
        elif tag == "a" and "href" in attrs:
            self._link = {"href": sanitize_url(attrs["href"]), "text": []}
        elif tag == "form":
            self._form = {
                "action": sanitize_url(attrs["action"]) if attrs.get("action") else "",
                "method": (attrs.get("method") or "get").lower(),
                "fields": [],
            }
        elif tag in {"input", "select", "textarea"} and self._form is not None:
            ftype = (attrs.get("type") or tag).lower()
            self._form["fields"].append(
                {
                    "tag": tag,
                    "type": ftype,
                    "name": attrs.get("name", ""),
                    "required": "required" in attrs,
                    "has_label_hint": bool(attrs.get("aria-label") or attrs.get("placeholder") or attrs.get("id")),
                    # Values are never recorded; only whether one was preset.
                    "value_preset": bool(attrs.get("value")),
                    "sensitive": ftype in SENSITIVE_INPUT_TYPES,
                }
            )
        elif tag == "script":
            self._script = {
                "src": sanitize_url(attrs["src"]) if attrs.get("src") else None,
                "type": attrs.get("type", "text/javascript"),
                "module": attrs.get("type") == "module",
                "defer": "defer" in attrs,
                "async": "async" in attrs,
                "inline_bytes": 0,
                "_hash": hashlib.sha256(),
            }
        elif tag == "link" and "stylesheet" in attrs.get("rel", "").lower().split():
            self.page.stylesheets.append(sanitize_url(attrs.get("href", "")))
        elif tag == "img":
            self.page.images.append({"src": sanitize_url(attrs["src"]) if attrs.get("src") else "", "has_alt": "alt" in attrs})
        elif tag == "button":
            self._text_target = ("button", [])
        elif tag in {"h1", "h2", "h3"}:
            self._text_target = (tag, [])

        if tag in LANDMARK_TAGS:
            self.page.landmarks[tag] = self.page.landmarks.get(tag, 0) + 1
        if attrs.get("role"):
            role = attrs["role"].strip().lower()
            role = role if role in KNOWN_ROLES else "(other)"
            self.page.roles[role] = self.page.roles.get(role, 0) + 1

    def handle_startendtag(self, tag, attrs) -> None:
        self.handle_starttag(tag, attrs)
        if tag == "div" or tag in SKIP_TEXT_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag in SKIP_TEXT_TAGS and self._skip_depth:
            self._skip_depth -= 1
        if tag == "div" and self._container_stack:
            _, cid, nonempty = self._container_stack.pop()
            if cid and not nonempty:
                self.page.empty_containers.append(cid)
        if self._text_target and tag == self._text_target[0]:
            kind, parts = self._text_target
            text = _clip("".join(parts))
            if kind == "title":
                self.page.title = text
            elif kind == "button":
                self.page.buttons.append(text)
            else:
                self.page.headings.append({"level": kind, "text": text})
            self._text_target = None
        elif tag == "a" and self._link is not None:
            self.page.links.append({"href": self._link["href"], "text": _clip("".join(self._link["text"]))})
            self._link = None
        elif tag == "form" and self._form is not None:
            self.page.forms.append(self._form)
            self._form = None
        elif tag == "script" and self._script is not None:
            script = self._script
            digest = script.pop("_hash").hexdigest()
            if not script["src"]:
                script["inline_sha256"] = digest if script["inline_bytes"] else None
            self.page.scripts.append(script)
            self._script = None

    def handle_data(self, data: str) -> None:
        if self._script is not None:
            # Inline code: size and hash only, never the content.
            raw = data.encode("utf-8")
            self._script["inline_bytes"] += len(raw)
            self._script["_hash"].update(raw)
            return
        if data.strip():
            self._mark_parent_nonempty()
        if self._skip_depth:
            return
        if self._text_target:
            self._text_target[1].append(data)
        if self._link is not None:
            self._link["text"].append(data)


def parse_html(html: str) -> PageModel:
    parser = _PageParser()
    parser.feed(html)
    parser.close()
    return parser.page


def page_data(model: PageModel) -> dict:
    """The evidence payload for a parsed page (shared by all observers)."""
    return {
        "title": model.title,
        "lang": model.lang,
        "meta": model.meta,
        "landmarks": model.landmarks,
        "roles": model.roles,
        "headings": model.headings,
        "buttons": model.buttons,
        "forms": model.forms,
        "scripts": model.scripts,
        "stylesheets": model.stylesheets,
        "images": model.images,
        "empty_containers": model.empty_containers,
        "link_count": len(model.links),
    }


def page_summary(model: PageModel, label: str) -> str:
    return (
        f"Page '{model.title or label}' parsed: {len(model.links)} links, {len(model.forms)} forms, "
        f"{len(model.scripts)} scripts, landmarks {sorted(model.landmarks)}"
    )


def _mtime(path: Path) -> datetime:
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)


def _classify_url(href: str) -> str:
    """Classify a value produced by sanitize_url."""
    if not href or href == "#":
        return "fragment"
    if href.startswith(("http://", "https://")):
        return "external"
    if href.endswith(":") and "/" not in href:
        return href[:-1] if href[:-1] in {"mailto", "tel", "javascript", "data", "invalid"} else "other_scheme"
    return "internal"


def _origin(url: str) -> str:
    """Origin of a sanitized external URL (no userinfo by construction)."""
    scheme, rest = url.split("://", 1)
    return f"{scheme}://{rest.split('/', 1)[0]}"


def _resolve(base_page: str, href: str) -> str:
    joined = urljoin("/" + base_page, urldefrag(href)[0])
    path = urlparse(joined).path.lstrip("/")
    if not path or path.endswith("/"):
        path += "index.html"
    return PurePosixPath(path).as_posix()


@dataclass
class SiteModel:
    pages: dict[str, dict] = field(default_factory=dict)  # path -> {"evidence": id, "model": PageModel}
    edges: list[tuple[str, str]] = field(default_factory=list)
    broken_links: list[tuple[str, str, str]] = field(default_factory=list)  # (from, to, evidence id)
    external_origins: dict[str, str] = field(default_factory=dict)  # origin -> evidence id
    resources: dict[str, dict] = field(default_factory=dict)  # path -> {"evidence": id, ...}
    nav_evidence: str | None = None
    truncated: bool = False
    kind: str = "local_fixture"
    # HTTP observation (R2): url -> {"evidence", "status", "headers", "https"}
    http: dict[str, dict] = field(default_factory=dict)
    robots_evidence: str | None = None
    not_fetched: list[str] = field(default_factory=list)  # in-scope URLs left unfetched (budget)
    # Browser observation (R2, optional)
    browser: dict[str, dict] = field(default_factory=dict)  # url -> {"evidence", "rendered_containers", ...}
    browser_requests_evidence: str | None = None
    browser_network: dict | None = None  # resource inventory / API surface summary (observe_browser)
    executor_evidence: list[str] = field(default_factory=list)
    robots: object | None = None  # robots policy from HTTP observation (has .allows(url) and .mode)
    repo: object | None = None  # RepoModel for "local_repo" targets (see observe_repo)


def observe_fixture(scope: Scope, store: EvidenceStore, entry: str = "index.html") -> SiteModel:
    if not scope.permits("dom"):
        raise AuthorizationError("authorization does not include DOM observation, which every run needs")
    follow_links = scope.permits("navigation")
    site = SiteModel()
    queue: deque[str] = deque([entry])
    seen: set[str] = set()
    pending_resources: dict[str, str] = {}  # path -> kind

    while queue:
        path = queue.popleft()
        if path in seen:
            continue
        seen.add(path)
        decision = scope.check(path)
        if not decision.allowed:
            store.deny(path, decision.reason)
            continue
        path = decision.path  # canonical: symlink aliases collapse to one page
        if path in site.pages:
            continue
        if len(site.pages) >= scope.max_pages:
            site.truncated = True
            store.deny(path, f"page limit {scope.max_pages} reached")
            continue
        file = scope.root / path
        if not file.is_file():
            continue  # recorded as a broken link by the referring page
        html = file.read_text(encoding="utf-8", errors="replace")
        model = parse_html(html)
        if model.meta.get("access", "").lower() == "restricted":
            store.deny(path, "page declares restricted access; content not recorded")
            continue

        page_ref = f"fixture:{path}"
        eid = store.add(
            target=path,
            observation_type="dom",
            summary=page_summary(model, path),
            reference=page_ref,
            data=page_data(model),
            source=SOURCE,
            source_timestamp=_mtime(file),
            limitations=[
                "Static HTML only; JavaScript was not executed, so runtime-rendered content is not observed.",
            ],
        )
        site.pages[path] = {"evidence": eid, "model": model}

        for link in model.links if follow_links else []:
            kind = _classify_url(link["href"])
            if kind == "internal":
                target = _resolve(path, link["href"])
                site.edges.append((path, target))
                link_decision = scope.check(target)
                if link_decision.allowed and not (scope.root / link_decision.path).is_file():
                    bid = store.add(
                        target=target,
                        observation_type="navigation",
                        summary=f"Link from {path} to {target} points to a missing file",
                        reference=page_ref,
                        data={"from": path, "href": link["href"]},
                        source=SOURCE,
                    )
                    site.broken_links.append((path, target, bid))
                elif target not in seen:
                    queue.append(target)
            elif kind == "external":
                origin = _origin(link["href"])
                if origin not in site.external_origins:
                    site.external_origins[origin] = store.add(
                        target=origin,
                        observation_type="navigation",
                        summary=f"External link to {origin} found on {path}; not followed (outside authorized scope)",
                        reference=page_ref,
                        data={"from": path},
                        source=SOURCE,
                        limitations=["External origins are never fetched."],
                    )

        for script in model.scripts:
            if script["src"]:
                pending_resources.setdefault(_resource_key(path, script["src"]), "script")
        for href in model.stylesheets:
            pending_resources.setdefault(_resource_key(path, href), "stylesheet")
        for img in model.images:
            if img["src"]:
                pending_resources.setdefault(_resource_key(path, img["src"]), "image")

    if scope.permits("resource_metadata"):
        _observe_resources(scope, store, site, pending_resources)

    if follow_links:
        site.nav_evidence = store.add(
            target=entry,
            observation_type="navigation",
            summary=f"Navigation graph from {entry}: {len(site.pages)} pages, {len(set(site.edges))} internal links, "
            f"{len(site.broken_links)} broken, {len(site.external_origins)} external origins",
            reference=f"fixture:{entry}",
            data={
                "pages": sorted(site.pages),
                "edges": sorted({f"{a} -> {b}" for a, b in site.edges}),
                "truncated": site.truncated,
            },
            source=SOURCE,
            limitations=["Only links present in static HTML are followed; script-driven routes are not observed."],
        )
    return site


def _resource_key(page: str, ref: str) -> str:
    kind = _classify_url(ref)
    if kind == "external":
        return ref  # already sanitized: scheme, host, port and path only
    if kind == "internal":
        return _resolve(page, ref)
    return f"{kind}:"


def _observe_resources(scope: Scope, store: EvidenceStore, site: SiteModel, resources: dict[str, str]) -> None:
    for ref, kind in sorted(resources.items()):
        if ref.startswith(("http://", "https://")):
            site.resources[ref] = {
                "kind": kind,
                "external": True,
                "evidence": store.add(
                    target=ref,
                    observation_type="resource_metadata",
                    summary=f"External {kind} referenced: {ref} (not fetched)",
                    reference=ref,
                    data={"kind": kind, "external": True},
                    source=SOURCE,
                    limitations=["External resources are not fetched; size, version and license are unknown."],
                ),
            }
            continue
        if ref.endswith(":"):
            continue  # data:/other schemes: nothing to observe
        decision = scope.check(ref)
        if not decision.allowed:
            store.deny(ref, decision.reason)
            continue
        file = scope.root / decision.path
        if not file.is_file():
            site.resources[ref] = {
                "kind": kind,
                "external": False,
                "missing": True,
                "evidence": store.add(
                    target=ref,
                    observation_type="resource_metadata",
                    summary=f"Referenced {kind} {ref} is missing",
                    reference=f"fixture:{ref}",
                    data={"kind": kind, "missing": True},
                    source=SOURCE,
                ),
            }
            continue
        raw = file.read_bytes()
        site.resources[ref] = {
            "kind": kind,
            "external": False,
            "bytes": len(raw),
            "evidence": store.add(
                target=ref,
                observation_type="resource_metadata",
                summary=f"Local {kind} {ref}: {len(raw)} bytes",
                reference=f"fixture:{ref}",
                data={
                    "kind": kind,
                    "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "extension": file.suffix,
                },
                source=SOURCE,
                source_timestamp=_mtime(file),
                limitations=["Metadata only; file contents are not copied into the report."],
            ),
        }
