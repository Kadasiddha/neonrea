"""Optional, authorized browser observation with Playwright (R2, R3 resource inventory).

Playwright is imported lazily; the core package never requires it. Safety:
* fresh isolated context (no profile, no stored state), service workers blocked, downloads off;
* every browser request passes the same scope check as HTTP observation; requests to other
  origins, non-GET requests and requests beyond `browser_max_requests` are aborted;
* only metadata of requests is recorded (type, method, path, status, content type, size, and a
  SHA-256 of script/style bodies already in memory); bodies, request headers, cookies and
  storage are never saved; other origins are recorded as scheme://host[:port] only;
* no clicks, typing or form submission: pages are loaded and read, nothing else.

The inventory helpers (`ResourceInventory`, `endpoint_template`, `library_hints`) are pure
Python and are importable without Playwright.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections import Counter
from urllib.parse import urljoin, urlparse

from .evidence import EvidenceStore
from .http_client import USER_AGENT
from .observe_fixture import SiteModel, page_data, page_summary, parse_html, sanitize_url
from .scope import HASH_ROUTE, AuthorizationError, UrlScope, origin_string

SOURCE = "neonrea.observe_browser"
SAFE_PASSTHROUGH = ("data:", "blob:")
API_TYPES = {"fetch", "xhr", "eventsource", "websocket"}
HASHED_TYPES = {"script", "stylesheet"}
MAX_PATH = 200
MAX_ENDPOINTS = 200

# --- pure helpers (no Playwright) --------------------------------------------

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX_ID = re.compile(r"^(?=.*\d)[0-9a-f]{8,}$", re.I)
_TOKEN = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_-]{20,}$")
_MEDIA = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,40}/[a-z0-9][a-z0-9.+-]{0,80}$")


def endpoint_template(path: str) -> str:
    """Generalize a URL path: numeric, UUID, hex-ID and long opaque token segments become {id}."""
    segments = []
    for seg in (path or "/").split("/"):
        if seg.isdigit() or _UUID.match(seg) or _HEX_ID.match(seg) or _TOKEN.match(seg):
            seg = "{id}"
        segments.append(seg)
    return ("/".join(segments) or "/")[:MAX_PATH]


_NAME = r"(@?[a-z0-9][a-z0-9._-]{0,40}(?:/[a-z0-9][a-z0-9._-]{0,40})?)"
_VERSION = r"v?(\d{1,4}\.\d{1,4}(?:\.\d{1,6})?(?:-(?:alpha|beta|rc|next|canary|pre)(?:\.?\d+)*)?)"
_CDN_AT = re.compile(r"/(?:npm/)?" + _NAME + "@" + _VERSION + r"(?=/|$)", re.I)
_CDNJS = re.compile(r"/ajax/libs/([a-z0-9][a-z0-9._-]{0,40})/" + _VERSION + r"(?=/)", re.I)
_FILE = re.compile(
    r"^([a-z][a-z0-9_]*(?:[.-][a-z][a-z0-9_]*)*?)[-.@_]" + _VERSION
    + r"((?:\.(?:min|slim|prod|production|development|umd|esm|bundle|global|runtime))*)\.m?js$",
    re.I,
)
_GENERIC = {"app", "bundle", "chunk", "index", "main", "runtime", "vendor", "vendors", "polyfills", "script", "scripts"}


def library_hints(path: str) -> list[tuple[str, str]]:
    """(library, version) pairs inferred from a script URL path. File names only, never contents."""
    found: list[tuple[str, str]] = []
    for pattern in (_CDN_AT, _CDNJS):
        m = pattern.search(path or "")
        if m:
            found.append((m.group(1).lower(), m.group(2)))
    if not found:
        m = _FILE.match((path or "").rsplit("/", 1)[-1])
        if m and m.group(1).lower() not in _GENERIC:
            found.append((m.group(1).lower(), m.group(2)))
    return found


def media_type(value: str | None) -> str | None:
    """Lower-case media type without parameters; anything unusual becomes 'other'."""
    if not value:
        return None
    mt = value.split(";", 1)[0].strip().lower()
    return mt if _MEDIA.match(mt) else "other"


def classify_url(url: str, origin: str) -> tuple[str, str, str]:
    """Return (relation, display, path). relation is same-origin | cross-origin | invalid.
    display is the sanitized path for same-origin URLs and scheme://host[:port] otherwise;
    path is the raw URL path (never stored; used for templating and file-name hints)."""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return "invalid", "invalid:", ""
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not scheme or not host:
        return "invalid", sanitize_url(url) if scheme else "invalid:", ""
    as_http = {"ws": "http", "wss": "https"}.get(scheme, scheme)
    if as_http in {"http", "https"} and origin_string(as_http, host, port) == origin:
        path = parsed.path or "/"
        return "same-origin", path[:MAX_PATH], path
    if scheme in {"ws", "wss"}:
        host_origin = origin_string("https" if scheme == "wss" else "http", host, port).split("://", 1)[1]
        return "cross-origin", f"{scheme}://{host_origin}", parsed.path or "/"
    return "cross-origin", origin_string(scheme, host, port), parsed.path or "/"


def _status_class(status: int | None, allowed: bool) -> str:
    if not allowed:
        return "blocked"
    if status is None:
        return "failed"
    return f"{status // 100}xx"


class ResourceInventory:
    """Metadata of every request the rendered pages made. Aggregates cover all requests;
    the listed entries stop at `max_entries`, followed by one summary entry."""

    def __init__(self, origin: str, max_entries: int):
        self.origin = origin
        self.max_entries = max_entries
        self.entries: list[dict] = []
        self.total = 0
        self.by_type: dict[str, dict] = {}
        self.cross_origin_hosts: Counter[str] = Counter()
        self.blocked: Counter[str] = Counter()
        self.endpoints: dict[tuple[str, str], dict] = {}
        self.endpoints_omitted = 0
        self.hints: dict[tuple[str, str], dict] = {}

    def record(self, *, url: str, resource_type: str, method: str, allowed: bool, reason: str = "",
               status: int | None = None, content_type: str | None = None, size: int | None = None,
               size_basis: str | None = None, sha256: str | None = None) -> None:
        self.total += 1
        relation, display, raw_path = classify_url(url, self.origin)
        method = method.upper() if re.fullmatch(r"[A-Za-z]{1,10}", method or "") else "OTHER"
        rtype = resource_type if re.fullmatch(r"[a-z]{1,20}", resource_type or "") else "other"
        ctype = media_type(content_type) if allowed else None
        stats = self.by_type.setdefault(rtype, {"count": 0, "blocked": 0, "measured": 0, "bytes": 0})
        stats["count"] += 1
        if allowed and size is not None:
            stats["measured"] += 1
            stats["bytes"] += size
        if not allowed:
            stats["blocked"] += 1
            self.blocked[reason or "blocked"] += 1
        if relation == "cross-origin":
            self.cross_origin_hosts[display] += 1
        if rtype in API_TYPES:
            self._endpoint(method, relation, display, raw_path, status, allowed, ctype)
        if rtype == "script" and relation != "invalid":
            for name, version in library_hints(raw_path):
                hint = self.hints.setdefault((name, version), {
                    "library": name, "version": version, "confidence": "inferred", "basis": "file name",
                    "loaded_from": "same-origin" if relation == "same-origin" else display, "requests": 0,
                    "blocked": not allowed,
                })
                hint["requests"] += 1
                hint["blocked"] = hint["blocked"] and not allowed
        if len(self.entries) >= self.max_entries:
            return
        entry = {
            "type": rtype,
            "method": method,
            "decision": "allowed" if allowed else "blocked",
            "origin": relation,
            "url": display,
            "status": status if allowed else None,
            "content_type": ctype,
            "bytes": size if allowed else None,
        }
        if not allowed:
            entry["reason"] = reason or "blocked"
        if allowed and size is not None:
            entry["size_basis"] = size_basis or "body"
        if allowed and sha256 and rtype in HASHED_TYPES:
            entry["sha256"] = sha256
        self.entries.append(entry)

    def _endpoint(self, method, relation, display, raw_path, status, allowed, ctype) -> None:
        endpoint = endpoint_template(raw_path) if relation == "same-origin" else display
        key = (method, endpoint)
        item = self.endpoints.get(key)
        if item is None:
            if len(self.endpoints) >= MAX_ENDPOINTS:
                self.endpoints_omitted += 1
                return
            item = self.endpoints[key] = {
                "method": method, "endpoint": endpoint, "origin": relation, "count": 0,
                "status_classes": {}, "content_types": {},
            }
        item["count"] += 1
        cls = _status_class(status, allowed)
        item["status_classes"][cls] = item["status_classes"].get(cls, 0) + 1
        if ctype:
            item["content_types"][ctype] = item["content_types"].get(ctype, 0) + 1

    def listed(self) -> list[dict]:
        rest = self.total - len(self.entries)
        return self.entries + ([{"summary": f"{rest} more not listed", "omitted": rest}] if rest > 0 else [])

    def inventory_data(self) -> dict:
        return {
            "resources": self.listed(),
            "total_requests": self.total,
            "listed": len(self.entries),
            "resource_budget": self.max_entries,
            "by_type": {k: dict(v) for k, v in sorted(self.by_type.items())},
            "cross_origin_hosts": dict(sorted(self.cross_origin_hosts.items())),
            "blocked_by_reason": dict(sorted(self.blocked.items())),
            "sizes_measured": any(v["measured"] for v in self.by_type.values()),
            "library_hints": sorted(self.hints.values(), key=lambda h: (h["library"], h["version"])),
        }

    def surface_data(self) -> dict:
        items = sorted(self.endpoints.values(), key=lambda e: (e["endpoint"], e["method"]))
        return {
            "endpoints": items,
            "endpoints_omitted": self.endpoints_omitted,
            "templating": "numeric, UUID, hex-ID and long opaque token path segments replaced by {id}; "
            "other origins shown as scheme://host[:port] only",
        }


def _body_metrics(response, resource_type: str) -> tuple[int | None, str | None, str | None]:
    """(size, basis, sha256) of a fetched response. Bodies are measured in memory, never kept."""
    want_hash = resource_type in HASHED_TYPES
    if not want_hash:
        length = (response.headers.get("content-length") or "").strip()
        if length.isdigit():
            return int(length), "content-length", None
    try:
        body = response.body()
    except Exception:  # noqa: BLE001 - size stays unknown if Playwright cannot hand the body over
        return None, None, None
    digest = hashlib.sha256(body).hexdigest() if want_hash else None
    return len(body), "body", digest


class BrowserUnavailable(RuntimeError):
    """Playwright or its browser is not installed."""


def _load_playwright():
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # optional dependency
        raise BrowserUnavailable("browser observation needs the optional extra: pip install 'neonrea[browser]' and 'playwright install chromium'") from exc
    return sync_playwright, PlaywrightError


def observe_browser(scope: UrlScope, store: EvidenceStore, site: SiteModel, *, executable_path: str | None = None) -> SiteModel:
    if not scope.permits("browser_render"):
        raise AuthorizationError("authorization does not include 'browser_render'")
    sync_playwright, PlaywrightError = _load_playwright()
    executable_path = executable_path or os.environ.get("NEONREA_CHROMIUM") or None

    allowed_count = 0
    blocked: Counter[str] = Counter()
    by_type: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    sample: list[str] = []

    inventory = ResourceInventory(scope.origin, scope.browser_max_resources)

    def block(reason: str, url: str, rtype: str, method: str, counted: str | None = None) -> None:
        blocked[counted or reason] += 1
        inventory.record(url=url, resource_type=rtype, method=method, allowed=False, reason=reason)

    def route_handler(route):
        nonlocal allowed_count
        request = route.request
        url = request.url
        rtype, method = request.resource_type, request.method
        if url.startswith(SAFE_PASSTHROUGH):
            route.continue_()
            return
        decision = scope.check(url.split("#", 1)[0])
        if method not in {"GET", "HEAD"}:
            block(f"method {method}", url, rtype, method)
            route.abort()
        elif not decision.allowed:
            try:
                parsed = urlparse(url)
                key = f"{parsed.scheme}://{parsed.hostname}"
            except ValueError:
                key = "invalid URL"
            relation = classify_url(url, scope.origin)[0]
            block("origin not authorized" if relation != "same-origin" else decision.reason, url, rtype, method, counted=key)
            route.abort()
        elif allowed_count >= scope.browser_max_requests:
            block("over request budget", url, rtype, method)
            route.abort()
        elif rtype == "document" and robots is not None and not robots.allows(decision.path):
            block("disallowed by robots.txt", url, rtype, method)
            route.abort()
        else:
            # Fetch it ourselves without following redirects, so every hop is scope-checked
            # and counted (Playwright does not route redirect hops through this handler).
            current = url
            for _hop in range(scope.max_redirects + 1):
                allowed_count += 1
                by_type[rtype] += 1
                if len(sample) < 50:
                    sample.append(f"{rtype} {urlparse(scope.check(current).path or '').path}")
                try:
                    response = route.fetch(url=current, max_redirects=0, timeout=scope.timeout_s * 1000)
                except PlaywrightError:
                    inventory.record(url=current, resource_type=rtype, method=method, allowed=True, status=None)
                    route.abort()
                    return
                location = response.headers.get("location")
                redirect = 300 <= response.status < 400 and location
                size, basis, digest = _body_metrics(response, "redirect" if redirect else rtype)
                inventory.record(url=current, resource_type=rtype, method=method, allowed=True, status=response.status,
                                 content_type=response.headers.get("content-type"), size=size, size_basis=basis, sha256=digest)
                if not redirect:
                    route.fulfill(response=response)
                    return
                nxt = scope.check(location, base=current)
                if not nxt.allowed or allowed_count >= scope.browser_max_requests:
                    blocked["redirect outside scope or budget"] += 1
                    target = urljoin(current, location)
                    inventory.record(url=target, resource_type=rtype, method=method, allowed=False, reason="redirect outside scope or budget")
                    route.abort()
                    return
                if rtype == "document" and robots is not None and not robots.allows(nxt.path):
                    block("disallowed by robots.txt", nxt.path, rtype, method)
                    route.abort()
                    return
                current = nxt.path
            blocked["redirect limit"] += 1
            route.abort()

    def websocket_handler(ws):
        # A routed socket that is never connected to the server is blocked.
        block("websocket", ws.url, "websocket", "GET")
        ws.close()

    robots = getattr(site, "robots", None)
    if robots is not None and getattr(robots, "mode", "") == "disallow_all":
        raise AuthorizationError("robots.txt disallows all paths; browser observation refused")
    queue = [scope.entry] + [scope.entry.split("#", 1)[0] + r for r in scope.seed_routes]
    ws_blocked = False
    visited: list[str] = []
    with sync_playwright() as pw:
        launch = {"headless": True}
        if executable_path:
            launch["executable_path"] = executable_path
        try:
            browser = pw.chromium.launch(**launch)
        except PlaywrightError as exc:
            raise BrowserUnavailable(f"Chromium could not start: {str(exc).splitlines()[0]}") from exc
        try:
            context = browser.new_context(
                user_agent=USER_AGENT,
                service_workers="block",
                accept_downloads=False,
                ignore_https_errors=False,
            )
            context.route("**/*", route_handler)
            ws_blocked = False
            if hasattr(context, "route_web_socket"):
                # A routed socket that is never connected to the server is blocked.
                context.route_web_socket("**/*", websocket_handler)
                ws_blocked = True
            context.on("response", lambda r: statuses.update([str(r.status)]))
            while queue and len(visited) < scope.max_pages:
                url = queue.pop(0)
                if url in visited:
                    continue
                visited.append(url)
                page = context.new_page()
                try:
                    page.goto(url, wait_until="load", timeout=scope.timeout_s * 1000)
                    try:
                        page.wait_for_load_state("networkidle", timeout=scope.timeout_s * 1000)
                    except PlaywrightError:
                        pass  # long-polling pages never go idle; observe what loaded
                    final = page.url
                    if not scope.check(final.split("#", 1)[0]).allowed:
                        store.deny(sanitize_url(final), "browser ended up outside the authorized origin; nothing recorded")
                        continue
                    model = parse_html(page.content())
                    hrefs = page.eval_on_selector_all("a[href]", "els => els.map(e => e.getAttribute('href'))")
                except PlaywrightError as exc:
                    store.deny(url, f"browser load failed: {str(exc).splitlines()[0][:120]}")
                    continue
                finally:
                    page.close()

                routes = sorted({h for h in hrefs if isinstance(h, str) and HASH_ROUTE.match(h)})
                base = url.split("#", 1)[0]
                for r in routes:
                    candidate = base + r
                    if candidate not in visited and candidate not in queue:
                        queue.append(candidate)
                static = site.pages.get(urlparse(base).path or "/")
                rendered = []
                if static is not None:
                    rendered = sorted(set(static["model"].empty_containers) - set(model.empty_containers))
                ids = [
                    store.add(
                        target=url,
                        observation_type="dom",
                        summary="Rendered " + page_summary(model, url),
                        reference=url,
                        data=page_data(model) | {"rendered_by": "chromium (Playwright)", "hash_routes": routes},
                        source=SOURCE,
                        limitations=[
                            "DOM after load and network idle; content behind interaction (clicks, typing) was not observed.",
                            "Browser storage, cookies and response bodies were not read.",
                        ],
                    )
                ]
                if static is not None:
                    ids.append(static["evidence"])
                site.browser[url] = {
                    "evidence_ids": ids,
                    "rendered_containers": rendered,
                    "hash_routes": routes,
                    "links": len(model.links),
                    "buttons": len(model.buttons),
                    "seeded": url.split("#", 1)[-1] in {r.lstrip("#") for r in scope.seed_routes} and "#" in url,
                }
            site.truncated = site.truncated or bool(queue)
        finally:
            browser.close()

    site.browser_requests_evidence = store.add(
        target=scope.origin,
        observation_type="browser_render",
        summary=f"Browser made {allowed_count} in-scope request(s) for {len(visited)} page(s); "
        f"blocked {sum(blocked.values())} request(s)",
        reference=scope.origin,
        data={
            "allowed_requests": allowed_count,
            "by_resource_type": dict(by_type),
            "response_statuses": dict(statuses),
            "blocked": dict(blocked),
            "request_sample": sample,
            "pages_visited": visited,
            "unvisited_routes": queue,
            "request_budget": scope.browser_max_requests,
            "websockets_blocked": ws_blocked,
        },
        source=SOURCE,
        limitations=[
            "Only request metadata is kept; bundles and response bodies are not stored.",
            "WebSockets are blocked when Playwright supports route_web_socket; WebRTC is not controlled.",
        ],
    )
    record_network(store, site, scope, inventory)
    return site


def record_network(store: EvidenceStore, site: SiteModel, scope: UrlScope, inventory: ResourceInventory) -> None:
    """Store the resource inventory and API surface as evidence and summarize them on the site model."""
    inv = inventory.inventory_data()
    inventory_id = store.add(
        target=scope.origin,
        observation_type="browser_render",
        summary=f"Resource inventory: {inventory.total} browser request(s) of {len(inv['by_type'])} type(s); "
        f"{inv['listed']} listed (budget {inventory.max_entries})",
        reference=scope.origin,
        data={"view": "resource_inventory"} | inv,
        source=SOURCE,
        limitations=[
            "Metadata only: bodies, request headers and cookies were not stored; SHA-256 is computed for script and stylesheet bodies only.",
            "Sizes are bytes Playwright delivered (decompressed) or the Content-Length header; transfer size and caching are not reflected.",
            "Other origins are recorded as scheme://host[:port] only; their requests were blocked, never sent.",
            "Library versions are inferred from script file names, not from script contents.",
        ],
    )
    surface = inventory.surface_data()
    surface_id = store.add(
        target=scope.origin,
        observation_type="browser_render",
        summary=f"API/network surface: {len(surface['endpoints'])} endpoint template(s) from fetch/XHR/EventSource/WebSocket requests",
        reference=scope.origin,
        data={"view": "network_surface"} | surface,
        source=SOURCE,
        limitations=[
            "Only requests made while loading pages are included; calls triggered by clicks or typing were not observed.",
            "Request and response bodies, headers and cookies were not recorded; non-GET requests were blocked before sending.",
        ],
    )
    site.browser_network = {
        "inventory_evidence": inventory_id,
        "surface_evidence": surface_id,
        "total_requests": inventory.total,
        "by_type": inv["by_type"],
        "cross_origin_hosts": inv["cross_origin_hosts"],
        "blocked_by_reason": inv["blocked_by_reason"],
        "sizes_measured": inv["sizes_measured"],
        "library_hints": inv["library_hints"],
        "endpoints": surface["endpoints"],
        "endpoints_omitted": surface["endpoints_omitted"],
    }
