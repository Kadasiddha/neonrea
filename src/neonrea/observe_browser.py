"""Optional, authorized browser observation with Playwright (R2).

Playwright is imported lazily; the core package never requires it. Safety:
* fresh isolated context (no profile, no stored state), service workers blocked, downloads off;
* every browser request passes the same scope check as HTTP observation; requests to other
  origins, non-GET requests and requests beyond `browser_max_requests` are aborted;
* only metadata of requests is recorded (type, path, status); response bodies, scripts and
  storage are never saved;
* no clicks, typing or form submission: pages are loaded and read, nothing else.
"""

from __future__ import annotations

import os
from collections import Counter
from urllib.parse import urlparse

from .evidence import EvidenceStore
from .http_client import USER_AGENT
from .observe_fixture import SiteModel, page_data, page_summary, parse_html, sanitize_url
from .scope import HASH_ROUTE, AuthorizationError, UrlScope

SOURCE = "neonrea.observe_browser"
SAFE_PASSTHROUGH = ("data:", "blob:")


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

    def route_handler(route):
        nonlocal allowed_count
        request = route.request
        url = request.url
        if url.startswith(SAFE_PASSTHROUGH):
            route.continue_()
            return
        decision = scope.check(url.split("#", 1)[0])
        if request.method not in {"GET", "HEAD"}:
            blocked[f"method {request.method}"] += 1
            route.abort()
        elif not decision.allowed:
            try:
                parsed = urlparse(url)
                blocked[f"{parsed.scheme}://{parsed.hostname}"] += 1
            except ValueError:
                blocked["invalid URL"] += 1
            route.abort()
        elif allowed_count >= scope.browser_max_requests:
            blocked["over request budget"] += 1
            route.abort()
        elif request.resource_type == "document" and robots is not None and not robots.allows(decision.path):
            blocked["disallowed by robots.txt"] += 1
            route.abort()
        else:
            # Fetch it ourselves without following redirects, so every hop is scope-checked
            # and counted (Playwright does not route redirect hops through this handler).
            current = url
            for _hop in range(scope.max_redirects + 1):
                allowed_count += 1
                by_type[request.resource_type] += 1
                if len(sample) < 50:
                    sample.append(f"{request.resource_type} {urlparse(scope.check(current).path or '').path}")
                try:
                    response = route.fetch(url=current, max_redirects=0, timeout=scope.timeout_s * 1000)
                except PlaywrightError:
                    route.abort()
                    return
                location = response.headers.get("location")
                if not (300 <= response.status < 400 and location):
                    route.fulfill(response=response)
                    return
                nxt = scope.check(location, base=current)
                if not nxt.allowed or allowed_count >= scope.browser_max_requests:
                    blocked["redirect outside scope or budget"] += 1
                    route.abort()
                    return
                if request.resource_type == "document" and robots is not None and not robots.allows(nxt.path):
                    blocked["disallowed by robots.txt"] += 1
                    route.abort()
                    return
                current = nxt.path
            blocked["redirect limit"] += 1
            route.abort()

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
                context.route_web_socket("**/*", lambda ws: (blocked.update(["websocket"]), ws.close()))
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
    return site
