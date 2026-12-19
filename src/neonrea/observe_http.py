"""Read-only HTTP observer for an authorized origin (R2).

Order of checks for every request: scope (origin, path rules, deny rules) ->
robots.txt -> page and request budgets -> fetch. Redirect destinations are validated
like any other URL before they are requested. Only HTML documents are requested;
scripts, styles and images are recorded as references and never downloaded.
"""

from __future__ import annotations

import hashlib
from collections import deque
from pathlib import Path
from datetime import datetime
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlparse

from .evidence import EvidenceStore
from .http_client import USER_AGENT, Fetcher, Response
from .observe_fixture import SiteModel, _classify_url, _origin, page_data, page_summary, parse_html, sanitize_url
from .robots import RobotsRules, parse_robots
from .scope import AuthorizationError, UrlScope

SOURCE = "neonrea.observe_http"
ROBOTS_AGENT = "NeonREA"
ROBOTS_MAX_BYTES = 500_000
# Response headers recorded with (redacted, clipped) values. Others: name only.
HEADER_VALUES = {
    "content-type", "content-length", "content-language", "cache-control", "expires", "last-modified",
    "date", "age", "vary", "etag", "server", "x-powered-by", "via", "x-cache",
    "strict-transport-security", "content-security-policy", "content-security-policy-report-only",
    "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy",
    "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy",
}
SECURITY_HEADERS = (
    "strict-transport-security", "content-security-policy", "x-content-type-options",
    "x-frame-options", "referrer-policy", "permissions-policy",
)
NEVER_RECORD = {"set-cookie", "set-cookie2", "authorization", "proxy-authorization", "www-authenticate", "cookie"}
VALUE_LIMIT = 200
HTML_TYPES = {"text/html", "application/xhtml+xml"}
# Links to these are never requested: they are application assets, not documents.
ASSET_EXTENSIONS = (".js", ".mjs", ".cjs", ".css", ".map", ".wasm", ".json", ".png", ".jpg", ".jpeg", ".gif",
                    ".svg", ".webp", ".avif", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm",
                    ".mp3", ".pdf", ".zip", ".gz", ".tar", ".exe", ".dmg", ".apk")


def _clip(value: str) -> str:
    value = " ".join(value.split())
    return value if len(value) <= VALUE_LIMIT else value[: VALUE_LIMIT - 1] + "…"


def _cookie_flags(values: list[str]) -> list[dict]:
    """Cookie attributes only; cookie names and values are never recorded."""
    flags = []
    for v in values:
        attrs = {a.strip().split("=", 1)[0].lower() for a in v.split(";")[1:]}
        same_site = next((a.split("=", 1)[1].strip() for a in v.split(";")[1:] if a.strip().lower().startswith("samesite=")), None)
        flags.append({"secure": "secure" in attrs, "httponly": "httponly" in attrs, "samesite": same_site})
    return flags


def response_metadata(resp: Response) -> dict:
    headers = {}
    other = set()
    for name, value in resp.headers:
        key = name.lower()
        if key in NEVER_RECORD:
            continue
        if key == "location":
            headers[key] = sanitize_url(value)
        elif key in HEADER_VALUES:
            headers[key] = _clip(value)
        else:
            other.add(key)
    return {
        "request": {"method": "GET", "headers": {k: v for k, v in resp.request_headers.items()}, "cookies_sent": False},
        "status": resp.status,
        "headers": headers,
        "other_header_names": sorted(other),
        "cookies_set": _cookie_flags(resp.header_all("set-cookie")),
        "body_bytes": len(resp.body),
        "body_sha256": hashlib.sha256(resp.body).hexdigest() if resp.body else None,
        "truncated": resp.truncated,
        "elapsed_ms": round(resp.elapsed_ms, 1),
        "error": resp.error,
    }


def _source_time(resp: Response) -> datetime | None:
    for name in ("last-modified", "date"):
        value = resp.header(name)
        if value:
            try:
                return parsedate_to_datetime(value)
            except (TypeError, ValueError):
                continue
    return None


def _decode(resp: Response) -> str:
    ctype = resp.header("content-type") or ""
    charset = "utf-8"
    for part in ctype.split(";")[1:]:
        if part.strip().lower().startswith("charset="):
            charset = part.split("=", 1)[1].strip().strip('"') or "utf-8"
    try:
        return resp.body.decode(charset, errors="replace")
    except LookupError:
        return resp.body.decode("utf-8", errors="replace")


def _is_html(resp: Response) -> bool:
    ctype = (resp.header("content-type") or "").split(";")[0].strip().lower()
    return ctype in {"text/html", "application/xhtml+xml"}


class _Robots:
    def __init__(self, mode: str, parser: RobotsRules | None = None):
        self.mode = mode  # "parsed" | "allow_all" | "disallow_all" | "not_checked"
        self.parser = parser

    def allows(self, url: str) -> bool:
        if self.mode in {"allow_all", "not_checked"}:
            return True
        if self.mode == "disallow_all":
            return False
        return self.parser.allows(url)


def _check_robots(scope: UrlScope, store: EvidenceStore, fetcher: Fetcher, site: SiteModel) -> _Robots:
    if not scope.respect_robots:
        return _Robots("not_checked")
    url = scope.origin + "/robots.txt"
    resp = fetcher.get(url)
    status = resp.status
    # RFC 9309: 2xx -> parse; 4xx -> unavailable, may crawl; 5xx / network error -> assume complete disallow.
    # Redirects are not followed here, so 3xx is treated conservatively as disallow-all.
    if status is not None and 200 <= status < 300:
        parser = parse_robots(resp.body[:ROBOTS_MAX_BYTES].decode("utf-8", errors="replace"), ROBOTS_AGENT)
        robots = _Robots("parsed", parser)
    elif status is not None and 400 <= status < 500:
        robots = _Robots("allow_all")
    else:
        robots = _Robots("disallow_all")
    meta = response_metadata(resp)
    meta["robots_mode"] = robots.mode
    site.robots_evidence = store.add(
        target=url,
        observation_type="http_response",
        summary=f"robots.txt answered {status if status is not None else resp.error}; policy applied: {robots.mode}",
        reference=url,
        data=meta,
        source=SOURCE,
        source_timestamp=_source_time(resp),
        limitations=["robots.txt content is applied, not stored; only its size and hash are kept."],
    )
    return robots


def _path(url: str) -> str:
    return urlparse(url).path or "/"


def observe_url(scope: UrlScope, store: EvidenceStore, fetcher: Fetcher | None = None, ca_file: str | None = None) -> SiteModel:
    if not (scope.permits("http_response") and scope.permits("dom")):
        raise AuthorizationError("HTTP observation needs both 'http_response' and 'dom' in allowed_observations")
    fetcher = fetcher or Fetcher(
        max_requests=scope.max_requests,
        timeout_s=scope.timeout_s,
        max_bytes=scope.max_bytes,
        min_interval_s=scope.min_interval_s,
        ca_file=ca_file,
    )
    follow_links = scope.permits("navigation")
    site = SiteModel(kind=scope.kind)
    robots = _check_robots(scope, store, fetcher, site)
    site.robots = robots  # browser and external-executor observation must obey the same policy

    queue: deque[tuple[str, int, str | None]] = deque([(scope.entry, 0, None)])  # url, redirect depth, referrer path
    seen: set[str] = set()
    denied: set[str] = set()
    resources: dict[str, str] = {}

    def deny_once(target: str, reason: str) -> None:
        if target not in denied:
            denied.add(target)
            store.deny(target, reason)

    while queue:
        url, depth, referrer = queue.popleft()
        if url in seen:
            continue
        seen.add(url)
        if len(site.pages) >= scope.max_pages:
            site.not_fetched.append(url)
            site.truncated = True
            continue
        if not robots.allows(url):
            deny_once(url, "disallowed by robots.txt")
            continue
        if fetcher.remaining <= 0:
            site.not_fetched.append(url)
            site.truncated = True
            continue

        resp = fetcher.get(url, accept_types=HTML_TYPES)
        meta = response_metadata(resp)
        hid = store.add(
            target=url,
            observation_type="http_response",
            summary=f"GET {url} -> {resp.status if resp.status is not None else resp.error}; "
            f"{meta['headers'].get('content-type', 'no content-type')}; {len(resp.body)} bytes"
            + (" (truncated)" if resp.truncated else ""),
            reference=url,
            data=meta,
            source=SOURCE,
            source_timestamp=_source_time(resp),
            limitations=["Response body is not stored; only its size and SHA-256 are kept."],
        )
        site.http[url] = {"evidence": hid, "status": resp.status, "headers": meta["headers"], "https": url.startswith("https://"), "cookies": meta["cookies_set"]}
        status = resp.status
        if status is None:
            continue

        if 300 <= status < 400:
            location = resp.header("location")
            if not location:
                continue
            target = sanitize_url(urljoin(url, location))
            if depth >= scope.max_redirects:
                deny_once(target, f"redirect limit {scope.max_redirects} reached")
                continue
            decision = scope.check(location, base=url)
            if not decision.allowed:
                deny_once(target, f"redirect destination refused: {decision.reason}")
                continue
            queue.appendleft((decision.path, depth + 1, referrer))
            continue

        if status >= 400:
            if referrer is not None and status in {404, 410}:
                site.broken_links.append((referrer, _path(url), hid))
            continue
        if not _is_html(resp):
            continue

        model = parse_html(_decode(resp))
        if model.meta.get("access", "").lower() == "restricted":
            deny_once(url, "page declares restricted access; content not recorded")
            continue
        key = _path(url)
        limitations = ["Static HTML from the HTTP response; JavaScript was not executed."]
        if resp.truncated:
            limitations.append(f"Body truncated at {scope.max_bytes} bytes; later content not observed.")
        eid = store.add(
            target=url,
            observation_type="dom",
            summary=page_summary(model, key),
            reference=url,
            data=page_data(model) | {"http_evidence": hid},
            source=SOURCE,
            source_timestamp=_source_time(resp),
            limitations=limitations,
        )
        site.pages[key] = {"evidence": eid, "model": model, "url": url}

        if follow_links:
            for link in model.links:
                href = link["href"]
                kind = _classify_url(href)
                if kind not in {"internal", "external"}:
                    continue
                decision = scope.check(href, base=url)
                if decision.allowed and urlparse(decision.path).path.lower().endswith(ASSET_EXTENSIONS):
                    site.edges.append((key, _path(decision.path)))
                    continue  # an asset link: recorded as an edge, never requested
                if decision.allowed:
                    site.edges.append((key, _path(decision.path)))
                    if decision.path not in seen:
                        queue.append((decision.path, 0, key))
                elif kind == "external" and _origin(href) != scope.origin:
                    origin = _origin(href)
                    if origin not in site.external_origins:
                        site.external_origins[origin] = store.add(
                            target=origin,
                            observation_type="navigation",
                            summary=f"External link to {origin} found on {key}; not followed (outside authorized scope)",
                            reference=url,
                            data={"from": key},
                            source=SOURCE,
                            limitations=["External origins are never fetched."],
                        )
                else:
                    deny_once(sanitize_url(urljoin(url, href)), decision.reason)

        for ref, kind in [(s["src"], "script") for s in model.scripts if s["src"]] + [(h, "stylesheet") for h in model.stylesheets] + [(i["src"], "image") for i in model.images if i["src"]]:
            if _classify_url(ref) in {"internal", "external"}:
                absolute = sanitize_url(urljoin(url, ref))
                resources.setdefault(absolute, kind)

    if scope.permits("resource_metadata"):
        for ref, kind in sorted(resources.items()):
            same_origin = ref.startswith(("http://", "https://")) and _origin(ref) == scope.origin
            site.resources[ref] = {
                "kind": kind,
                "external": not same_origin,
                "not_fetched": True,
                "evidence": store.add(
                    target=ref,
                    observation_type="resource_metadata",
                    summary=f"{'Same-origin' if same_origin else 'External'} {kind} referenced: {ref} (not downloaded)",
                    reference=ref,
                    data={"kind": kind, "same_origin": same_origin, "downloaded": False},
                    source=SOURCE,
                    limitations=["Application bundles and assets are never downloaded; size, version and license are unknown."],
                ),
            }

    if follow_links:
        site.nav_evidence = store.add(
            target=scope.entry,
            observation_type="navigation",
            summary=f"Navigation from {scope.entry}: {len(site.pages)} page(s) fetched, {len(set(site.edges))} internal link(s), "
            f"{len(site.not_fetched)} in-scope URL(s) left unfetched, {fetcher.used}/{scope.max_requests} requests used",
            reference=scope.entry,
            data={
                "pages": sorted(site.pages),
                "edges": sorted({f"{a} -> {b}" for a, b in site.edges}),
                "not_fetched": sorted(_path(u) for u in site.not_fetched),
                "requests_used": fetcher.used,
                "request_budget": scope.max_requests,
                "user_agent": USER_AGENT,
                "tls_trust": "explicit CA file " + Path(ca_file).name if ca_file else "Python default trust store",
            },
            source=SOURCE,
            limitations=["Only links in static HTML are followed; script-driven routes need browser observation."],
        )
    return site
