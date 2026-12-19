"""Bounded, read-only HTTP client (standard library only).

* GET only; no cookies are stored or sent; no Authorization header; proxies from the
  environment are ignored so the destination that was validated is the one contacted.
* Redirects are never followed automatically: the caller validates each Location.
* Every request counts against a fixed budget, is spaced by a minimum interval, and has
  a total deadline and a response size cap.
"""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

from . import __version__

USER_AGENT = f"NeonREA/{__version__} (authorized read-only observation)"
REQUEST_HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml;q=0.9,text/plain;q=0.5,*/*;q=0.1",
    "Accept-Encoding": "identity",
}
CHUNK = 64 * 1024


class BudgetExceeded(RuntimeError):
    """The authorization's request budget is used up."""


@dataclass
class Response:
    url: str
    status: int | None
    headers: list[tuple[str, str]]
    body: bytes
    truncated: bool
    elapsed_ms: float
    error: str | None = None
    request_headers: dict[str, str] = field(default_factory=lambda: dict(REQUEST_HEADERS))

    def header(self, name: str) -> str | None:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]


def _socket_of(resp):
    """Find the socket under an http.client response (also when wrapped in HTTPError)."""
    obj = resp
    for _ in range(4):
        fp = getattr(obj, "fp", None)
        raw = getattr(fp, "raw", None)
        sock = getattr(raw, "_sock", None)
        if sock is not None:
            return sock
        obj = fp
        if obj is None:
            return None
    return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None  # surface 3xx to the caller as an HTTPError


def _default_opener(ca_file: str | None = None) -> urllib.request.OpenerDirector:
    # ProxyHandler({}) disables environment proxies; no HTTPCookieProcessor is installed.
    # Certificates are always verified; ca_file only chooses which trusted roots to use.
    context = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), _NoRedirect()
    )


class Fetcher:
    def __init__(
        self,
        *,
        max_requests: int,
        timeout_s: float,
        max_bytes: int,
        min_interval_s: float,
        opener: urllib.request.OpenerDirector | None = None,
        ca_file: str | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.max_requests = max_requests
        self.timeout_s = timeout_s
        self.max_bytes = max_bytes
        self.min_interval_s = min_interval_s
        self.ca_file = ca_file
        self.opener = opener or _default_opener(ca_file)
        self.clock = clock
        self.sleep = sleep
        self.used = 0
        self._last: float | None = None

    @property
    def remaining(self) -> int:
        return self.max_requests - self.used

    def get(self, url: str, accept_types: set[str] | None = None) -> Response:
        """GET a URL that the caller has already validated against the scope.

        If accept_types is given, the body is read only when the response's media type is
        one of them; otherwise the connection is closed after the headers.
        """
        if self.used >= self.max_requests:
            raise BudgetExceeded(f"request budget of {self.max_requests} used")
        if self._last is not None:
            wait = self.min_interval_s - (self.clock() - self._last)
            if wait > 0:
                self.sleep(wait)
        self.used += 1
        start = self.clock()
        self._last = start
        deadline = start + self.timeout_s
        request = urllib.request.Request(url, method="GET", headers=REQUEST_HEADERS)
        try:
            resp = self.opener.open(request, timeout=self.timeout_s)
        except urllib.error.HTTPError as exc:  # 3xx (redirects not followed), 4xx, 5xx
            resp = exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            self._last = self.clock()
            reason = getattr(exc, "reason", exc)
            return Response(url, None, [], b"", False, (self.clock() - start) * 1000, error=type(exc).__name__ + f": {reason}")
        try:
            body, truncated, error = bytearray(), False, None
            media = (resp.headers.get("Content-Type", "") if resp.headers is not None else "").split(";")[0].strip().lower()
            skip_body = accept_types is not None and media not in accept_types
            if skip_body:
                error = f"body not read: content-type '{media or 'none'}' is not a document type"
            sock = _socket_of(resp)
            read = getattr(resp, "read1", None) or resp.read
            while not skip_body:
                left = deadline - self.clock()
                if left <= 0:
                    truncated, error = True, "total timeout reached while reading"
                    break
                if sock is not None:
                    try:
                        sock.settimeout(left)  # a slow trickle cannot outlast the deadline
                    except OSError:
                        sock = None  # already closed by http.client after the full body was read
                try:
                    chunk = read(min(CHUNK, self.max_bytes + 1 - len(body)))
                except (OSError, ValueError) as exc:
                    truncated = True
                    error = "total timeout reached while reading" if self.clock() >= deadline else f"read failed: {type(exc).__name__}"
                    break
                if not chunk:
                    break
                body += chunk
                if len(body) > self.max_bytes:
                    del body[self.max_bytes:]
                    truncated = True
                    break
            status = getattr(resp, "status", None) or getattr(resp, "code", None)
            headers = list(resp.headers.items()) if resp.headers is not None else []
        finally:
            resp.close()
        self._last = self.clock()
        return Response(url, status, headers, bytes(body), truncated, (self._last - start) * 1000, error=error)
