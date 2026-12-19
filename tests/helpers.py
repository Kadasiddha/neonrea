"""Test helpers: a scripted local HTTP server and authorization records."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Route:
    def __init__(self, status=200, body=b"", headers=None, delay=0.0, ctype="text/html; charset=utf-8", trickle=0.0):
        self.trickle = trickle  # seconds between single bytes of the body
        self.status = status
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.headers = list(headers or [])
        self.delay = delay
        if ctype and not any(k.lower() == "content-type" for k, _ in self.headers):
            self.headers.append(("Content-Type", ctype))


class LocalServer:
    """Serves a dict of path -> Route on 127.0.0.1 and logs every request."""

    def __init__(self, routes: dict[str, Route]):
        self.routes = routes
        self.log: list[dict] = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                server.log.append({"method": "GET", "path": self.path, "headers": dict(self.headers)})
                route = server.routes.get(self.path.split("?", 1)[0]) or Route(404, "not found", ctype="text/plain")
                if route.delay:
                    time.sleep(route.delay)
                self.send_response(route.status)
                for k, v in route.headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(route.body)))
                self.end_headers()
                try:
                    if route.trickle:
                        for i in range(len(route.body)):
                            self.wfile.write(route.body[i:i + 1])
                            self.wfile.flush()
                            time.sleep(route.trickle)
                    else:
                        self.wfile.write(route.body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_POST(self):  # noqa: N802
                server.log.append({"method": "POST", "path": self.path, "headers": dict(self.headers)})
                self.send_response(405)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.origin = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()

    def paths(self) -> list[str]:
        return [entry["path"] for entry in self.log]


def write_url_auth(folder: Path, origin: str, **target_overrides) -> Path:
    target = {
        "kind": "local_app",
        "origin": origin,
        "entry": "/",
        "allowed_paths": ["/*"],
        "deny_paths": ["/admin/*"],
        "max_pages": 10,
        "max_requests": 20,
        "min_interval_s": 0,
        "timeout_s": 5,
    }
    target.update(target_overrides)
    data = {
        "id": "auth-http-test",
        "owner": "tests",
        "statement": "Test server started by the test suite on loopback.",
        "target": target,
        "granted_at": "2026-12-01T00:00:00Z",
        "expires_at": "2027-12-01T00:00:00Z",
        "allowed_observations": ["dom", "navigation", "resource_metadata", "http_response", "browser_render"],
    }
    path = folder / "auth.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path
