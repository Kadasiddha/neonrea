"""Optional Playwright observation. Skipped automatically when Playwright or Chromium is unavailable."""

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from helpers import LocalServer, Route, write_url_auth

from neonrea.cli import run

NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)


def _browser_available() -> str | None:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return "playwright not installed (optional extra)"
    try:
        with sync_playwright() as p:
            p.chromium.launch(headless=True).close()
    except Exception as exc:  # noqa: BLE001 - any launch failure means skip
        return f"chromium unavailable: {str(exc).splitlines()[0][:80]}"
    return None


SKIP = _browser_available()

SPA = """<!DOCTYPE html><html lang="en"><head><title>SPA</title>
<script type="module" src="/app.js"></script></head>
<body><div id="root"></div></body></html>"""

APP_JS = """// BUNDLESOURCEMARKER must never be stored
const root = document.getElementById('root');
const route = location.hash || '#/';
root.innerHTML = '<nav><a href="#/">Home</a> <a href="#/lesson/1">L1</a> <a href="#/lesson/2">L2</a></nav>'
  + '<main><h1>Route ' + route + '</h1><img src="https://cdn.evil.example/pixel.gif" alt=""></main>';
fetch('https://api.evil.example/track').catch(() => {});
fetch('/api/data', {method: 'POST', body: 'x'}).catch(() => {});
"""


@unittest.skipIf(SKIP, SKIP or "")
class BrowserObservation(unittest.TestCase):
    def test_spa_rendering_routes_and_blocking(self):
        routes = {
            "/": Route(200, SPA),
            "/app.js": Route(200, APP_JS, ctype="text/javascript"),
        }
        with tempfile.TemporaryDirectory() as d, LocalServer(routes) as server:
            auth = write_url_auth(Path(d), server.origin, max_pages=5, respect_robots=False)
            report = run(auth, Path(d) / "out", now=NOW, browser=True)
            text = (Path(d) / "out" / "report.json").read_text(encoding="utf-8")
            log = list(server.log)

        self.assertNotIn("BUNDLESOURCEMARKER", text)
        self.assertFalse([e for e in log if e["method"] != "GET"], "POST must be blocked by the browser route")
        req = next(e for e in report["evidence"] if e["observation_type"] == "browser_render")
        blocked = req["data"]["blocked"]
        self.assertIn("https://cdn.evil.example", blocked)
        self.assertIn("https://api.evil.example", blocked)
        self.assertIn("method POST", blocked)
        self.assertLessEqual(req["data"]["allowed_requests"], 50)
        claims = " ".join(f["claim"] for f in report["findings"])
        self.assertIn("rendered on the client", claims)
        self.assertIn("#/lesson/1", claims)
        visited = req["data"]["pages_visited"]
        self.assertIn(server.origin + "/#/lesson/2", visited)
        client = next(f for f in report["findings"] if "JavaScript filled" in f["claim"])
        self.assertEqual(client["confidence"], "observed")

    def test_browser_request_budget(self):
        many = "".join(f'<img src="/i{i}.gif">' for i in range(30))
        routes = {"/": Route(200, f"<title>x</title>{many}")} | {f"/i{i}.gif": Route(200, b"GIF89a", ctype="image/gif") for i in range(30)}
        with tempfile.TemporaryDirectory() as d, LocalServer(routes) as server:
            auth = write_url_auth(Path(d), server.origin, respect_robots=False, browser_max_requests=5)
            report = run(auth, Path(d) / "out", now=NOW, browser=True)
        req = next(e for e in report["evidence"] if e["observation_type"] == "browser_render")
        self.assertEqual(req["data"]["allowed_requests"], 5)
        self.assertGreater(req["data"]["blocked"].get("over request budget", 0), 0)


if __name__ == "__main__":
    unittest.main()
