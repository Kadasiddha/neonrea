"""Browser resource inventory and API surface (R3).

Pure-unit tests run everywhere (no Playwright); the real-browser tests skip when Playwright
or Chromium is unavailable, like test_browser.py.
"""

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from helpers import LocalServer, Route, write_url_auth
from test_browser import SKIP

from neonrea.analyzer import Analysis, _browser_findings
from neonrea.cli import run
from neonrea.evidence import EvidenceStore
from neonrea.observe_browser import (
    ResourceInventory,
    classify_url,
    endpoint_template,
    library_hints,
    media_type,
    record_network,
)
from neonrea.observe_fixture import SiteModel
from neonrea.scope import AuthorizationError, load_authorization

NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
ORIGIN = "http://127.0.0.1:8000"
SECRET = "sk_live_PLANTEDSECRET1234567890"


class EndpointTemplates(unittest.TestCase):
    def test_id_like_segments_become_placeholders(self):
        cases = {
            "/api/users/42": "/api/users/{id}",
            "/api/users/42/posts/7": "/api/users/{id}/posts/{id}",
            "/api/o/550e8400-e29b-41d4-a716-446655440000": "/api/o/{id}",
            "/api/c/5f2b9c1e0a7d": "/api/c/{id}",
            "/api/t/AbCdEf0123456789xyzQW": "/api/t/{id}",
            "/api/users/me": "/api/users/me",
            "/api/v2/items": "/api/v2/items",
            "/api/deadbeef": "/api/deadbeef",  # all-letter hex words stay
            "/": "/",
            "": "/",
        }
        for path, expected in cases.items():
            self.assertEqual(endpoint_template(path), expected, path)

    def test_template_length_is_bounded(self):
        self.assertLessEqual(len(endpoint_template("/a" * 500)), 200)


class LibraryHints(unittest.TestCase):
    def test_file_name_versions(self):
        cases = {
            "/js/react-18.2.0.min.js": [("react", "18.2.0")],
            "/npm/vue@3.4.1/dist/vue.global.prod.js": [("vue", "3.4.1")],
            "/npm/@vue/runtime-core@3.4.1/dist/x.js": [("@vue/runtime-core", "3.4.1")],
            "/react-dom@18.2.0/umd/react-dom.production.min.js": [("react-dom", "18.2.0")],
            "/ajax/libs/jquery/3.7.1/jquery.min.js": [("jquery", "3.7.1")],
            "/static/jquery-3.7.1.slim.min.js": [("jquery", "3.7.1")],
            "/lodash.4.17.21.js": [("lodash", "4.17.21")],
            "/vendor/three-v0.160.0.module.js": [],  # unknown suffix: no guess
            "/static/main.3f2a1b9c.js": [],
            "/static/chunk-2.1.js": [],  # generic bundle names are not libraries
            "/app.js": [],
            "/styles-1.2.3.css": [],
        }
        for path, expected in cases.items():
            self.assertEqual(library_hints(path), expected, path)


class Classification(unittest.TestCase):
    def test_cross_origin_entries_keep_scheme_and_host_only(self):
        rel, display, _ = classify_url(f"https://cdn.example.com:8443/private/path?token={SECRET}#frag", ORIGIN)
        self.assertEqual((rel, display), ("cross-origin", "https://cdn.example.com:8443"))
        rel, display, _ = classify_url("wss://push.example.com/socket?session=abcd1234", ORIGIN)
        self.assertEqual((rel, display), ("cross-origin", "wss://push.example.com"))
        rel, display, _ = classify_url(f"{ORIGIN}/api/x?api_key={SECRET}#h", ORIGIN)
        self.assertEqual((rel, display), ("same-origin", "/api/x"))
        rel, display, _ = classify_url("ws://127.0.0.1:8000/live", ORIGIN)
        self.assertEqual((rel, display), ("same-origin", "/live"))
        self.assertEqual(classify_url("http://[bad", ORIGIN)[0], "invalid")

    def test_media_type(self):
        self.assertEqual(media_type("Application/JSON; charset=utf-8"), "application/json")
        self.assertIsNone(media_type(None))
        self.assertEqual(media_type("text/html<script>"), "other")


def _inventory(max_entries=300) -> ResourceInventory:
    inv = ResourceInventory(ORIGIN, max_entries)
    inv.record(url=ORIGIN + "/", resource_type="document", method="GET", allowed=True, status=200, content_type="text/html", size=500, size_basis="body")
    inv.record(url=ORIGIN + "/js/react-18.2.0.min.js?v=" + SECRET, resource_type="script", method="GET", allowed=True, status=200,
               content_type="text/javascript", size=1000, size_basis="body", sha256="ab" * 32)
    inv.record(url=f"https://cdn.example.com/npm/vue@3.4.1/dist/vue.js?token={SECRET}", resource_type="script", method="GET", allowed=False, reason="origin not authorized")
    for i in (1, 2, 3):
        inv.record(url=f"{ORIGIN}/api/items/{i}?api_key={SECRET}", resource_type="fetch", method="GET", allowed=True, status=200,
                   content_type="application/json", size=20, size_basis="content-length")
    inv.record(url=ORIGIN + "/api/items", resource_type="fetch", method="POST", allowed=False, reason="method POST")
    inv.record(url=f"https://api.tracker.example/collect?uid={SECRET}", resource_type="xhr", method="GET", allowed=False, reason="origin not authorized")
    inv.record(url=ORIGIN + "/img.png", resource_type="image", method="GET", allowed=True, status=404, content_type="text/plain", size=9, size_basis="body", sha256="cd" * 32)
    return inv


class Inventory(unittest.TestCase):
    def test_entries_aggregates_and_sanitization(self):
        inv = _inventory()
        data = inv.inventory_data()
        text = json.dumps([data, inv.surface_data()])
        self.assertNotIn(SECRET, text)
        self.assertNotIn("?", text)
        self.assertNotIn("/collect", text)
        self.assertNotIn("/npm/vue", text)
        self.assertEqual(data["total_requests"], 9)
        self.assertEqual(data["by_type"]["script"], {"count": 2, "blocked": 1, "measured": 1, "bytes": 1000})
        self.assertEqual(data["by_type"]["fetch"]["bytes"], 60)
        self.assertEqual(data["cross_origin_hosts"], {"https://api.tracker.example": 1, "https://cdn.example.com": 1})
        self.assertEqual(data["blocked_by_reason"], {"method POST": 1, "origin not authorized": 2})
        self.assertTrue(data["sizes_measured"])
        script = next(e for e in data["resources"] if e["type"] == "script" and e["decision"] == "allowed")
        self.assertEqual(script["url"], "/js/react-18.2.0.min.js")
        self.assertEqual(script["sha256"], "ab" * 32)
        image = next(e for e in data["resources"] if e["type"] == "image")
        self.assertNotIn("sha256", image, "only script and stylesheet bodies are hashed")
        blocked = next(e for e in data["resources"] if e["type"] == "xhr")
        self.assertEqual((blocked["url"], blocked["status"], blocked["bytes"], blocked["reason"]), ("https://api.tracker.example", None, None, "origin not authorized"))
        hints = {(h["library"], h["version"]): h for h in data["library_hints"]}
        self.assertEqual(set(hints), {("react", "18.2.0"), ("vue", "3.4.1")})
        self.assertEqual((hints[("vue", "3.4.1")]["basis"], hints[("vue", "3.4.1")]["confidence"]), ("file name", "inferred"))
        self.assertTrue(hints[("vue", "3.4.1")]["blocked"])
        self.assertEqual(hints[("vue", "3.4.1")]["loaded_from"], "https://cdn.example.com")

    def test_api_surface_groups_templates(self):
        surface = _inventory().surface_data()
        by_key = {(e["method"], e["endpoint"]): e for e in surface["endpoints"]}
        items = by_key[("GET", "/api/items/{id}")]
        self.assertEqual((items["count"], items["status_classes"], items["content_types"]), (3, {"2xx": 3}, {"application/json": 3}))
        self.assertEqual(by_key[("POST", "/api/items")]["status_classes"], {"blocked": 1})
        self.assertIn(("GET", "https://api.tracker.example"), by_key)
        self.assertNotIn(("GET", "/js/react-18.2.0.min.js"), by_key, "scripts are not API calls")

    def test_resource_budget_lists_entries_then_one_summary(self):
        inv = ResourceInventory(ORIGIN, 4)
        for i in range(10):
            inv.record(url=f"{ORIGIN}/i{i}.gif", resource_type="image", method="GET", allowed=True, status=200, size=6, size_basis="body")
        data = inv.inventory_data()
        self.assertEqual(len(data["resources"]), 5)
        self.assertEqual(data["resources"][-1], {"summary": "6 more not listed", "omitted": 6})
        self.assertEqual(data["by_type"]["image"]["count"], 10, "aggregates cover every request, not only listed ones")
        self.assertEqual(data["by_type"]["image"]["bytes"], 60)
        exact = ResourceInventory(ORIGIN, 2)
        for i in range(2):
            exact.record(url=f"{ORIGIN}/{i}", resource_type="image", method="GET", allowed=True)
        self.assertEqual(len(exact.inventory_data()["resources"]), 2)

    def test_resource_budget_authorization_field(self):
        with tempfile.TemporaryDirectory() as d:
            scope = load_authorization(write_url_auth(Path(d), ORIGIN), NOW)
            self.assertEqual(scope.browser_max_resources, 300)
            self.assertEqual(scope.summary()["browser_max_resources"], 300)
            scope = load_authorization(write_url_auth(Path(d), ORIGIN, browser_max_resources=25), NOW)
            self.assertEqual(scope.browser_max_resources, 25)
            for bad in (0, 5001, "many", None):
                with self.assertRaises(AuthorizationError, msg=repr(bad)):
                    load_authorization(write_url_auth(Path(d), ORIGIN, browser_max_resources=bad), NOW)


class Findings(unittest.TestCase):
    def test_findings_and_unknowns_from_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            scope = load_authorization(write_url_auth(Path(d), ORIGIN), NOW)
        store = EvidenceStore("auth-http-test", NOW)
        site = SiteModel(kind="local_app")
        site.browser[ORIGIN + "/"] = {"evidence_ids": [], "rendered_containers": [], "hash_routes": [], "links": 1, "buttons": 0}
        record_network(store, site, scope, _inventory())
        a = Analysis()
        fids = _browser_findings(a, site)
        self.assertNotIn(SECRET, json.dumps([e for e in store.to_list()]))
        found = {f.id: f for f in a.findings}
        claims = " | ".join(found[f].claim for f in fids)
        self.assertIn("requested 9 resource(s)", claims)
        self.assertIn("total", claims)
        self.assertIn("https://cdn.example.com", claims)
        self.assertIn("GET /api/items/{id} ×3", claims)
        self.assertNotIn(SECRET, claims)
        lib = next(f for f in a.findings if "libraries" in f.claim)
        self.assertEqual((lib.confidence, lib.basis), ("inferred", "file name"))
        self.assertIn("vue 3.4.1 (blocked)", lib.claim)
        evidence = {e.id for e in store.items}
        for f in a.findings:
            self.assertTrue(f.evidence_ids and set(f.evidence_ids) <= evidence, f.claim)
        topics = [u.topic for u in a.unknowns]
        self.assertIn("behaviour behind interactions (clicks/typing)", topics)
        self.assertFalse([t for t in topics if "asset size" in t.lower()])


SPA = """<!DOCTYPE html><html lang="en"><head><title>SPA</title>
<link rel="stylesheet" href="/site.css?sig=PLANTEDQUERYSIG123">
<script src="/vendor/react-18.2.0.min.js"></script>
<script src="https://cdn.jsdelivr.example/npm/vue@3.4.1/dist/vue.global.js?token=PLANTEDCDNTOKEN99"></script>
<script type="module" src="/app.js"></script></head>
<body><div id="root"></div></body></html>"""

APP_JS = """// BUNDLESOURCEMARKER must never be stored
document.getElementById('root').innerHTML = '<h1>Hi</h1><a href="#/x">x</a>';
fetch('/api/items/42?api_key=PLANTEDAPIKEY12345').then(r => r.json()).catch(() => {});
fetch('/api/items/43').catch(() => {});
fetch('/api/users/550e8400-e29b-41d4-a716-446655440000/profile').catch(() => {});
fetch('/api/items', {method: 'POST', body: JSON.stringify({password: 'PLANTEDBODYSECRET77'})}).catch(() => {});
fetch('https://api.tracker.example/collect?uid=PLANTEDTRACKERUID5').catch(() => {});
try { new WebSocket('ws://127.0.0.1:1/socket?session=PLANTEDWSSESSION1'); } catch (e) {}
"""

PLANTED = ("PLANTEDQUERYSIG123", "PLANTEDCDNTOKEN99", "PLANTEDAPIKEY12345", "PLANTEDBODYSECRET77",
           "PLANTEDTRACKERUID5", "PLANTEDWSSESSION1", "PLANTEDRESPONSE", "BUNDLESOURCEMARKER")


@unittest.skipIf(SKIP, SKIP or "")
class BrowserResources(unittest.TestCase):
    def _routes(self):
        return {
            "/": Route(200, SPA),
            "/site.css": Route(200, "body{color:#123}", ctype="text/css"),
            "/vendor/react-18.2.0.min.js": Route(200, "/*react stub*/", ctype="text/javascript"),
            "/app.js": Route(200, APP_JS, ctype="text/javascript"),
            "/api/items/42": Route(200, '{"secret": "PLANTEDRESPONSE"}', ctype="application/json"),
            "/api/items/43": Route(404, '{"error": "PLANTEDRESPONSE"}', ctype="application/json"),
            "/api/users/550e8400-e29b-41d4-a716-446655440000/profile": Route(200, "{}", ctype="application/json"),
        }

    def test_inventory_surface_and_findings(self):
        with tempfile.TemporaryDirectory() as d, LocalServer(self._routes()) as server:
            auth = write_url_auth(Path(d), server.origin, respect_robots=False, max_pages=1)
            report = run(auth, Path(d) / "out", now=NOW, browser=True)
            texts = [(Path(d) / "out" / name).read_text(encoding="utf-8") for name in ("report.json", "report.md")]
            log = list(server.log)

        for text in texts:
            for marker in PLANTED:
                self.assertNotIn(marker, text)
        self.assertFalse([e for e in log if e["method"] != "GET"])
        inv = next(e for e in report["evidence"] if e["data"].get("view") == "resource_inventory")["data"]
        surface = next(e for e in report["evidence"] if e["data"].get("view") == "network_surface")["data"]
        # Static HTML evidence lists external script URLs (pre-existing); the network views never keep other-origin paths.
        network_text = json.dumps([inv, surface])
        for path in ("/collect", "/npm/vue", "/socket", "?"):
            self.assertNotIn(path, network_text)
        by_url = {(e["type"], e["url"]): e for e in inv["resources"] if "type" in e}
        css = by_url[("stylesheet", "/site.css")]
        self.assertEqual((css["status"], css["content_type"], css["bytes"]), (200, "text/css", len("body{color:#123}")))
        self.assertEqual(len(css["sha256"]), 64)
        self.assertEqual(by_url[("script", "/app.js")]["bytes"], len(APP_JS.encode()))
        self.assertIn(("script", "https://cdn.jsdelivr.example"), by_url)
        self.assertIn("https://api.tracker.example", inv["cross_origin_hosts"])
        self.assertTrue(inv["sizes_measured"])
        keys = {(e["method"], e["endpoint"]): e for e in surface["endpoints"]}
        self.assertEqual(keys[("GET", "/api/items/{id}")]["count"], 2)
        self.assertEqual(keys[("GET", "/api/items/{id}")]["status_classes"], {"2xx": 1, "4xx": 1})
        self.assertIn(("GET", "/api/users/{id}/profile"), keys)
        self.assertEqual(keys[("POST", "/api/items")]["status_classes"], {"blocked": 1})
        hints = {(h["library"], h["version"]) for h in inv["library_hints"]}
        self.assertEqual(hints, {("react", "18.2.0"), ("vue", "3.4.1")})
        claims = " | ".join(f["claim"] for f in report["findings"])
        self.assertIn("/api/items/{id}", claims)
        self.assertIn("react 18.2.0", claims)
        topics = [u["topic"] for u in report["unknowns"]]
        self.assertIn("behaviour behind interactions (clicks/typing)", topics)
        cited = {i for f in report["findings"] for i in f["evidence_ids"]}
        self.assertLessEqual(cited, {e["id"] for e in report["evidence"]})

    def test_resource_budget_in_browser(self):
        many = "".join(f'<img src="/i{i}.gif">' for i in range(12))
        routes = {"/": Route(200, f"<title>x</title>{many}")} | {f"/i{i}.gif": Route(200, b"GIF89a", ctype="image/gif") for i in range(12)}
        with tempfile.TemporaryDirectory() as d, LocalServer(routes) as server:
            auth = write_url_auth(Path(d), server.origin, respect_robots=False, browser_max_resources=5)
            report = run(auth, Path(d) / "out", now=NOW, browser=True)
        inv = next(e for e in report["evidence"] if e["data"].get("view") == "resource_inventory")["data"]
        self.assertEqual(inv["listed"], 5)
        self.assertEqual(len(inv["resources"]), 6)
        self.assertEqual(inv["resources"][-1]["summary"], f"{inv['total_requests'] - 5} more not listed")
        self.assertEqual(inv["by_type"]["image"]["count"], 12)


if __name__ == "__main__":
    unittest.main()
