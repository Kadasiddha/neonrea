"""Regression tests for defects found in the second independent review (R2 network code)."""

import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from helpers import LocalServer, Route, write_url_auth
from test_browser import SKIP

from neonrea.cli import run
from neonrea.robots import parse_robots
from neonrea.scope import load_authorization

NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)


class Review2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_1_7_double_slash_and_path_params_cannot_dodge_deny_rules(self):
        scope = load_authorization(write_url_auth(self.dir, "http://127.0.0.1:8000"), NOW)
        for url in ("//admin/y", "/x/..//admin/y", "/admin;p/z", "/admin%3bp/z", "http://127.0.0.1:8000//admin/y"):
            self.assertFalse(scope.check(url).allowed, url)
        self.assertEqual(scope.check("/a//b").path, "http://127.0.0.1:8000/a/b")
        routes = {"/": Route(200, '<a href="//admin/y">a</a><a href="/admin;p/z">b</a>'),
                  "//admin/y": Route(200, "x"), "/admin;p/z": Route(200, "x")}
        with LocalServer(routes) as server:
            run(write_url_auth(self.dir, server.origin, respect_robots=False), self.dir / "o", now=NOW)
        self.assertEqual(server.paths(), ["/"])

    def test_2_robots_longest_match_and_wildcards(self):
        rules = parse_robots("User-agent: *\nAllow: /\nDisallow: /private\nDisallow: /*.pdf$\nAllow: /private/ok\n"
                             "\nUser-agent: OtherBot\nDisallow: /\n", "NeonREA")
        cases = {"/": True, "/private/p": False, "/doc.pdf": False, "/doc.pdf?x=1": True,
                 "/private/ok/1": True, "/robots.txt": True, "/a/b.pdf": False}
        for path, expected in cases.items():
            self.assertEqual(rules.allows("http://h" + path), expected, path)
        mine = parse_robots("User-agent: *\nDisallow: /\n\nUser-agent: neonrea\nAllow: /\nDisallow: /x\n", "NeonREA")
        self.assertTrue(mine.allows("http://h/a"))
        self.assertFalse(mine.allows("http://h/x"))
        tie = parse_robots("User-agent: *\nDisallow: /p\nAllow: /p\n", "NeonREA")
        self.assertTrue(tie.allows("http://h/p"))
        routes = {"/robots.txt": Route(200, "User-agent: *\nAllow: /\nDisallow: /*.html$\n", ctype="text/plain"),
                  "/": Route(200, '<a href="/page.html">p</a>'), "/page.html": Route(200, "x")}
        with LocalServer(routes) as server:
            run(write_url_auth(self.dir, server.origin), self.dir / "o", now=NOW)
        self.assertNotIn("/page.html", server.paths())

    def test_3_slow_trickle_cannot_outlast_total_timeout(self):
        routes = {"/": Route(200, "<title>" + "x" * 200 + "</title>", trickle=0.2)}
        with LocalServer(routes) as server:
            start = time.monotonic()
            report = run(write_url_auth(self.dir, server.origin, respect_robots=False, timeout_s=1), self.dir / "o", now=NOW)
            elapsed = time.monotonic() - start
        # Unfixed, the trickle runs ~40 s; allow slack for slow CI runners.
        self.assertLess(elapsed, 8.0)
        resp = next(e for e in report["evidence"] if e["observation_type"] == "http_response")
        self.assertTrue(resp["data"]["truncated"])
        self.assertIn("timeout", resp["data"]["error"])

    def test_6_asset_links_and_non_html_bodies_are_not_downloaded(self):
        routes = {"/": Route(200, '<a href="/main.js">js</a><a href="/data">d</a>'),
                  "/main.js": Route(200, "BUNDLE", ctype="text/javascript"),
                  "/data": Route(200, '{"SECRETJSON": 1}' * 1000, ctype="application/json")}
        with LocalServer(routes) as server:
            report = run(write_url_auth(self.dir, server.origin, respect_robots=False), self.dir / "o", now=NOW)
        self.assertNotIn("/main.js", server.paths())
        data = next(e for e in report["evidence"] if e["observation_type"] == "http_response" and e["target"].endswith("/data"))
        self.assertEqual(data["data"]["body_bytes"], 0)
        self.assertIn("body not read", data["data"]["error"])

    def test_9_ipv6_loopback_origin(self):
        scope = load_authorization(write_url_auth(self.dir, "http://[::1]:8000"), NOW)
        self.assertEqual(scope.origin, "http://[::1]:8000")
        self.assertTrue(scope.check("/a").allowed)
        self.assertFalse(scope.check("http://[::1:8000]/").allowed)
        self.assertFalse(scope.check("http://[::1]:8001/").allowed)

    def test_seed_routes_validated(self):
        with self.assertRaises(Exception):
            load_authorization(write_url_auth(self.dir, "http://127.0.0.1:8000", seed_routes=["javascript:alert(1)"]), NOW)
        scope = load_authorization(write_url_auth(self.dir, "http://127.0.0.1:8000", seed_routes=["#/lesson/a-1"]), NOW)
        self.assertEqual(scope.seed_routes, ("#/lesson/a-1",))


@unittest.skipIf(SKIP, SKIP or "")
class Review2Browser(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_4_browser_redirect_to_other_origin_blocked(self):
        html = '<title>x</title><img src="/hop"><script src="/hop2"></script>'
        routes = {"/": Route(200, html), "/hop": Route(302, "", headers=[("Location", "https://evil.example/p.gif")]),
                  "/hop2": Route(302, "", headers=[("Location", "/final.js")]),
                  "/final.js": Route(200, "window.ok=1", ctype="text/javascript")}
        with LocalServer(routes) as server:
            report = run(write_url_auth(self.dir, server.origin, respect_robots=False), self.dir / "o", now=NOW, browser=True)
        req = next(e for e in report["evidence"] if e["observation_type"] == "browser_render")
        self.assertGreaterEqual(req["data"]["blocked"].get("redirect outside scope or budget", 0), 1)
        self.assertIn("/final.js", server.paths())

    def test_5_browser_refuses_when_robots_disallows_all(self):
        routes = {"/robots.txt": Route(500, "x", ctype="text/plain"), "/": Route(200, "<title>x</title>")}
        with LocalServer(routes) as server:
            with self.assertRaises(Exception) as ctx:
                run(write_url_auth(self.dir, server.origin), self.dir / "o", now=NOW, browser=True)
        self.assertIn("robots", str(ctx.exception))
        self.assertEqual(server.paths(), ["/robots.txt"])

    def test_seed_routes_rendered_and_button_navigation_reported(self):
        app = """const r=document.getElementById('root');
r.innerHTML='<main><h1>'+(location.hash||'home')+'</h1><button>Open lesson</button></main>';"""
        routes = {"/": Route(200, '<html lang="en"><title>B</title><div id="root"></div><script src="/a.js"></script></html>'),
                  "/a.js": Route(200, app, ctype="text/javascript")}
        with LocalServer(routes) as server:
            report = run(write_url_auth(self.dir, server.origin, respect_robots=False, seed_routes=["#/lesson/x"]),
                         self.dir / "o", now=NOW, browser=True)
        claims = " ".join(f["claim"] for f in report["findings"])
        self.assertIn("buttons but no links", claims)
        self.assertIn("owner-listed route(s) were rendered: /lesson/x", claims)
        self.assertIn("routes reachable only through buttons", {u["topic"] for u in report["unknowns"]})


if __name__ == "__main__":
    unittest.main()
