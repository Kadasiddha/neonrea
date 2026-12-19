"""HTTP observation tests against a scripted loopback server (no internet access)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from pathlib import Path

from helpers import LocalServer, Route, write_url_auth

from neonrea.cli import main, run
from neonrea.http_client import USER_AGENT, BudgetExceeded, Fetcher
from neonrea.scope import AuthorizationError, load_authorization

NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)

INDEX = """<!DOCTYPE html><html lang="en"><head><title>Demo</title>
<meta name="generator" content="demo-gen">
<script type="module" src="/assets/app-1234.js"></script>
<link rel="stylesheet" href="/assets/site.css"></head>
<body><header><nav>
<a href="/about">About</a> <a href="/old">Old</a> <a href="/admin/panel">Admin</a>
<a href="/missing">Missing</a> <a href="https://elsewhere.example/x?token=abcd1234efgh">Out</a>
<a href="/leave">Leave</a>
</nav></header><main><div id="root"></div>
<p>Contact owner@demo.example</p>
<form action="/login?session=SESSIONVALUE42" method="post"><input type="password" name="pw" id="pw" value="hunter2hunter2"></form>
</main></body></html>"""

BASE_ROUTES = {
    "/robots.txt": Route(200, "User-agent: *\nDisallow: /private/\n", ctype="text/plain"),
    "/": Route(200, INDEX, headers=[
        ("Server", "DemoServer/1.2"),
        ("Set-Cookie", "sid=COOKIESECRET99; Path=/"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Internal-Token", "INTERNALHEADERVALUE"),
    ]),
    "/about": Route(200, "<html lang='en'><title>About</title><main><a href='/'>Home</a><a href='/private/x'>P</a></main></html>"),
    "/old": Route(301, "", headers=[("Location", "/about")]),
    "/leave": Route(302, "", headers=[("Location", "https://user:pass@evil.example/steal?k=REDIRECTSECRET")]),
    "/assets/app-1234.js": Route(200, "const BUNDLE='BUNDLEMARKER';", ctype="text/javascript"),
    "/admin/panel": Route(200, "<title>ADMINPAGE</title>"),
    "/private/x": Route(200, "<title>ROBOTSPRIVATE</title>"),
}

FORBIDDEN = ["COOKIESECRET99", "INTERNALHEADERVALUE", "hunter2hunter2", "owner@demo.example", "SESSIONVALUE42",
             "abcd1234efgh", "REDIRECTSECRET", "user:pass", "BUNDLEMARKER", "ADMINPAGE", "ROBOTSPRIVATE"]


class HttpObservation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def analyze(self, routes, **target):
        with LocalServer(routes) as server:
            auth = write_url_auth(self.dir, server.origin, **target)
            report = run(auth, self.dir / "out", now=NOW)
        text = (self.dir / "out" / "report.json").read_text(encoding="utf-8") + (self.dir / "out" / "report.md").read_text(encoding="utf-8")
        return report, text, server

    def test_full_observation(self):
        report, text, server = self.analyze(dict(BASE_ROUTES))
        paths = server.paths()
        self.assertEqual(paths[0], "/robots.txt", "robots.txt must be requested first")
        self.assertNotIn("/assets/app-1234.js", paths, "bundles must never be downloaded")
        self.assertNotIn("/admin/panel", paths)
        self.assertNotIn("/private/x", paths)
        self.assertTrue(all(e["method"] == "GET" for e in server.log))
        for entry in server.log:
            self.assertEqual(entry["headers"].get("User-Agent"), USER_AGENT)
            self.assertNotIn("Cookie", entry["headers"])
            self.assertNotIn("Authorization", entry["headers"])
        for marker in FORBIDDEN:
            self.assertNotIn(marker, text, marker)

        denials = {d["target"]: d["reason"] for d in report["denials"]}
        self.assertTrue(any("deny rule" in r for r in denials.values()))
        self.assertTrue(any("robots" in r for r in denials.values()))
        self.assertTrue(any("redirect destination refused" in r for r in denials.values()))
        self.assertIn("https://evil.example/steal", denials)

        pages = {e["target"] for e in report["evidence"] if e["observation_type"] == "dom"}
        self.assertEqual({p.rsplit("/", 1)[-1] for p in pages}, {"", "about"})
        claims = " ".join(f["claim"] for f in report["findings"])
        self.assertIn("DemoServer/1.2", claims)
        self.assertIn("x-content-type-options", claims)
        self.assertIn("content-security-policy", claims)
        self.assertIn("1 cookie(s) were set; 1 lack Secure or HttpOnly", claims)
        self.assertIn("/missing", claims)  # broken link
        self.assertIn("not downloaded", claims)
        resp = next(e for e in report["evidence"] if e["observation_type"] == "http_response" and e["target"].endswith("/"))
        self.assertEqual(resp["data"]["status"], 200)
        self.assertIn("x-internal-token", resp["data"]["other_header_names"])
        self.assertEqual(len(resp["data"]["body_sha256"]), 64)
        self.assertIsNotNone(resp["source_timestamp"])
        server_finding = next(f for f in report["findings"] if "DemoServer" in f["claim"])
        self.assertEqual(server_finding["confidence"], "inferred")

    def test_robots_disallow_all(self):
        routes = dict(BASE_ROUTES)
        routes["/robots.txt"] = Route(200, "User-agent: *\nDisallow: /\n", ctype="text/plain")
        report, _, server = self.analyze(routes)
        self.assertEqual(server.paths(), ["/robots.txt"])
        self.assertTrue(any("robots" in d["reason"] for d in report["denials"]))

    def test_robots_server_error_means_disallow(self):
        routes = dict(BASE_ROUTES)
        routes["/robots.txt"] = Route(503, "down", ctype="text/plain")
        _, _, server = self.analyze(routes)
        self.assertEqual(server.paths(), ["/robots.txt"])

    def test_robots_missing_means_allowed(self):
        routes = {"/": Route(200, "<title>x</title>")}
        _, _, server = self.analyze(routes)
        self.assertEqual(server.paths(), ["/robots.txt", "/"])

    def test_robots_can_be_skipped_for_owned_loopback(self):
        _, _, server = self.analyze({"/": Route(200, "<title>x</title>")}, respect_robots=False)
        self.assertEqual(server.paths(), ["/"])

    def test_request_budget(self):
        links = "".join(f'<a href="/p{i}">p</a>' for i in range(10))
        routes = {"/": Route(200, links)} | {f"/p{i}": Route(200, "<title>p</title>") for i in range(10)}
        report, _, server = self.analyze(routes, max_requests=3)
        self.assertEqual(len(server.log), 3)
        nav = next(e for e in report["evidence"] if e["observation_type"] == "navigation" and "requests used" in e["summary"])
        self.assertEqual(nav["data"]["requests_used"], 3)
        self.assertEqual(len(nav["data"]["not_fetched"]), 9)  # robots + / + /p0 used the budget
        self.assertTrue(any("budget" in f["claim"] for f in report["findings"]))

    def test_size_limit(self):
        body = "<title>big</title>" + "x" * 5000
        report, _, _ = self.analyze({"/": Route(200, body)}, max_bytes=1024)
        resp = next(e for e in report["evidence"] if e["observation_type"] == "http_response" and e["target"].endswith("/"))
        self.assertTrue(resp["data"]["truncated"])
        self.assertEqual(resp["data"]["body_bytes"], 1024)

    def test_timeout(self):
        report, _, _ = self.analyze({"/": Route(200, "<title>slow</title>", delay=2.5)}, timeout_s=1)
        resp = next(e for e in report["evidence"] if e["observation_type"] == "http_response" and e["target"].endswith("/"))
        self.assertIsNone(resp["data"]["status"])
        self.assertIn("timed out", (resp["data"]["error"] or "").lower())

    def test_non_html_not_parsed(self):
        report, _, _ = self.analyze({"/": Route(200, '{"a": 1}', ctype="application/json")})
        self.assertFalse([e for e in report["evidence"] if e["observation_type"] == "dom"])

    def test_redirect_loop_bounded(self):
        routes = {"/": Route(302, "", headers=[("Location", "/a")]), "/a": Route(302, "", headers=[("Location", "/b")]),
                  "/b": Route(302, "", headers=[("Location", "/c")]), "/c": Route(302, "", headers=[("Location", "/d")])}
        report, _, server = self.analyze(routes, max_redirects=2)
        self.assertNotIn("/c", server.paths())
        self.assertTrue(any("redirect limit" in d["reason"] for d in report["denials"]))


class UrlScopeRules(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def load(self, origin="https://site.example", kind="public_url", **target):
        return load_authorization(write_url_auth(self.dir, origin, kind=kind, min_interval_s=1, **target), NOW)

    def test_check(self):
        scope = self.load(allowed_paths=["/", "/docs/*"], deny_paths=["/docs/private*"])
        ok = ["/", "https://site.example/", "https://SITE.example:443/docs/a", "/docs/a?x=1#y"]
        bad = ["https://site.example.evil.com/", "http://site.example/", "https://site.example:8443/",
               "https://u:p@site.example/", "/docs/../admin", "/docs/%2e%2e/admin", "/other", "/docs/Private-x",
               "javascript:alert(1)", "https://[bad/", "//evil.example/"]
        for url in ok:
            self.assertTrue(scope.check(url).allowed, url)
        for url in bad:
            self.assertFalse(scope.check(url).allowed, url)
        self.assertEqual(scope.check("/docs/a?x=1#y").path, "https://site.example/docs/a")

    def test_origin_rules(self):
        with self.assertRaises(AuthorizationError):
            self.load(origin="http://site.example")  # plain http only on loopback
        with self.assertRaises(AuthorizationError):
            self.load(origin="https://user:pw@site.example")
        with self.assertRaises(AuthorizationError):
            self.load(origin="https://site.example/path")
        with self.assertRaises(AuthorizationError):
            self.load(origin="https://site.example", kind="local_app")
        with self.assertRaises(AuthorizationError):
            self.load(entry="/admin", allowed_paths=["/"])
        with self.assertRaises(AuthorizationError):
            self.load(respect_robots=False)
        with self.assertRaises(AuthorizationError):
            self.load(max_requests=100000)
        with self.assertRaises(AuthorizationError):
            load_authorization(write_url_auth(self.dir, "https://site.example", kind="public_url", min_interval_s=0), NOW)
        self.assertEqual(self.load().entry, "https://site.example/")

    def test_public_url_needs_allow_network(self):
        path = write_url_auth(self.dir, "https://site.example", kind="public_url", min_interval_s=1)
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["analyze", "--auth", str(path), "--out", str(self.dir / "o"), "--now", "2026-12-19T12:00:00Z"])
        self.assertEqual(code, 2)
        self.assertIn("--allow-network", err.getvalue())
        self.assertFalse((self.dir / "o").exists())


class FetcherLimits(unittest.TestCase):
    def test_tls_verification_cannot_be_disabled_and_ca_file_must_exist(self):
        import inspect

        import neonrea.http_client as hc
        source = inspect.getsource(hc)
        self.assertNotIn("CERT_NONE", source)
        self.assertNotIn("check_hostname = False", source)
        with tempfile.TemporaryDirectory() as d:
            path = write_url_auth(Path(d), "http://127.0.0.1:9")
            with self.assertRaises(AuthorizationError):
                run(path, Path(d) / "o", now=NOW, ca_file=str(Path(d) / "missing.pem"))

    def test_budget_and_interval(self):
        sleeps = []
        ticks = [0.0]

        def clock():
            # Fake clock advancing 0.05 s per call; never runs out, however
            # many times a platform's read path consults it.
            ticks[0] += 0.05
            return ticks[0]

        with LocalServer({"/": Route(200, "x")}) as server:
            f = Fetcher(max_requests=2, timeout_s=5, max_bytes=100, min_interval_s=1.0, clock=clock, sleep=sleeps.append)
            f.get(server.origin + "/")
            f.get(server.origin + "/")
            with self.assertRaises(BudgetExceeded):
                f.get(server.origin + "/")
        self.assertEqual(len(sleeps), 1)
        self.assertGreater(sleeps[0], 0.8)

    def test_report_json_is_valid(self):
        with tempfile.TemporaryDirectory() as d, LocalServer({"/": Route(200, "<title>x</title>")}) as server:
            auth = write_url_auth(Path(d), server.origin)
            run(auth, Path(d) / "o", now=NOW)
            report = json.loads((Path(d) / "o" / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["scope"]["origin"], server.origin)
            self.assertEqual(main(["validate", str(Path(d) / "o" / "report.json")]), 0)


if __name__ == "__main__":
    unittest.main()
