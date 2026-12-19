"""Regression tests for defects found in the independent review of the R1 slice."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from pathlib import Path

from neonrea.cli import main, run
from neonrea.observe_fixture import parse_html, sanitize_url

NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)


class Site:
    def __init__(self, pages: dict[str, str], observations=("dom", "navigation", "resource_metadata")):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "site"
        for rel, html in pages.items():
            f = self.root / rel
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(html, encoding="utf-8")
        self.root.mkdir(exist_ok=True)
        self.auth = self.base / "auth.json"
        self.auth.write_text(json.dumps({
            "id": "a1", "owner": "t", "statement": "t",
            "target": {"kind": "local_fixture", "root": "site", "deny_paths": ["admin/*"]},
            "granted_at": "2026-12-01T00:00:00Z", "expires_at": "2027-01-01T00:00:00Z",
            "allowed_observations": list(observations),
        }), encoding="utf-8")

    def run(self, entry="index.html"):
        out = self.base / "out"
        report = run(self.auth, out, entry=entry, now=NOW)
        return report, (out / "report.json").read_text(encoding="utf-8") + (out / "report.md").read_text(encoding="utf-8")

    def close(self):
        self.tmp.cleanup()


class Regressions(unittest.TestCase):
    def site(self, *args, **kw):
        s = Site(*args, **kw)
        self.addCleanup(s.close)
        return s

    def test_1_deny_rule_not_bypassed_by_symlink_or_case(self):
        s = self.site({
            "index.html": '<a href="pub/secret.html">a</a><a href="Admin/secret.html">b</a>',
            "admin/secret.html": "<title>TOPSECRET-ADMIN</title>",
        })
        try:
            os.symlink(s.root / "admin", s.root / "pub")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks need extra privileges on this platform")
        report, text = s.run()
        self.assertNotIn("TOPSECRET-ADMIN", text)
        self.assertEqual(len(report["denials"]), 2)

    def test_2_absolute_entry_cannot_escape_root(self):
        s = self.site({"index.html": "<title>in</title>"})
        outside = s.base / "outside.html"
        outside.write_text("<title>OUTSIDE-ROOT-FILE</title>", encoding="utf-8")
        _, text = s.run(entry=str(outside))
        self.assertNotIn("OUTSIDE-ROOT-FILE", text)

    def test_3_and_4_urls_lose_payloads_queries_and_userinfo(self):
        s = self.site({"index.html": """
            <img src="data:image/svg+xml,<svg>IMGCONTENT</svg>">
            <script src="data:text/javascript,alert('SCRIPTCONTENT')"></script>
            <script src="https://maps.example.com/js?key=AIzaSyFAKEFAKEFAKE"></script>
            <a href="reset.html?code=RESETCODE123">r</a>
            <form action="/f?key=FORMKEY999"><input name="x" id="x"></form>
            <a href="https://alice:hunter2@host.example/p">u</a>
            <a href="https://bob:p!ss@other.example/">v</a>"""})
        _, text = s.run()
        for marker in ("IMGCONTENT", "SCRIPTCONTENT", "AIzaSy", "RESETCODE", "FORMKEY", "alice", "hunter2", "bob", "p!ss"):
            self.assertNotIn(marker, text, marker)
        self.assertIn("https://host.example", text)

    def test_5_style_text_not_captured(self):
        page = parse_html("<button><style>.STYLECONTENT{}</style>Go</button><h1>T<noscript>NS</noscript></h1>")
        self.assertEqual(page.buttons, ["Go"])
        self.assertEqual(page.headings[0]["text"], "T")

    def test_6_unknown_roles_not_stored(self):
        s = self.site({"index.html": '<div role="sk_live_ROLEKEY1234567890">x</div><div role="navigation"></div>'})
        report, text = s.run()
        self.assertNotIn("ROLEKEY", text)
        roles = report["evidence"][0]["data"]["roles"]
        self.assertEqual(roles, {"(other)": 1, "navigation": 1})

    def test_7_invalid_urls_do_not_crash(self):
        self.assertEqual(sanitize_url("http://[oops/"), "invalid:")
        s = self.site({"index.html": '<a href="http://[oops/">x</a><script src="http://[bad/"></script>'})
        report, _ = s.run()
        self.assertEqual(len([e for e in report["evidence"] if e["observation_type"] == "dom"]), 1)

    def test_8_navigation_needs_authorization(self):
        s = self.site({"index.html": '<a href="gone.html">g</a><a href="https://x.example">x</a>'}, observations=("dom",))
        report, _ = s.run()
        self.assertFalse([e for e in report["evidence"] if e["observation_type"] == "navigation"])
        s2 = self.site({"index.html": "<p>x</p>"}, observations=("navigation",))
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["analyze", "--auth", str(s2.auth), "--out", str(s2.base / "o"), "--now", "2026-12-19T12:00:00Z"])
        self.assertEqual(code, 2)
        self.assertIn("denied", err.getvalue())

    def test_9_client_rendering_inference_needs_a_script(self):
        s = self.site({"index.html": '<div id="root"></div>'})
        report, _ = s.run()
        self.assertFalse([f for f in report["findings"] if "client" in f["claim"]])


if __name__ == "__main__":
    unittest.main()
