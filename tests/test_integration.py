"""End-to-end run against the bundled fixture (fixtures/sample_app)."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from neonrea.cli import main, run

ROOT = Path(__file__).resolve().parents[1]
AUTH = ROOT / "fixtures" / "authorization.json"
NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)

# Planted in the fixture; none may appear in any output.
FORBIDDEN = [
    "AKIAEXAMPLEFAKE12345",
    "ghp_FAKEFAKE",
    "s3cr3t-csrf-value",
    "hunter2hunter2",
    "person@example.com",
    "support@lantern.example",
    "555-123-4567",
    "PRIVATE-MEMBER-LIST",
    "ADMIN-SECRET-PAGE",
    "BUNDLE-CONTENT-MARKER",
    "font-family",
]


class FixtureIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls.tmp.name)
        cls.report = run(AUTH, cls.out, now=NOW)
        cls.json_text = (cls.out / "report.json").read_text(encoding="utf-8")
        cls.md_text = (cls.out / "report.md").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_no_secrets_or_private_content_in_outputs(self):
        for marker in FORBIDDEN:
            with self.subTest(marker=marker):
                self.assertNotIn(marker, self.json_text)
                self.assertNotIn(marker, self.md_text)

    def test_navigation_recorded_accurately(self):
        pages = {e["target"] for e in self.report["evidence"] if e["observation_type"] == "dom"}
        self.assertEqual(pages, {"index.html", "about.html", "login.html", "contact.html"})
        nav = next(e for e in self.report["evidence"] if e["observation_type"] == "navigation" and "graph" in e["summary"])
        self.assertIn("index.html -> about.html", nav["data"]["edges"])
        self.assertIn("index.html -> contact.html", nav["data"]["edges"])
        broken = [e["target"] for e in self.report["evidence"] if "missing file" in e["summary"]]
        self.assertEqual(broken, ["archive.html"])

    def test_denials(self):
        denied = {d["target"]: d["reason"] for d in self.report["denials"]}
        self.assertIn("admin/secret.html", denied)
        self.assertIn("deny rule", denied["admin/secret.html"])
        self.assertIn("members.html", denied)
        self.assertIn("restricted", denied["members.html"])

    def test_timestamps_and_scope_on_all_evidence(self):
        for e in self.report["evidence"]:
            self.assertEqual(e["observed_at"], NOW.isoformat())
            self.assertEqual(e["permissions_scope"], "auth-fixture-001")
            if e["observation_type"] == "dom":
                self.assertIsNotNone(e["source_timestamp"])

    def test_findings_grounded_and_unknowns_explicit(self):
        ids = {e["id"] for e in self.report["evidence"]}
        for f in self.report["findings"]:
            self.assertTrue(set(f["evidence_ids"]) <= ids, f["id"])
        topics = {u["topic"] for u in self.report["unknowns"]}
        self.assertIn("server or backend technology", topics)
        self.assertIn("authentication mechanism", topics)
        inferred = [f for f in self.report["findings"] if f["confidence"] == "inferred"]
        self.assertTrue(inferred and all(f["basis"] for f in inferred))

    def test_suggestions_are_independent(self):
        self.assertTrue(self.report["suggestions"])
        text = json.dumps(self.report["suggestions"]).lower()
        for phrase in ("clone", "replicate the", "copy the layout", "reuse its assets"):
            self.assertNotIn(phrase, text)
        self.assertTrue(any("do not reproduce" in p.lower() for p in self.report["policy"]))

    def test_resource_metadata_only(self):
        res = [e for e in self.report["evidence"] if e["observation_type"] == "resource_metadata"]
        local = [e for e in res if e["target"].startswith("assets/")]
        self.assertEqual(len(local), 3)
        for e in local:
            self.assertEqual(len(e["data"]["sha256"]), 64)

    def test_cli_validate_and_denied_auth(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["validate", str(self.out / "report.json")]), 0)
        with tempfile.TemporaryDirectory() as d:
            expired = json.loads(AUTH.read_text(encoding="utf-8"))
            expired["expires_at"] = "2026-12-02T00:00:00Z"
            expired["target"]["root"] = str((AUTH.parent / "sample_app").resolve())
            path = Path(d) / "auth.json"
            path.write_text(json.dumps(expired), encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                code = main(["analyze", "--auth", str(path), "--out", str(Path(d) / "o"), "--now", "2026-12-19T12:00:00Z"])
            self.assertEqual(code, 2)
            self.assertIn("denied", err.getvalue())
            self.assertFalse((Path(d) / "o").exists())


if __name__ == "__main__":
    unittest.main()
