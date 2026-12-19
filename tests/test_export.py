"""Report exports: self-contained HTML, CSV and SARIF 2.1.0."""

import copy
import csv
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from neonrea.cli import main, run
from neonrea.export import to_csv, to_html, to_sarif

from test_integration import AUTH, FORBIDDEN, NOW

XSS = "<script>alert(1)</script>"


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.report = run(AUTH, cls.dir / "run", now=NOW)
        cls.report_path = cls.dir / "run" / "report.json"

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    # HTML

    def test_html_is_self_contained(self):
        page = to_html(self.report)
        self.assertNotIn("<script", page.lower())
        self.assertIn("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">", page)
        self.assertIsNone(re.search(r"""(?:href|src)\s*=\s*["']?\s*(?:https?:)?//""", page, re.I))
        for href in re.findall(r'href="([^"]*)"', page):
            self.assertTrue(href.startswith("#"), href)
        self.assertNotIn("<link", page.lower())
        self.assertNotIn("@import", page)
        self.assertIn("prefers-color-scheme: dark", page)
        # Every finding and every evidence item appears, with anchors for citations.
        for f in self.report["findings"]:
            self.assertIn(f'id="f-{f["id"]}"', page)
        for e in self.report["evidence"]:
            self.assertIn(f'id="ev-{e["id"]}"', page)

    def test_html_escapes_injected_values(self):
        rep = copy.deepcopy(self.report)
        rep["findings"][0]["claim"] = XSS
        rep["evidence"][0]["target"] = 'javascript:alert(1)" onmouseover="x'
        rep["unknowns"][0]["topic"] = "<img src=x onerror=alert(1)>"
        page = to_html(rep)
        self.assertNotIn(XSS, page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertNotIn("<img", page)
        self.assertNotIn('" onmouseover="', page)
        self.assertNotIn('href="javascript', page)

    # CSV

    def test_csv_round_trip(self):
        text = to_csv(self.report)
        rows = list(csv.reader(io.StringIO(text, newline="")))
        self.assertEqual(rows[0][0], "id")
        self.assertEqual(len(rows), len(self.report["findings"]) + 1)
        by_id = {row[0]: row for row in rows[1:]}
        f = self.report["findings"][0]
        self.assertEqual(by_id[f["id"]][3], f["claim"])
        self.assertEqual(by_id[f["id"]][5], ";".join(f["evidence_ids"]))

    def test_csv_neutralizes_formulas(self):
        rep = copy.deepcopy(self.report)
        rep["findings"][0]["claim"] = '=HYPERLINK("http://evil.example","x")'
        rep["findings"][1]["claim"] = "+1+1"
        rep["findings"][2]["claim"] = "@SUM(A1)"
        rep["findings"][3]["basis"] = "-2"
        rows = list(csv.reader(io.StringIO(to_csv(rep), newline="")))
        self.assertEqual(rows[1][3], "'" + rep["findings"][0]["claim"])
        self.assertEqual(rows[2][3], "'+1+1")
        self.assertEqual(rows[3][3], "'@SUM(A1)")
        self.assertEqual(rows[4][4], "'-2")
        for row in rows:
            for cell in row:
                self.assertFalse(cell.startswith(("=", "+", "-", "@", "\t", "\r")), cell)

    # SARIF

    def test_sarif_structure(self):
        log = to_sarif(self.report)
        self.assertEqual(log["version"], "2.1.0")
        self.assertEqual(log["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertEqual(len(log["runs"]), 1)
        run_ = log["runs"][0]
        self.assertEqual(run_["tool"]["driver"]["name"], "NeonREA")
        self.assertEqual(run_["tool"]["driver"]["informationUri"], "https://github.com/Kadasiddha/neonrea")
        self.assertEqual(len(run_["results"]), len(self.report["findings"]))
        rule_ids = {r["id"] for r in run_["tool"]["driver"]["rules"]}
        for res, f in zip(run_["results"], self.report["findings"]):
            self.assertEqual(res["level"], "note")
            self.assertEqual(res["message"]["text"], f["claim"])
            self.assertEqual(res["ruleId"], f"neonrea/{f['category']}")
            self.assertIn(res["ruleId"], rule_ids)
            self.assertEqual(res["properties"]["evidence_ids"], f["evidence_ids"])
            for loc in res.get("locations", []):
                uri = loc["physicalLocation"]["artifactLocation"]["uri"]
                self.assertTrue(uri.startswith(("http://", "https://")) or not re.match(r"^[a-z]+:|/", uri), uri)
        self.assertEqual(run_["properties"]["unknowns"], self.report["unknowns"])
        self.assertEqual(json.loads(json.dumps(log)), log)

    def test_sarif_omits_unsafe_locations(self):
        rep = copy.deepcopy(self.report)
        eid = rep["findings"][0]["evidence_ids"][0]
        ev = next(e for e in rep["evidence"] if e["id"] == eid)
        for target in ("/etc/passwd", "file:///etc/passwd", "../outside.html", "javascript:alert(1)", "C:\\x"):
            ev["target"] = target
            res = to_sarif(rep)["runs"][0]["results"][0]
            uris = [loc["physicalLocation"]["artifactLocation"]["uri"] for loc in res.get("locations", [])]
            self.assertNotIn(target, uris)

    # Validation, redaction, CLI

    def test_invalid_report_refused(self):
        bad = copy.deepcopy(self.report)
        bad["findings"][0]["evidence_ids"] = ["E9999"]
        for fn in (to_html, to_csv, to_sarif):
            with self.subTest(fn=fn.__name__), self.assertRaises(ValueError):
                fn(bad)
        with self.assertRaises(ValueError):
            to_html({"schema_version": "x"})

    def test_exports_redact_again(self):
        rep = copy.deepcopy(self.report)
        rep["findings"][0]["claim"] = "leaked AKIAEXAMPLEFAKE12345 and person@example.com"
        for text in (to_html(rep), to_csv(rep), json.dumps(to_sarif(rep))):
            self.assertNotIn("AKIAEXAMPLEFAKE12345", text)
            self.assertNotIn("person@example.com", text)

    def test_cli_exports_without_planted_secrets(self):
        for fmt in ("html", "csv", "sarif"):
            with self.subTest(fmt=fmt):
                target = self.dir / f"out.{fmt}"
                code, out, err = self._cli("export", str(self.report_path), "--format", fmt, "--out", str(target))
                self.assertEqual(code, 0, err)
                self.assertEqual(out.strip(), str(target))
                raw = target.read_bytes()
                text = raw.decode("utf-8")
                for marker in FORBIDDEN:
                    self.assertNotIn(marker, text)
                if fmt == "csv":
                    self.assertNotIn(b"\r\r\n", raw)
                    with open(target, encoding="utf-8", newline="") as fh:
                        self.assertEqual(len(list(csv.reader(fh))), len(self.report["findings"]) + 1)
                if fmt == "sarif":
                    self.assertEqual(json.loads(text)["version"], "2.1.0")

    def test_cli_invalid_report_exit_1(self):
        bad = copy.deepcopy(self.report)
        del bad["findings"]
        bad_path = self.dir / "bad.json"
        bad_path.write_text(json.dumps(bad), encoding="utf-8")
        target = self.dir / "bad.html"
        code, _, err = self._cli("export", str(bad_path), "--format", "html", "--out", str(target))
        self.assertEqual(code, 1)
        self.assertIn("validation", err)
        self.assertFalse(target.exists())
        garbage = self.dir / "garbage.json"
        garbage.write_text("not json", encoding="utf-8")
        code, _, _ = self._cli("export", str(garbage), "--format", "csv", "--out", str(self.dir / "g.csv"))
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
