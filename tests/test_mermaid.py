"""Mermaid architecture diagram export (flowchart and Markdown-fenced variant)."""

import copy
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from neonrea.cli import main, run
from neonrea.export import MERMAID_MAX_NODES, _mm_label, to_markdown_mermaid, to_mermaid

from test_integration import AUTH, FORBIDDEN, NOW

ROOT = Path(__file__).resolve().parents[1]
REPO_AUTH = ROOT / "fixtures" / "repo_authorization.json"
NODE_LINE = re.compile(r'^\s*(n\d+)(\[|\(|\[\(|\{\{)"([^"]*)"(\]|\)|\)\]|\}\})$')
EDGE_LINE = re.compile(r"^(n\d+) (-->|-\.->|-\.-x) (n\d+)$")
MALICIOUS = 'x"] --> evil["pwn"]\nclick n1 "javascript:alert(1)" | `code` <b>&#; %%{init}%%'


def structure(text):
    """Every line is a known construct: header, comment, subgraph/end, node or edge."""
    nodes, edges = {}, []
    lines = text.splitlines()
    assert lines[0] == "flowchart LR", lines[0]
    for line in lines[1:]:
        if line.startswith("%% "):
            assert "%%{" not in line
            continue
        if re.fullmatch(r'subgraph g\d+\["[^"]*"\]', line) or line == "end":
            continue
        m = NODE_LINE.match(line)
        if m:
            nodes[m.group(1)] = m.group(3)
            continue
        m = EDGE_LINE.match(line)
        assert m, f"unexpected line: {line!r}"
        edges.append((m.group(1), m.group(3)))
    return nodes, edges


class MermaidExport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.report = run(AUTH, cls.dir / "fixture", now=NOW)
        cls.repo_report = run(REPO_AUTH, cls.dir / "repo", now=NOW)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_fixture_report_pages_links_and_hosts(self):
        text = to_mermaid(self.report)
        nodes, edges = structure(text)
        labels = set(nodes.values())
        for page in ("index.html", "about.html", "contact.html", "login.html"):
            self.assertIn(page, labels)
        self.assertIn("archive.html (linked, not observed)", labels)
        self.assertTrue(any(lbl.startswith("https://docs.example.org") for lbl in labels))
        self.assertIn('subgraph g', text)
        self.assertEqual(sorted(nodes), sorted(f"n{i}" for i in range(1, len(nodes) + 1)))
        ids = {v: k for k, v in nodes.items()}
        self.assertIn((ids["index.html"], ids["about.html"]), edges)
        self.assertIn(("n1", ids["index.html"]), edges)  # root -> entry page
        self.assertTrue(all(a in nodes and b in nodes for a, b in edges))
        nav = next(e for e in self.report["evidence"] if e["observation_type"] == "navigation" and "pages" in e["data"])
        self.assertIn(nav["id"], text)
        for secret in FORBIDDEN:
            self.assertNotIn(secret, text)

    def test_repo_component_view(self):
        nodes, edges = structure(to_mermaid(self.repo_report))
        labels = set(nodes.values())
        self.assertTrue(nodes["n1"].startswith("repository: "))
        for expected in ("src/", "tests/ (tests)", ".github/workflows/ci.yml", "LICENSE (MIT)", "npm ecosystem", "python ecosystem"):
            self.assertIn(expected, labels)
        self.assertTrue(any(lbl.startswith("package.json (npm,") for lbl in labels))
        ids = {v: k for k, v in nodes.items()}
        manifest = next(k for k, v in nodes.items() if v.startswith("package.json"))
        self.assertIn((manifest, ids["npm ecosystem"]), edges)

    def test_labels_are_escaped(self):
        rep = copy.deepcopy(self.report)
        nav = next(e for e in rep["evidence"] if e["observation_type"] == "navigation" and "pages" in e["data"])
        nav["data"]["pages"].append(MALICIOUS)
        nav["data"]["edges"].append(f"index.html -> {MALICIOUS}")
        rep["scope"]["root"] = MALICIOUS
        text = to_mermaid(rep)
        nodes, _ = structure(text)  # still parses line by line: nothing broke out of a label
        self.assertNotIn("evil[", text)
        self.assertFalse(any(line.startswith("click") for line in text.splitlines()))
        self.assertNotIn("%%{", text)
        for label in nodes.values():
            # Only safe characters remain; everything else is a numeric entity such as #34;
            self.assertRegex(label, r"^(?:[A-Za-z0-9 ._/:,()+=?~-]|#\d+;)*$")
        self.assertTrue(any("#34;" in v and "#124;" in v and "#96;" in v and "#60;" in v for v in nodes.values()))
        self.assertEqual(_mm_label('a"b'), "a#34;b")
        self.assertEqual(_mm_label("a|b<c>`d"), "a#124;b#60;c#62;#96;d")
        self.assertEqual(_mm_label("line1\nline2"), "line1 line2")
        self.assertEqual(_mm_label("#"), "#35;")
        self.assertEqual(_mm_label(None), "(empty)")
        self.assertTrue(_mm_label("x" * 500).endswith("..."))

    def test_secrets_are_redacted_again(self):
        rep = copy.deepcopy(self.report)
        nav = next(e for e in rep["evidence"] if e["observation_type"] == "navigation" and "pages" in e["data"])
        nav["data"]["pages"].append("notes.html?token=SUPERSECRET123")
        nav["data"]["pages"].append("ghp_FAKEFAKEFAKEFAKEFAKEFAKE1234")
        text = to_mermaid(rep)
        self.assertNotIn("SUPERSECRET123", text)
        self.assertNotIn("ghp_FAKE", text)

    def test_node_cap(self):
        rep = copy.deepcopy(self.report)
        nav = next(e for e in rep["evidence"] if e["observation_type"] == "navigation" and "pages" in e["data"])
        nav["data"]["pages"] += [f"p{i:03d}.html" for i in range(200)]
        nav["data"]["edges"] += [f"index.html -> p{i:03d}.html" for i in range(200)]
        nodes, edges = structure(to_mermaid(rep))
        self.assertEqual(len(nodes), MERMAID_MAX_NODES)
        more = [v for v in nodes.values() if v.startswith("+")]
        self.assertEqual(len(more), 1)
        self.assertTrue(int(more[0][1:].split()[0]) > 140)
        self.assertTrue(all(a in nodes and b in nodes for a, b in edges))

    def test_invalid_report_refused(self):
        with self.assertRaises(ValueError):
            to_mermaid({"schema_version": "x"})
        with self.assertRaises(ValueError):
            to_mermaid([])

    def test_markdown_fence(self):
        md = to_markdown_mermaid(self.report)
        self.assertTrue(md.startswith("# NeonREA architecture view: "))
        self.assertEqual(md.count("```"), 2)
        body = md.split("```mermaid\n", 1)[1].rsplit("```", 1)[0]
        self.assertEqual(body, to_mermaid(self.report))

    def test_cli_exports(self):
        src = self.dir / "fixture" / "report.json"
        out = self.dir / "exp" / "arch.mmd"
        code, stdout, _ = self._cli("export", str(src), "--format", "mermaid", "--out", str(out))
        self.assertEqual(code, 0)
        self.assertEqual(out.read_text(encoding="utf-8"), to_mermaid(self.report))
        md = self.dir / "exp" / "arch.md"
        code, _, _ = self._cli("export", str(src), "--format", "markdown-mermaid", "--out", str(md))
        self.assertEqual(code, 0)
        self.assertIn("```mermaid", md.read_text(encoding="utf-8"))
        bad = self.dir / "bad.json"
        bad.write_text(json.dumps({"schema_version": "nope"}), encoding="utf-8")
        code, _, err = self._cli("export", str(bad), "--format", "mermaid", "--out", str(self.dir / "x.mmd"))
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertFalse((self.dir / "x.mmd").exists())
        with self.assertRaises(SystemExit):
            self._cli("export", str(src), "--format", "graphviz", "--out", str(self.dir / "x.dot"))


if __name__ == "__main__":
    unittest.main()
