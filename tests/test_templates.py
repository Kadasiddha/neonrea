"""Suggestion templates: shape, selection and independence guards."""

import re
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from neonrea.cli import run
from neonrea.report import render_markdown, validate_report
from neonrea.templates import CATEGORIES, TEMPLATES, placeholders, select

ROOT = Path(__file__).resolve().parents[1]
AUTH = ROOT / "fixtures" / "authorization.json"
NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
KNOWN_GROUPS = {"nav", "layout", "forms", "auth", "a11y", "deps", "http_headers", "client_render", "architecture"}
KNOWN_PLACEHOLDERS = {"page_count"}

# Verbs that would turn advice into reproduction instructions. Each occurrence is
# allowed only if its clause (text since the previous . ; : or start) is negated.
RISKY = re.compile(r"\b(cop(?:y|ies|ying)|replicat\w*|clon\w*|mirror\w*|imitat\w*|reproduc\w*|reuse\w*)\b", re.I)
NEGATION = re.compile(r"\b(not|never|no|don't|avoid|without)\b", re.I)


def _texts(t):
    return [t.title, t.detail, *t.checklist]


class TemplateShape(unittest.TestCase):
    def test_fields_complete(self):
        for t in TEMPLATES:
            with self.subTest(id=t.id):
                self.assertTrue(t.title.strip())
                self.assertTrue(t.detail.strip())
                self.assertTrue(3 <= len(t.checklist) <= 5)
                self.assertTrue(all(isinstance(c, str) and c.strip() for c in t.checklist))
                self.assertIn(t.category, CATEGORIES)
                self.assertTrue(t.triggers)
                self.assertTrue(set(t.triggers) <= KNOWN_GROUPS, t.triggers)
                self.assertRegex(t.id, r"^[a-z0-9]+\.[a-z0-9-]+$")
                self.assertTrue(placeholders(t.detail) <= KNOWN_PLACEHOLDERS)

    def test_ids_unique(self):
        ids = [t.id for t in TEMPLATES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_no_reproduction_instructions(self):
        for t in TEMPLATES:
            for text in _texts(t):
                self.assertNotIn("clone the", text.lower())
                for m in RISKY.finditer(text):
                    clause = re.split(r"[.;:]", text[: m.start()])[-1]
                    with self.subTest(id=t.id, word=m.group(0)):
                        self.assertRegex(clause, NEGATION, f"un-negated '{m.group(0)}' in {t.id}: {text!r}")

    def test_guard_catches_imperative(self):
        text = "Copy the observed layout."
        m = RISKY.search(text)
        self.assertIsNotNone(m)
        self.assertIsNone(NEGATION.search(re.split(r"[.;:]", text[: m.start()])[-1]))

    def test_render_detail_fills_and_tolerates_missing(self):
        t = next(t for t in TEMPLATES if "page_count" in placeholders(t.detail))
        self.assertIn("7 page(s)", t.render_detail({"page_count": 7}))
        self.assertNotIn("{", t.render_detail({}))


class Selector(unittest.TestCase):
    def test_empty_groups_select_nothing(self):
        self.assertEqual(select({}, {}), [])
        self.assertEqual(select({k: [] for k in KNOWN_GROUPS}, {}), [])

    def test_unknown_keys_ignored(self):
        base = select({"nav": ["F001"]}, {})
        extra = select({"nav": ["F001"], "repo_licenses": ["F099"], "something_else": ["F098"]}, {})
        self.assertEqual([(t.id, b) for t, b in base], [(t.id, b) for t, b in extra])
        for _, based_on in extra:
            self.assertNotIn("F099", based_on)

    def test_order_and_dedup(self):
        groups = {"nav": ["F001"], "architecture": ["F005", "F001"], "forms": ["F003"]}
        result = select(groups, {})
        ids = [t.id for t, _ in result]
        self.assertEqual(ids, [t.id for t in TEMPLATES if t.id in ids])
        self.assertEqual(ids, sorted(ids, key=[t.id for t in TEMPLATES].index))
        obs = dict((t.id, b) for t, b in result)
        self.assertEqual(obs["ops.route-tests-observability"], ["F001", "F005"])
        self.assertEqual(select(groups, {}), result)  # deterministic

    def test_cites_only_given_ids(self):
        groups = {k: [f"F{i:03d}"] for i, k in enumerate(sorted(KNOWN_GROUPS), 1)}
        given = {f for v in groups.values() for f in v}
        for t, based_on in select(groups, {}):
            self.assertTrue(based_on)
            self.assertTrue(set(based_on) <= given)
            self.assertTrue(set(based_on) <= {f for k in t.triggers for f in groups[k]})


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls.tmp.name)
        cls.report = run(AUTH, cls.out, now=NOW)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_suggestions_from_templates(self):
        finding_ids = {f["id"] for f in self.report["findings"]}
        template_ids = {t.id for t in TEMPLATES}
        sugg = self.report["suggestions"]
        self.assertTrue(sugg)
        for s in sugg:
            with self.subTest(id=s["id"]):
                self.assertIn(s["template_id"], template_ids)
                self.assertIn(s["category"], CATEGORIES)
                self.assertTrue(s["checklist"])
                self.assertTrue(s["based_on"])
                self.assertTrue(set(s["based_on"]) <= finding_ids)
        got = {s["template_id"] for s in sugg}
        # The fixture has forms with a password field.
        self.assertTrue({"ia.own-routes", "forms.server-validation", "auth.vetted-library", "privacy.data-minimization"} <= got)
        self.assertEqual([s["id"] for s in sugg], [f"S{i:02d}" for i in range(1, len(sugg) + 1)])
        self.assertEqual(validate_report(self.report), [])

    def test_markdown_shows_category_and_checklist(self):
        md = (self.out / "report.md").read_text(encoding="utf-8")
        first = self.report["suggestions"][0]
        self.assertIn(f"[{first['category']}]", md)
        self.assertIn(f"  - {first['checklist'][0]}", md)

    def test_validate_checklist_type(self):
        import copy

        r = copy.deepcopy(self.report)
        r["suggestions"][0]["checklist"] = "not a list"
        self.assertTrue(any("checklist" in e for e in validate_report(r)))
        r["suggestions"][0]["checklist"] = ["ok", 3]
        self.assertTrue(any("checklist" in e for e in validate_report(r)))
        # Legacy suggestions without the new fields still validate and render.
        for s in r["suggestions"]:
            for k in ("checklist", "category", "template_id"):
                s.pop(k, None)
        self.assertEqual(validate_report(r), [])
        self.assertIn("## Independent implementation suggestions", render_markdown(r))


if __name__ == "__main__":
    unittest.main()
