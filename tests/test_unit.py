import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from neonrea.observe_fixture import parse_html
from neonrea.redact import redact, redact_text
from neonrea.report import validate_report
from neonrea.scope import AuthorizationError, load_authorization

NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)


def write_auth(folder: Path, **overrides) -> Path:
    (folder / "site").mkdir(exist_ok=True)
    data = {
        "id": "a1",
        "owner": "tester",
        "statement": "test",
        "target": {"kind": "local_fixture", "root": "site", "deny_paths": ["private/*"]},
        "granted_at": "2026-12-01T00:00:00Z",
        "expires_at": "2027-01-01T00:00:00Z",
        "allowed_observations": ["dom", "navigation", "resource_metadata"],
    }
    data.update(overrides)
    path = folder / "auth.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_valid_scope_checks(self):
        scope = load_authorization(write_auth(self.dir), NOW)
        self.assertTrue(scope.check("index.html").allowed)
        self.assertTrue(scope.check("a/b.html").allowed)
        for bad in ("../outside.html", "a/../../x", "https://evil.example/x", "//evil.example/x", "private/key.html", "file:///etc/passwd"):
            with self.subTest(bad=bad):
                self.assertFalse(scope.check(bad).allowed)

    def test_expired_and_not_yet_valid(self):
        with self.assertRaises(AuthorizationError):
            load_authorization(write_auth(self.dir, expires_at="2026-12-18T00:00:00Z"), NOW)
        with self.assertRaises(AuthorizationError):
            load_authorization(write_auth(self.dir, granted_at="2026-12-20T00:00:00Z"), NOW)

    def test_missing_fields_and_unsupported_kinds(self):
        with self.assertRaises(AuthorizationError):
            load_authorization(write_auth(self.dir, statement=""), NOW)
        with self.assertRaises(AuthorizationError):
            load_authorization(write_auth(self.dir, target={"kind": "public_url", "root": "site"}), NOW)
        with self.assertRaises(AuthorizationError):
            load_authorization(write_auth(self.dir, allowed_observations=["dom", "port_scan"]), NOW)
        with self.assertRaises(AuthorizationError):
            load_authorization(write_auth(self.dir, granted_at="2026-12-01T00:00:00"), NOW)


class RedactionTests(unittest.TestCase):
    def test_secret_patterns(self):
        cases = {
            "key AKIAABCDEFGHIJKLMNOP here": "AWS_KEY",
            "Authorization: Bearer abcdefghijklmnop1234": "BEARER",
            "/x?token=abcd1234efgh": "SECRET",
            "ghp_abcdefghijklmnopqrstuvwxyz12": "GITHUB_TOKEN",
            "sk_live_abcdefghijklmn": "API_KEY",
            "mail me@example.com": "EMAIL",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U": "JWT",
            "card 4111 1111 1111 1111": "CARD",
            "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----": "PRIVATE_KEY",
        }
        for text, kind in cases.items():
            with self.subTest(kind=kind):
                out, kinds = redact_text(text)
                self.assertIn(kind, kinds)
                self.assertIn("[REDACTED:", out)

    def test_benign_text_untouched(self):
        for text in ("2026-12-19T12:00:00+00:00", "Local script assets/app.js: 187 bytes", "4/4 page(s) contain <nav>"):
            with self.subTest(text=text):
                self.assertEqual(redact_text(text), (text, []))

    def test_nested(self):
        out, kinds = redact({"a": ["x password=hunter22"], "b": 3})
        self.assertNotIn("hunter22", json.dumps(out))
        self.assertEqual(out["b"], 3)
        self.assertEqual(kinds, {"SECRET"})


class ParserTests(unittest.TestCase):
    def test_form_values_never_recorded(self):
        page = parse_html('<form method="POST"><input type="password" name="p" value="topsecret"><input name="q" value="v"></form>')
        dump = json.dumps(page.forms)
        self.assertNotIn("topsecret", dump)
        self.assertTrue(page.forms[0]["fields"][0]["sensitive"])
        self.assertTrue(page.forms[0]["fields"][0]["value_preset"])
        self.assertEqual(page.forms[0]["method"], "post")

    def test_inline_script_hashed_not_copied(self):
        page = parse_html("<script>var SECRET_CODE = 1;</script>")
        self.assertNotIn("SECRET_CODE", json.dumps(page.scripts))
        self.assertEqual(page.scripts[0]["inline_bytes"], len("var SECRET_CODE = 1;"))
        self.assertEqual(len(page.scripts[0]["inline_sha256"]), 64)

    def test_empty_mount_container(self):
        page = parse_html('<div id="root"></div><div id="full"><p>x</p></div><div id="app"/>')
        self.assertEqual(sorted(page.empty_containers), ["app", "root"])

    def test_malformed_html_does_not_crash(self):
        page = parse_html("<html><body><a href='x.html'>unclosed <div><form><input type=text")
        self.assertIsNotNone(page)


class SchemaTests(unittest.TestCase):
    def base(self):
        return {
            "schema_version": "neonrea.report/0.1",
            "generated_at": "t",
            "observed_at": "t",
            "scope": {"authorization_id": "a1"},
            "policy": [],
            "evidence": [
                {"id": "E0001", "target": "i", "observation_type": "dom", "observed_at": "t", "summary": "s", "reference": "r", "confidence": "observed", "limitations": [], "source": "x", "permissions_scope": "a1"}
            ],
            "denials": [],
            "findings": [{"id": "F001", "category": "c", "claim": "c", "confidence": "observed", "evidence_ids": ["E0001"]}],
            "unknowns": [],
            "suggestions": [{"id": "S01", "title": "t", "detail": "d", "based_on": ["F001"]}],
        }

    def test_valid(self):
        self.assertEqual(validate_report(self.base()), [])

    def test_rejects_ungrounded_and_unbased(self):
        r = self.base()
        r["findings"].append({"id": "F002", "claim": "x", "confidence": "inferred", "evidence_ids": ["E9999"]})
        r["findings"].append({"id": "F003", "claim": "x", "confidence": "unknown", "evidence_ids": []})
        r["suggestions"][0]["based_on"] = ["F404"]
        r["evidence"][0]["permissions_scope"] = "other"
        errors = "\n".join(validate_report(r))
        for fragment in ("missing evidence E9999", "has no basis", "must be observed or inferred", "cites no evidence", "missing finding F404", "not bound"):
            self.assertIn(fragment, errors)


if __name__ == "__main__":
    unittest.main()
