"""Vendored NeonSkydive evidence schemas, the JSON-Schema-subset validator, and the executor checks."""

import copy
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path

from helpers import LocalServer, Route, write_url_auth

from neonrea.cli import run
from neonrea.executor import (
    BUNDLE_SCHEMA,
    ExecutorError,
    build_plan,
    check_document_version,
    load_schema,
    schema_major,
    validate_bundle,
)
from neonrea.jsonschema_lite import SchemaError, Validator
from neonrea.scope import load_authorization

NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
SCHEMA_DIR = resources.files("neonrea") / "schemas" / "neonskydive"


def make_bundle() -> dict:
    """A document that follows evidence_bundle.v1.schema.json."""
    scope_id = "neonskydive:neonrea-auth:0123abcd"
    item = {
        "id": "E0001",
        "target": "http://127.0.0.1:9/",
        "observation_type": "automation_step",
        "observed_at": "2026-12-19T12:00:00+00:00",
        "source_timestamp": None,
        "summary": "navigate nav1: ok (navigated)",
        "reference": "receipts.jsonl#nav1@1",
        "data": {"action_type": "navigate", "status": "ok", "attempt": 1, "duration_ms": 12},
        "confidence": "observed",
        "limitations": ["Recorded by an automation executor, not an analyzer; no findings are implied."],
        "source": "neonskydive/fake",
        "permissions_scope": scope_id,
        "redactions": ["form_values", "secret_patterns"],
    }
    read = copy.deepcopy(item)
    read.update(id="E0002", reference="receipts.jsonl#read1@1", summary="read_text read1: ok")
    read["data"] = {"action_type": "read_text", "status": "ok", "untrusted_page_text": "PAGETEXTMARKER"}
    return {
        "schema": "neonskydive.evidence_bundle",
        "schema_version": 1,
        "tool": {"name": "neonskydive", "version": "0.1.0"},
        "generated_at": "2026-12-19T12:00:01+00:00",
        "scope": {"authorization_id": scope_id, "task_id": "neonrea-auth", "statement": "Plan-scoped automation run."},
        "run": {"status": "succeeded", "steps_executed": 2, "duration_ms": 40, "metrics": {"plan_hash": "0123abcd"}},
        "evidence": [item, read],
        "denials": [{"target": "http://127.0.0.1:9/x", "reason": "outside plan", "at": "2026-12-19T12:00:00+00:00"}],
    }


class ValidatorKeywords(unittest.TestCase):
    def ok(self, schema, value):
        self.assertEqual(Validator(schema).errors(value), [], (schema, value))

    def bad(self, schema, value):
        self.assertNotEqual(Validator(schema).errors(value), [], (schema, value))

    def test_type(self):
        self.ok({"type": "integer"}, 3)
        self.ok({"type": "integer"}, 3.0)
        self.bad({"type": "integer"}, 3.5)
        self.bad({"type": "integer"}, True)
        self.bad({"type": "number"}, False)
        self.ok({"type": "number"}, 2.5)
        self.ok({"type": "null"}, None)
        self.bad({"type": "string"}, None)
        self.ok({"type": ["string", "null"]}, None)
        self.ok({"type": "boolean"}, False)
        self.ok({"type": "array"}, [])
        self.bad({"type": "object"}, [])

    def test_required_properties_additional(self):
        schema = {"type": "object", "required": ["a"], "properties": {"a": {"type": "string"}}, "additionalProperties": False}
        self.ok(schema, {"a": "x"})
        self.bad(schema, {})
        self.bad(schema, {"a": 1})
        self.bad(schema, {"a": "x", "b": 1})
        open_schema = {"properties": {"a": {"type": "string"}}}
        self.ok(open_schema, {"a": "x", "b": 1})
        typed_extra = {"properties": {}, "additionalProperties": {"type": "integer"}}
        self.ok(typed_extra, {"b": 1})
        self.bad(typed_extra, {"b": "1"})

    def test_items(self):
        self.ok({"type": "array", "items": {"type": "string"}}, ["a", "b"])
        self.bad({"type": "array", "items": {"type": "string"}}, ["a", 1])

    def test_enum_and_const_are_json_equal(self):
        self.ok({"enum": ["a", 1]}, 1)
        self.bad({"enum": ["a", 1]}, True)
        self.bad({"enum": ["a", 1]}, "b")
        self.ok({"const": 1}, 1.0)
        self.bad({"const": 1}, True)
        self.bad({"const": False}, 0)
        self.ok({"const": {"a": [1]}}, {"a": [1]})
        self.bad({"const": "neonskydive"}, "neonskydive2")

    def test_minimum_maximum(self):
        self.ok({"minimum": 0, "maximum": 5}, 0)
        self.ok({"minimum": 0, "maximum": 5}, 5)
        self.bad({"minimum": 0}, -1)
        self.bad({"maximum": 5}, 5.1)
        self.ok({"minimum": 0}, "not a number")  # numeric keywords ignore other types

    def test_lengths(self):
        self.ok({"minLength": 2, "maxLength": 3}, "abc")
        self.bad({"minLength": 2}, "a")
        self.bad({"maxLength": 3}, "abcd")
        self.ok({"maxLength": 1}, "\U0001F600")  # counts code points

    def test_pattern_is_search_and_ascii(self):
        self.ok({"pattern": "^E\\d{4,}$"}, "E0001")
        self.bad({"pattern": "^E\\d{4,}$"}, "E00x1")
        self.bad({"pattern": "^\\d+$"}, "\u0661\u0662")  # Arabic-Indic digits are not \d in ECMA regex
        self.ok({"pattern": "b"}, "abc")

    def test_ref_to_defs(self):
        schema = {"$defs": {"id": {"type": "string", "pattern": "^x"}}, "type": "array", "items": {"$ref": "#/$defs/id"}}
        self.ok(schema, ["x1"])
        self.bad(schema, ["y1"])

    def test_any_of_and_one_of(self):
        self.ok({"anyOf": [{"type": "string"}, {"type": "integer"}]}, 1)
        self.bad({"anyOf": [{"type": "string"}, {"type": "integer"}]}, None)
        self.ok({"oneOf": [{"type": "integer"}, {"type": "string"}]}, 1)
        self.bad({"oneOf": [{"type": "integer"}, {"type": "number"}]}, 1)  # matches both
        self.bad({"oneOf": [{"type": "integer"}, {"type": "string"}]}, None)

    def test_boolean_schemas(self):
        self.ok({"properties": {"a": True}}, {"a": 1})
        self.bad({"properties": {"a": False}}, {"a": 1})

    def test_error_paths_are_reported(self):
        errors = Validator({"properties": {"a": {"items": {"type": "string"}}}}).errors({"a": ["x", 2]})
        self.assertEqual(len(errors), 1)
        self.assertIn("$.a[1]", errors[0])

    def test_unsupported_keywords_fail_at_load(self):
        for schema in (
            {"format": "date-time"},
            {"properties": {"a": {"minItems": 1}}},
            {"$defs": {"x": {"if": {}}}},
            {"items": {"patternProperties": {}}},
            {"anyOf": [{"not": {}}]},
            {"$ref": "https://example.invalid/other.json"},
            {"$ref": "#/$defs/missing"},
            {"pattern": "("},
            {"type": "float"},
            {"$schema": "http://json-schema.org/draft-07/schema#"},
            {"minLength": -1},
            {"anyOf": []},
            [],
        ):
            with self.assertRaises(SchemaError, msg=schema):
                Validator(schema)

    def test_self_referencing_schema_is_bounded(self):
        errors = Validator({"$ref": "#"}).errors(1)
        self.assertTrue(any("too deep" in e for e in errors))


class VendoredSchemas(unittest.TestCase):
    def test_every_vendored_schema_loads(self):
        files = sorted(p.name for p in SCHEMA_DIR.iterdir() if p.name.endswith(".json"))
        self.assertEqual(files, ["evidence_bundle.v1.schema.json"])
        for name in files:
            schema = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
            Validator(schema)
            self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")

    def test_bundle_schema_identity(self):
        validator = load_schema(BUNDLE_SCHEMA, 1)
        self.assertEqual(validator.id, "https://example.invalid/neonskydive/evidence_bundle/v1")
        self.assertEqual(validator.schema["properties"]["schema_version"], {"const": 1})

    def test_valid_bundle(self):
        info = validate_bundle(make_bundle())
        self.assertTrue(info["validated"])
        self.assertEqual((info["schema_version"], info["evidence_items"], info["denials"]), (1, 2, 1))
        self.assertEqual(info["step_statuses"], {"ok": 2})
        self.assertNotIn("PAGETEXTMARKER", json.dumps(info))

    def test_invalid_bundles_are_refused(self):
        mutations = [
            lambda b: b.pop("denials"),
            lambda b: b.update(extra=1),
            lambda b: b["tool"].update(name="other"),
            lambda b: b["run"].update(status="exploded"),
            lambda b: b["run"].update(steps_executed=-1),
            lambda b: b["scope"].update(authorization_id="someone-else"),
            lambda b: b["evidence"][0].update(id="X1"),
            lambda b: b["evidence"][0].update(observation_type="dom"),
            lambda b: b["evidence"][0].update(summary="x" * 301),
            lambda b: b["evidence"][0].update(reference="https://evil.example/"),
            lambda b: b["evidence"][0].update(source_timestamp="2026-01-01"),
            lambda b: b["evidence"][0]["data"].update(action_type="fill_password"),
            lambda b: b["evidence"][0]["data"].update(attempt=0),
            lambda b: b["evidence"][1]["data"].update(untrusted_page_text="y" * 601),
            lambda b: b["evidence"][0]["data"].update(form_value="hunter2"),
            lambda b: b["evidence"][0].update(confidence="inferred"),
            lambda b: b["denials"][0].pop("reason"),
            lambda b: b.update(generated_at="yesterday"),
        ]
        for i, mutate in enumerate(mutations):
            bundle = make_bundle()
            mutate(bundle)
            with self.assertRaises(ExecutorError, msg=f"mutation {i}"):
                validate_bundle(bundle)

    def test_unknown_major_version_refused(self):
        for version in (2, "2.0", 0):
            bundle = make_bundle()
            bundle["schema_version"] = version
            with self.assertRaises(ExecutorError) as ctx:
                validate_bundle(bundle)
            self.assertIn("unsupported", str(ctx.exception))
        bundle = make_bundle()
        bundle["schema_version"] = "1.3"  # a minor version is not a new contract, but schema v1 pins the integer
        with self.assertRaises(ExecutorError):
            validate_bundle(bundle)
        for bad in ({"schema_version": True}, {"schema_version": "v1"}, {"schema_version": None}):
            with self.assertRaises(ExecutorError):
                schema_major(bad, "bundle")
        bundle = make_bundle()
        del bundle["schema_version"]
        with self.assertRaises(ExecutorError):
            validate_bundle(bundle)
        with self.assertRaises(ExecutorError):
            validate_bundle({**make_bundle(), "schema": "other.bundle"})
        with self.assertRaises(ExecutorError):
            validate_bundle([])

    def test_receipt_and_result_versions(self):
        check_document_version({"action_id": "a"}, "receipt")
        check_document_version({"schema_version": 1}, "receipt")
        check_document_version({"version": "0.3.0"}, "result")  # a tool version is not a schema version
        with self.assertRaises(ExecutorError):
            check_document_version({"schema_version": 2}, "receipt")
        with self.assertRaises(ExecutorError):
            check_document_version({"schema_version": "2.1"}, "result")

    def test_plan_is_v1_and_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = load_authorization(write_url_auth(Path(tmp), "http://127.0.0.1:9"), NOW)
        plan = build_plan(scope, ["/"], "t1")
        self.assertEqual(plan["schema_version"], 1)
        self.assertEqual(sorted(plan), ["actions", "allowed_origins", "max_steps", "schema_version", "task_id", "timeout_s"])
        self.assertEqual({a["type"] for a in plan["actions"]}, {"navigate", "read_text"})


FAKE_SKYDIVE = r'''#!{python}
import json, sys
from pathlib import Path
MODE = {mode!r}
BUNDLE = json.loads({bundle!r})
cmd = sys.argv[1]
if cmd == "validate":
    sys.exit(0)
if cmd == "run":
    plan = json.loads(Path(sys.argv[2]).read_text())
    out = Path(sys.argv[sys.argv.index("--out") + 1])
    out.mkdir(parents=True)
    with (out / "receipts.jsonl").open("w") as f:
        for a in plan["actions"]:
            r = {{"action_id": a["action_id"], "type": a["type"], "status": "ok", "evidence": {{"untrusted_page_text": "PAGETEXTMARKER"}}}}
            if MODE == "receipt_v2":
                r["schema_version"] = 2
            f.write(json.dumps(r) + "\n")
    (out / "result.json").write_text(json.dumps({{"task_id": plan["task_id"], "status": "succeeded"}}))
    sys.exit(0)
if cmd == "export-neonrea":
    if MODE == "no_export":
        print("unknown command", file=sys.stderr)
        sys.exit(2)
    out = Path(sys.argv[sys.argv.index("--out") + 1])
    if MODE == "v2":
        BUNDLE["schema_version"] = 2
    elif MODE == "invalid":
        BUNDLE["evidence"][0]["data"]["form_value"] = "hunter2"
    elif MODE == "not_json":
        out.write_text("{{not json")
        sys.exit(0)
    out.write_text(json.dumps(BUNDLE))
    sys.exit(0)
sys.exit(2)
'''


@unittest.skipIf(os.name == "nt", "stand-in CLI uses a POSIX shebang")
class NeonSkydiveEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def analyze(self, mode):
        exe = self.dir / "neonskydive"
        exe.write_text(FAKE_SKYDIVE.format(python=sys.executable, mode=mode, bundle=json.dumps(make_bundle())), encoding="utf-8")
        exe.chmod(0o755)
        with LocalServer({"/": Route(200, "<title>x</title>")}) as server:
            auth = write_url_auth(self.dir, server.origin, respect_robots=False)
            return run(auth, self.dir / "out", now=NOW, executor=str(exe), executor_adapter="fake")

    def summary(self, report):
        return next(e for e in report["evidence"] if e["source"] == "external_executor.cli" and "exit_code" in e["data"])

    def test_valid_bundle_is_recorded(self):
        report = self.analyze("valid")
        ev = self.summary(report)
        bundle = ev["data"]["evidence_bundle"]
        self.assertTrue(bundle["validated"])
        self.assertEqual(bundle["schema_version"], 1)
        self.assertEqual(bundle["schema_id"], "https://example.invalid/neonskydive/evidence_bundle/v1")
        self.assertEqual(ev["data"]["executor"], "neonskydive")
        self.assertIn("NeonSkydive (optional executor)", ev["summary"])
        self.assertIn("validated against", ev["summary"])
        self.assertNotIn("PAGETEXTMARKER", (self.dir / "out" / "report.json").read_text(encoding="utf-8"))

    def test_executor_without_export_still_works(self):
        ev = self.summary(self.analyze("no_export"))
        self.assertFalse(ev["data"]["evidence_bundle"]["validated"])
        self.assertTrue(any("not schema-validated" in lim for lim in ev["limitations"]))

    def test_unknown_major_version_stops_the_run(self):
        with self.assertRaises(ExecutorError) as ctx:
            self.analyze("v2")
        self.assertIn("schema_version 2", str(ctx.exception))
        self.assertFalse((self.dir / "out" / "report.json").exists())

    def test_invalid_bundle_stops_the_run(self):
        for mode in ("invalid", "not_json"):
            with self.assertRaises(ExecutorError, msg=mode):
                self.analyze(mode)

    def test_unknown_receipt_version_stops_the_run(self):
        with self.assertRaises(ExecutorError):
            self.analyze("receipt_v2")


if __name__ == "__main__":
    unittest.main()
