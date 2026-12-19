"""A small, stdlib-only validator for the subset of JSON Schema (draft 2020-12) NeonREA needs.

Supported assertion keywords: type, required, properties, additionalProperties, items, enum,
const, minimum, maximum, minLength, maxLength, pattern, anyOf, oneOf and $ref to a JSON pointer
inside the same document (for example "#/$defs/evidence"). Annotation keywords ($schema, $id,
title, description, $comment, default, examples) and $defs are accepted.

Any other keyword raises SchemaError when the schema is loaded (fail closed), so a vendored
schema that starts using an unsupported feature is noticed instead of silently accepted.
Patterns use Python's `re` with re.ASCII, close to ECMA-262 for the patterns used here.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
ASSERTIONS = frozenset({
    "type", "required", "properties", "additionalProperties", "items", "enum", "const",
    "minimum", "maximum", "minLength", "maxLength", "pattern", "anyOf", "oneOf", "$ref",
})
ANNOTATIONS = frozenset({"$schema", "$id", "title", "description", "$comment", "default", "examples", "$defs"})
TYPES = frozenset({"null", "boolean", "object", "array", "number", "integer", "string"})
MAX_DEPTH = 64
MAX_ERRORS = 50


class SchemaError(ValueError):
    """The schema itself is malformed or uses an unsupported keyword."""


def _is_type(value: Any, name: str) -> bool:
    if name == "null":
        return value is None
    if name == "boolean":
        return isinstance(value, bool)
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if isinstance(value, bool):
        return False
    if name == "integer":
        return isinstance(value, int) or (isinstance(value, float) and value.is_integer())
    return isinstance(value, (int, float))  # number


def _json_equal(a: Any, b: Any) -> bool:
    """JSON equality: booleans never equal numbers, 1 equals 1.0."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    return type(a) is type(b) and a == b


def _pointer(path: list[str | int]) -> str:
    return "$" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in path)


class Validator:
    def __init__(self, schema: dict[str, Any]):
        if not isinstance(schema, dict):
            raise SchemaError("schema root must be an object")
        declared = schema.get("$schema")
        if declared is not None and declared != DRAFT_2020_12:
            raise SchemaError(f"unsupported $schema dialect: {declared!r}")
        self.schema = schema
        self.id = schema.get("$id")
        self._patterns: dict[str, re.Pattern[str]] = {}
        self._check(schema, "#")

    @classmethod
    def from_file(cls, path: str | Path) -> Validator:
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    # Load-time checks

    def _resolve(self, ref: Any) -> Any:
        if not isinstance(ref, str) or not ref.startswith("#"):
            raise SchemaError(f"only local $ref values are supported: {ref!r}")
        node: Any = self.schema
        for raw in [p for p in ref[1:].split("/") if p != ""] if ref != "#" else []:
            part = raw.replace("~1", "/").replace("~0", "~")
            if not isinstance(node, dict) or part not in node:
                raise SchemaError(f"unresolvable $ref: {ref}")
            node = node[part]
        if not isinstance(node, (dict, bool)):
            raise SchemaError(f"$ref does not point to a schema: {ref}")
        return node

    def _check(self, node: Any, where: str) -> None:
        if isinstance(node, bool):
            return
        if not isinstance(node, dict):
            raise SchemaError(f"{where}: schema must be an object or boolean")
        unknown = set(node) - ASSERTIONS - ANNOTATIONS
        if unknown:
            raise SchemaError(f"{where}: unsupported keyword(s): {', '.join(sorted(unknown))}")
        t = node.get("type")
        if t is not None:
            names = t if isinstance(t, list) else [t]
            if not names or any(n not in TYPES for n in names):
                raise SchemaError(f"{where}: invalid type {t!r}")
        if "required" in node and not (isinstance(node["required"], list) and all(isinstance(k, str) for k in node["required"])):
            raise SchemaError(f"{where}: required must be a list of strings")
        if "enum" in node and not isinstance(node["enum"], list):
            raise SchemaError(f"{where}: enum must be a list")
        for key in ("minimum", "maximum"):
            if key in node and (isinstance(node[key], bool) or not isinstance(node[key], (int, float))):
                raise SchemaError(f"{where}: {key} must be a number")
        for key in ("minLength", "maxLength"):
            if key in node and (isinstance(node[key], bool) or not isinstance(node[key], int) or node[key] < 0):
                raise SchemaError(f"{where}: {key} must be a non-negative integer")
        if "pattern" in node:
            if not isinstance(node["pattern"], str):
                raise SchemaError(f"{where}: pattern must be a string")
            try:
                self._patterns[node["pattern"]] = re.compile(node["pattern"], re.ASCII)
            except re.error as exc:
                raise SchemaError(f"{where}: invalid pattern: {exc}") from exc
        if "properties" in node:
            if not isinstance(node["properties"], dict):
                raise SchemaError(f"{where}: properties must be an object")
            for name, sub in node["properties"].items():
                self._check(sub, f"{where}/properties/{name}")
        for key in ("additionalProperties", "items"):
            if key in node:
                self._check(node[key], f"{where}/{key}")
        for key in ("anyOf", "oneOf"):
            if key in node:
                if not isinstance(node[key], list) or not node[key]:
                    raise SchemaError(f"{where}: {key} must be a non-empty list")
                for i, sub in enumerate(node[key]):
                    self._check(sub, f"{where}/{key}/{i}")
        if "$defs" in node:
            if not isinstance(node["$defs"], dict):
                raise SchemaError(f"{where}: $defs must be an object")
            for name, sub in node["$defs"].items():
                self._check(sub, f"{where}/$defs/{name}")
        if "$ref" in node:
            self._resolve(node["$ref"])

    # Validation

    def errors(self, instance: Any) -> list[str]:
        out: list[str] = []
        self._validate(instance, self.schema, [], out, 0)
        return out[:MAX_ERRORS]

    def is_valid(self, instance: Any) -> bool:
        return not self.errors(instance)

    def _validate(self, value: Any, schema: Any, path: list[str | int], out: list[str], depth: int) -> None:
        if len(out) >= MAX_ERRORS:
            return
        where = _pointer(path)
        if depth > MAX_DEPTH:
            out.append(f"{where}: schema nesting too deep")
            return
        if schema is True:
            return
        if schema is False:
            out.append(f"{where}: no value is allowed here")
            return
        if "$ref" in schema:
            self._validate(value, self._resolve(schema["$ref"]), path, out, depth + 1)
        if "type" in schema:
            names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(_is_type(value, n) for n in names):
                out.append(f"{where}: expected {' or '.join(names)}, got {type(value).__name__}")
                return
        if "const" in schema and not _json_equal(value, schema["const"]):
            out.append(f"{where}: must equal {json.dumps(schema['const'])}")
        if "enum" in schema and not any(_json_equal(value, v) for v in schema["enum"]):
            out.append(f"{where}: not one of the allowed values")
        if _is_type(value, "number"):
            if "minimum" in schema and value < schema["minimum"]:
                out.append(f"{where}: below minimum {schema['minimum']}")
            if "maximum" in schema and value > schema["maximum"]:
                out.append(f"{where}: above maximum {schema['maximum']}")
        if isinstance(value, str):
            if "minLength" in schema and len(value) < schema["minLength"]:
                out.append(f"{where}: shorter than {schema['minLength']} characters")
            if "maxLength" in schema and len(value) > schema["maxLength"]:
                out.append(f"{where}: longer than {schema['maxLength']} characters")
            if "pattern" in schema and not self._patterns[schema["pattern"]].search(value):
                out.append(f"{where}: does not match pattern")
        if isinstance(value, dict):
            for key in schema.get("required", []):
                if key not in value:
                    out.append(f"{where}: missing required property {key!r}")
            props = schema.get("properties", {})
            for key, item in value.items():
                if key in props:
                    self._validate(item, props[key], [*path, key], out, depth + 1)
                elif "additionalProperties" in schema:
                    extra = schema["additionalProperties"]
                    if extra is False:
                        out.append(f"{where}: unexpected property {str(key)[:60]!r}")
                    else:
                        self._validate(item, extra, [*path, key], out, depth + 1)
        if isinstance(value, list) and "items" in schema:
            for i, item in enumerate(value):
                self._validate(item, schema["items"], [*path, i], out, depth + 1)
        if "anyOf" in schema:
            if not any(not self._sub_errors(value, s, path, depth) for s in schema["anyOf"]):
                out.append(f"{where}: matches none of anyOf")
        if "oneOf" in schema:
            matches = sum(1 for s in schema["oneOf"] if not self._sub_errors(value, s, path, depth))
            if matches != 1:
                out.append(f"{where}: matches {matches} of oneOf (exactly 1 required)")

    def _sub_errors(self, value: Any, schema: Any, path: list[str | int], depth: int) -> list[str]:
        sub: list[str] = []
        self._validate(value, schema, path, sub, depth + 1)
        return sub
