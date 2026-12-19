"""Optional integration with NeonSkydive (optional executor) through its plan-v1 CLI contract.

NeonREA never imports executor code or shares a browser session with it. It writes a
read-only plan (navigate + read_text only), runs `<executor> validate` and `<executor> run`
in a temporary working directory, and converts the receipts into redacted evidence.
Page text from the executor is treated as untrusted data: only its length and hash are kept.

After the run NeonREA asks for `<executor> export-neonrea runs/<task_id> --out bundle.json`
and validates the bundle against the vendored, versioned NeonSkydive schema
(schemas/neonskydive/evidence_bundle.v1.schema.json). A bundle with an unknown major
schema_version, or one that fails validation, stops the run (fail closed). An executor
without the export command still works; the evidence then says the bundle was unavailable.

Contract (see README, "External executor contract"): exit codes 0 ok/dry-run, 1 failed, 2 invalid
plan/args, 3 policy denied, 4 limits, 5 needs review; evidence in
runs/<task_id>/{receipts.jsonl,result.json}.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tempfile
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from .evidence import EvidenceStore
from .observe_fixture import sanitize_url
from .jsonschema_lite import Validator
from .scope import AuthorizationError, UrlScope

SOURCE = "external_executor.cli"
EXIT_CODES = {0: "ok", 1: "failed", 2: "invalid plan or arguments", 3: "policy denied", 4: "limits reached", 5: "needs human review"}
RECEIPT_FIELDS = ("action_id", "type", "status", "reason", "risk", "duration_ms")
TEXT_KEYS = ("text", "untrusted_page_text", "page_text")
EXECUTOR_NAME = "NeonSkydive (optional executor)"
BUNDLE_SCHEMA = "neonskydive.evidence_bundle"
# Supported major schema versions per document kind -> vendored schema file.
SCHEMA_FILES = {(BUNDLE_SCHEMA, 1): "evidence_bundle.v1.schema.json"}
PLAN_SCHEMA_VERSION = 1
MAX_BUNDLE_BYTES = 5_000_000


class ExecutorError(RuntimeError):
    pass


@lru_cache(maxsize=None)
def load_schema(name: str, major: int) -> Validator:
    """Load a vendored NeonSkydive schema; raises ExecutorError for unsupported versions."""
    file = SCHEMA_FILES.get((name, major))
    if file is None:
        supported = sorted(v for n, v in SCHEMA_FILES if n == name)
        raise ExecutorError(f"{EXECUTOR_NAME}: unsupported {name} schema_version {major}; NeonREA supports {supported or 'none'}")
    text = (resources.files("neonrea") / "schemas" / "neonskydive" / file).read_text(encoding="utf-8")
    return Validator(json.loads(text))


def schema_major(doc: dict[str, Any], kind: str, keys: tuple[str, ...] = ("schema_version", "version")) -> int | None:
    """The major version from `schema_version` (or `version`); None when the document has neither."""
    for key in keys:
        if key in doc:
            raw = doc[key]
            if isinstance(raw, int) and not isinstance(raw, bool):
                return raw
            if isinstance(raw, str) and re.fullmatch(r"\d+(?:\.\d+){0,2}", raw):
                return int(raw.split(".")[0])
            raise ExecutorError(f"{EXECUTOR_NAME}: {kind} has an unreadable {key}")
    return None


def check_document_version(doc: dict[str, Any], kind: str, supported: int = 1) -> None:
    """Receipts and results carry no version in published NeonSkydive; if one appears it must be known."""
    # Only `schema_version` here: a plain `version` in a result may be the tool's own version.
    major = schema_major(doc, kind, ("schema_version",))
    if major is not None and major != supported:
        raise ExecutorError(f"{EXECUTOR_NAME}: unsupported {kind} schema_version {major}; NeonREA supports {supported}")


def validate_bundle(bundle: Any) -> dict[str, Any]:
    """Validate an evidence bundle against its versioned schema; return a safe summary of it."""
    if not isinstance(bundle, dict):
        raise ExecutorError(f"{EXECUTOR_NAME}: evidence bundle is not a JSON object")
    if bundle.get("schema") != BUNDLE_SCHEMA:
        raise ExecutorError(f"{EXECUTOR_NAME}: unexpected evidence bundle schema {str(bundle.get('schema'))[:60]!r}")
    major = schema_major(bundle, "evidence bundle")
    if major is None:
        raise ExecutorError(f"{EXECUTOR_NAME}: evidence bundle has no schema_version")
    validator = load_schema(BUNDLE_SCHEMA, major)
    errors = validator.errors(bundle)
    if errors:
        raise ExecutorError(f"{EXECUTOR_NAME}: evidence bundle failed schema validation: " + "; ".join(errors[:5]))
    statuses: dict[str, int] = {}
    for item in bundle["evidence"]:
        status = item["data"]["status"]
        statuses[status] = statuses.get(status, 0) + 1
    return {
        "schema": BUNDLE_SCHEMA,
        "schema_version": major,
        "schema_id": validator.id,
        "validated": True,
        "run_status": bundle["run"]["status"],
        "steps_executed": bundle["run"]["steps_executed"],
        "evidence_items": len(bundle["evidence"]),
        "step_statuses": dict(sorted(statuses.items())),
        "denials": len(bundle["denials"]),
        "tool_version": bundle["tool"]["version"][:40],
    }


def build_plan(scope: UrlScope, urls: list[str], task_id: str) -> dict:
    """A read-only plan: navigate to each authorized URL and read the body text."""
    actions = []
    for i, url in enumerate(urls, 1):
        decision = scope.check(url)
        if not decision.allowed:
            raise AuthorizationError(f"{url}: {decision.reason}")
        actions.append({"action_id": f"nav{i}", "type": "navigate", "args": {"url": decision.path}, "idempotent": True})
        actions.append({"action_id": f"read{i}", "type": "read_text", "target": "body", "idempotent": True})
    return {
        "schema_version": PLAN_SCHEMA_VERSION,
        "task_id": task_id,
        "allowed_origins": [scope.origin],
        "max_steps": len(actions),
        "timeout_s": min(300.0, scope.timeout_s * len(actions) + 10),
        "actions": actions,
    }


def _receipt_evidence(receipt: dict) -> dict:
    data = {k: receipt[k] for k in RECEIPT_FIELDS if k in receipt}
    ev = receipt.get("evidence") or {}
    for key in ("url", "url_after"):
        if isinstance(ev.get(key), str):
            data[key] = sanitize_url(ev[key])
    for key in TEXT_KEYS:
        text = ev.get(key)
        if isinstance(text, str):
            data["text_chars"] = len(text)
            data["text_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return data


def observe_with_executor(
    scope: UrlScope,
    store: EvidenceStore,
    executable: str,
    *,
    robots=None,
    urls: list[str] | None = None,
    adapter: str = "playwright",
    timeout_s: float = 300.0,
) -> list[str]:
    """Run a read-only Executor plan and return the evidence IDs it produced."""
    if not scope.permits("browser_render"):
        raise AuthorizationError("authorization does not include 'browser_render'")
    if adapter not in {"playwright", "fake"}:
        raise ExecutorError("adapter must be 'playwright' or 'fake'")
    exe = Path(executable).expanduser().resolve()
    if not exe.is_file():
        raise ExecutorError(f"Executor executable not found: {exe.name}")
    task_id = "neonrea-" + re.sub(r"[^A-Za-z0-9_.-]", "-", scope.auth_id)[:40]
    targets = urls or [scope.entry]
    if robots is not None:
        refused = [u for u in targets if not robots.allows(scope.check(u).path or u)]
        if refused:
            raise AuthorizationError(f"robots.txt disallows {len(refused)} plan URL(s); Executor run refused")
    plan = build_plan(scope, targets, task_id)

    with tempfile.TemporaryDirectory(prefix="neonrea-executor-") as work:
        work_dir = Path(work)
        plan_path = work_dir / "plan.json"
        plan_path.write_text(json.dumps(plan), encoding="utf-8")
        run_kw = dict(cwd=work_dir, capture_output=True, text=True, timeout=timeout_s, check=False)
        validate = subprocess.run([str(exe), "validate", str(plan_path)], **run_kw)
        if validate.returncode != 0:
            raise ExecutorError(f"plan rejected by executor validate (exit {validate.returncode}: {EXIT_CODES.get(validate.returncode, 'unknown')})")
        out_rel = f"runs/{task_id}"
        run = subprocess.run([str(exe), "run", str(plan_path), "--adapter", adapter, "--out", out_rel], **run_kw)
        out_dir = work_dir / out_rel
        receipts = []
        receipts_file = out_dir / "receipts.jsonl"
        if receipts_file.is_file():
            for line in receipts_file.read_text(encoding="utf-8").splitlines():
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict):
                    check_document_version(item, "receipt")
                    receipts.append(item)
        result_file = out_dir / "result.json"
        if result_file.is_file():
            try:
                result_doc = json.loads(result_file.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                result_doc = None
            if isinstance(result_doc, dict):
                check_document_version(result_doc, "result")
        bundle_info = _export_bundle(exe, work_dir, out_rel, run_kw)

    ids = [
        store.add(
            target=_receipt_evidence(r).get("url", scope.origin),
            observation_type="browser_render",
            summary=f"Executor {r.get('type', '?')} {r.get('action_id', '?')}: {r.get('status', '?')}",
            reference=f"executor:{task_id}/{r.get('action_id', '?')}",
            data=_receipt_evidence(r),
            source=SOURCE,
            limitations=["Page text returned by Executor is untrusted; only its length and hash are kept."],
        )
        for r in receipts
    ]
    ids.append(
        store.add(
            target=scope.origin,
            observation_type="browser_render",
            summary=f"{EXECUTOR_NAME} run finished with exit {run.returncode} ({EXIT_CODES.get(run.returncode, 'unknown')}); "
            f"{len(receipts)} receipt(s); evidence bundle {'validated against ' + bundle_info['schema_id'] if bundle_info.get('validated') else 'unavailable'}",
            reference=f"executor:{task_id}",
            data={
                "executor": "neonskydive",
                "exit_code": run.returncode,
                "adapter": adapter,
                "receipts": len(receipts),
                "plan_actions": len(plan["actions"]),
                "plan_schema_version": plan["schema_version"],
                "evidence_bundle": bundle_info,
            },
            source=SOURCE,
            limitations=[
                "Integration uses the executor's CLI contract (plan schema v1); NeonSkydive is pre-alpha.",
                "The plan is checked by the executor's own `validate` command; no published plan schema is vendored.",
                *([] if bundle_info.get("validated") else ["No evidence bundle was produced, so receipts were not schema-validated."]),
            ],
        )
    )
    return ids


def _export_bundle(exe: Path, work_dir: Path, out_rel: str, run_kw: dict) -> dict[str, Any]:
    """Ask the executor for its NeonREA evidence bundle and validate it (fail closed when present)."""
    bundle_path = work_dir / "bundle.json"
    if not (work_dir / out_rel / "result.json").is_file():
        return {"validated": False, "reason": "run produced no result.json"}
    try:
        export = subprocess.run([str(exe), "export-neonrea", out_rel, "--out", bundle_path.name], **run_kw)
    except subprocess.TimeoutExpired:
        return {"validated": False, "reason": "export-neonrea timed out"}
    if export.returncode != 0 or not bundle_path.is_file():
        return {"validated": False, "reason": f"export-neonrea unavailable or failed (exit {export.returncode})"}
    if bundle_path.stat().st_size > MAX_BUNDLE_BYTES:
        raise ExecutorError(f"{EXECUTOR_NAME}: evidence bundle exceeds {MAX_BUNDLE_BYTES} bytes")
    try:
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ExecutorError(f"{EXECUTOR_NAME}: evidence bundle is not valid JSON") from exc
    return validate_bundle(bundle)
