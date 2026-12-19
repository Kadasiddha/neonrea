"""Optional integration with an external browser executor through a plan-v1 CLI contract.

NeonREA never imports executor code or shares a browser session with it. It writes a
read-only plan (navigate + read_text only), runs `<executor> validate` and `<executor> run`
in a temporary working directory, and converts the receipts into redacted evidence.
Page text from the executor is treated as untrusted data: only its length and hash are kept.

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
from pathlib import Path

from .evidence import EvidenceStore
from .observe_fixture import sanitize_url
from .scope import AuthorizationError, UrlScope

SOURCE = "external_executor.cli"
EXIT_CODES = {0: "ok", 1: "failed", 2: "invalid plan or arguments", 3: "policy denied", 4: "limits reached", 5: "needs human review"}
RECEIPT_FIELDS = ("action_id", "type", "status", "reason", "risk", "duration_ms")
TEXT_KEYS = ("text", "untrusted_page_text", "page_text")


class ExecutorError(RuntimeError):
    pass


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
        "schema_version": 1,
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
                    receipts.append(item)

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
            summary=f"External executor run finished with exit {run.returncode} ({EXIT_CODES.get(run.returncode, 'unknown')}); {len(receipts)} receipt(s)",
            reference=f"executor:{task_id}",
            data={"exit_code": run.returncode, "adapter": adapter, "receipts": len(receipts), "plan_actions": len(plan["actions"])},
            source=SOURCE,
            limitations=["Integration uses the executor's CLI contract (plan schema v1); Executor is pre-alpha."],
        )
    )
    return ids
