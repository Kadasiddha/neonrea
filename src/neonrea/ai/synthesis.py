"""Evidence-bound synthesis: ask a local model for claims about an already-redacted report.

* The prompt is built only from the redacted report: scope kind, findings, unknowns and
  short evidence summaries/targets. Raw evidence `data` blobs, denials, the authorization
  record and local paths are never sent. The prompt is redacted again and truncated to
  the input quota.
* The model must answer with JSON: {"claims": [{"claim", "evidence_ids", "kind"}]}.
* Every accepted claim cites at least one existing evidence ID. Anything else is dropped
  and recorded in ai.rejected with the reason. Accepted claims are always "inferred".
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any

from ..redact import redact, redact_text
from .base import AIError, Message, Provider

KINDS = ("architecture", "risk", "question")
MAX_CLAIMS = 20
MAX_CLAIM_CHARS = 500
MAX_SUMMARY_CHARS = 200
MAX_ATTEMPTS = 2  # one retry when the output is not parseable, within the call quota

SYSTEM_PROMPT = (
    "You are assisting an authorized, read-only application analysis. You receive an "
    "already-redacted report: evidence items (ID, type, target, short summary), findings and "
    "unknowns. Write at most 10 short claims about architecture, risks or open questions that "
    "follow from the evidence. Every claim MUST cite one or more evidence IDs from the list "
    "(for example E0001). Do not invent evidence, secrets, people or versions; do not suggest "
    "copying the application. Answer with JSON only, no prose, in exactly this form:\n"
    '{"claims": [{"claim": "...", "evidence_ids": ["E0001"], "kind": "architecture|risk|question"}]}'
)


def _short(text: Any, limit: int) -> str:
    text = str(text).replace("\n", " ").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def build_messages(report: dict[str, Any], max_input_chars: int) -> tuple[list[Message], int]:
    """Return the chat messages and the number of report items left out to fit the quota."""
    scope = report.get("scope") if isinstance(report.get("scope"), dict) else {}
    header = [f"Target kind: {_short(scope.get('target_kind', 'unknown'), 40)}"]
    sections: list[tuple[str, list[str]]] = [
        ("Evidence (ID | type | target | summary)", [
            f"{_short(e.get('id'), 20)} | {_short(e.get('observation_type'), 40)} | {_short(e.get('target'), 120)} | {_short(e.get('summary'), MAX_SUMMARY_CHARS)}"
            for e in report.get("evidence", []) if isinstance(e, dict)
        ]),
        ("Findings (ID | confidence | claim | evidence)", [
            f"{_short(f.get('id'), 20)} | {_short(f.get('confidence'), 12)} | {_short(f.get('claim'), 300)} | "
            f"{', '.join(str(i) for i in f.get('evidence_ids', []) if isinstance(i, str))[:200]}"
            for f in report.get("findings", []) if isinstance(f, dict)
        ]),
        ("Unknowns", [
            f"{_short(u.get('topic'), 80)}: {_short(u.get('reason'), 200)}"
            for u in report.get("unknowns", []) if isinstance(u, dict)
        ]),
    ]
    budget = max_input_chars - len(SYSTEM_PROMPT) - 200  # room for headings and the truncation note
    lines = list(header)
    used = sum(len(line) + 1 for line in lines)
    omitted = 0
    for title, items in sections:
        lines.append("")
        lines.append(f"## {title}")
        used += len(title) + 5
        for item in items:
            item, _ = redact_text(item)
            if used + len(item) + 1 > budget:
                omitted += 1
                continue
            lines.append(item)
            used += len(item) + 1
    if omitted:
        lines += ["", f"[{omitted} item(s) omitted to fit the input quota]"]
    user = "\n".join(lines)[: max(0, max_input_chars - len(SYSTEM_PROMPT))]
    return [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user}], omitted


_FENCE = re.compile(r"```(?:json|JSON)?\s*(.*?)```", re.S)


def extract_json_object(text: str) -> dict | None:
    """Return the first JSON object in text (code fences tolerated), or None."""
    if not isinstance(text, str):
        return None
    candidates = [m.group(1) for m in _FENCE.finditer(text)] + [text]
    decoder = json.JSONDecoder()
    for candidate in candidates:
        start = candidate.find("{")
        while start != -1:
            try:
                obj, _ = decoder.raw_decode(candidate, start)
            except ValueError:
                start = candidate.find("{", start + 1)
                continue
            if isinstance(obj, dict):
                return obj
            start = candidate.find("{", start + 1)
    return None


def vet_claims(parsed: dict, evidence_ids: set[str]) -> tuple[list[dict], list[dict]]:
    """Split model claims into accepted (grounded) and rejected (with reasons)."""
    accepted: list[dict] = []
    rejected: list[dict] = []
    claims = parsed.get("claims")
    if not isinstance(claims, list):
        return [], [{"index": None, "reason": "model output has no 'claims' list", "claim": ""}]

    def reject(index: int, reason: str, claim: Any = "") -> None:
        text = redact_text(_short(claim, 200))[0] if isinstance(claim, str) else ""
        rejected.append({"index": index, "reason": reason, "claim": text})

    for index, item in enumerate(claims):
        if not isinstance(item, dict):
            reject(index, "claim is not an object")
            continue
        claim, ids, kind = item.get("claim"), item.get("evidence_ids"), item.get("kind")
        if not isinstance(claim, str) or not claim.strip():
            reject(index, "claim text is missing")
        elif kind not in KINDS:
            reject(index, f"kind must be one of {', '.join(KINDS)}", claim)
        elif not isinstance(ids, list) or not ids or not all(isinstance(i, str) for i in ids):
            reject(index, "cites no evidence IDs", claim)
        elif missing := sorted({i for i in ids if i not in evidence_ids}):
            reject(index, "cites unknown evidence: " + ", ".join(_short(m, 20) for m in missing[:5]), claim)
        elif len(accepted) >= MAX_CLAIMS:
            reject(index, f"more than {MAX_CLAIMS} claims", claim)
        else:
            text, _ = redact_text(_short(claim, MAX_CLAIM_CHARS))
            accepted.append({"claim": text, "kind": kind, "evidence_ids": sorted(set(ids), key=ids.index)})
    return accepted, rejected


def synthesize(report: dict[str, Any], provider: Provider, *, provider_label: str | None = None) -> tuple[list[dict], dict]:
    """Run the AI step. Returns (ai_findings, ai_metadata); raises AIError on failure.

    The caller attaches the results to the report; the report itself is not modified here.
    """
    quota = provider.quota  # type: ignore[attr-defined]
    started = time.monotonic()
    messages, omitted = build_messages(report, quota.max_input_chars)
    evidence_ids = {e.get("id") for e in report.get("evidence", []) if isinstance(e, dict) and isinstance(e.get("id"), str)}
    parsed = None
    attempts = 0
    while parsed is None and attempts < MAX_ATTEMPTS and provider.calls_used < quota.max_calls:
        attempts += 1
        parsed = extract_json_object(provider.complete(messages, max_tokens=quota.max_output_tokens, temperature=0))
    model = provider.model
    meta = {
        "enabled": True,
        "provider": provider_label or provider.name,
        "model": _short(redact_text(model)[0], 200),
        "base_url_host": getattr(provider, "host", None),
        "calls_used": provider.calls_used,
        "quota": quota.to_dict(),
        "prompt_sha256": hashlib.sha256(json.dumps(messages, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest(),
        "prompt_items_omitted": omitted,
        "duration_s": round(time.monotonic() - started, 3),
        "rejected": [],
    }
    if parsed is None:
        raise AIError(f"model output was not valid JSON after {attempts} attempt(s)")
    accepted, rejected = vet_claims(parsed, evidence_ids)
    basis = f"model:{meta['provider']}/{meta['model']}"
    findings = [
        {"id": f"A{n:03d}", "kind": c["kind"], "claim": c["claim"], "confidence": "inferred", "basis": basis, "evidence_ids": c["evidence_ids"]}
        for n, c in enumerate(accepted, 1)
    ]
    meta["rejected"] = redact(rejected)[0]
    findings, _ = redact(findings)
    return findings, meta
