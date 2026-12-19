"""Builds the JSON report bundle and the Markdown report, and validates the bundle."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from . import SCHEMA_VERSION, __version__
from .analyzer import Analysis
from .evidence import CONFIDENCE_LEVELS, EvidenceStore
from .redact import redact
from .scope import Scope

POLICY = [
    "Observations were limited to the authorized scope listed below; denied targets were not read.",
    "Secret-like and personal data were redacted before storage; form values were never recorded.",
    "Resource contents (scripts, styles, images) were not copied; only size, hash and timestamps were recorded.",
    "Suggestions are for an independent implementation. Do not reproduce the observed interface, text, levels or assets.",
    "No scanning, exploit execution, form submission or model inference was performed.",
]
NO_INFERENCE_POLICY = "No scanning, exploit execution, form submission or model inference was performed."
AI_POLICY = (
    "No scanning, exploit execution or form submission was performed. Model inference was limited to an optional, "
    "user-run loopback model (or offline fixture) given only the redacted report; its claims are listed separately as inferred."
)
AI_KINDS = ("architecture", "risk", "question")
REPO_POLICY = [
    "Repository audit: files were listed without following symbolic links; secret-like files were recorded by name only and never opened.",
    "Only dependency names and version specifiers were taken from manifests; URLs were reduced to host and path with credentials removed.",
]


def build_report(scope: Scope, store: EvidenceStore, analysis: Analysis, generated_at: datetime) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "neonrea", "version": __version__},
        "generated_at": generated_at.isoformat(),
        "observed_at": store.observed_at,
        "scope": scope.summary(),
        "policy": POLICY + (REPO_POLICY if scope.kind == "local_repo" else []),
        "evidence": store.to_list(),
        "denials": store.denials,
        # Final pass: nothing derived from observations leaves unredacted.
        **redact(analysis.to_dict())[0],
    }


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _type_errors(report: dict[str, Any]) -> list[str]:
    """Shape checks, so later checks and the exporters can index the report safely."""
    errors: list[str] = []
    if not isinstance(report["scope"], dict):
        errors.append("'scope' must be an object")
    else:
        for key in ("allowed_observations", "deny_paths", "allowed_paths"):
            if key in report["scope"] and not _is_str_list(report["scope"][key]):
                errors.append(f"scope '{key}' must be a list of strings")
    if "tool" in report and not isinstance(report["tool"], dict):
        errors.append("'tool' must be an object")
    if not _is_str_list(report["policy"]):
        errors.append("'policy' must be a list of strings")
    for key in ("evidence", "denials", "findings", "unknowns", "suggestions"):
        if not isinstance(report[key], list) or not all(isinstance(item, dict) for item in report[key]):
            errors.append(f"'{key}' must be a list of objects")
    if errors:
        return errors
    for ev in report["evidence"]:
        if not isinstance(ev.get("id"), str):
            errors.append("evidence id must be a string")
        for key in ("limitations", "redactions"):
            if key in ev and not _is_str_list(ev[key]):
                errors.append(f"evidence {ev.get('id')!s:.40} '{key}' must be a list of strings")
    for f in report["findings"]:
        if not isinstance(f.get("id"), str):
            errors.append("finding id must be a string")
        if "evidence_ids" in f and not _is_str_list(f["evidence_ids"]):
            errors.append(f"finding {f.get('id')!s:.40} evidence_ids must be a list of strings")
        if "limitations" in f and not _is_str_list(f["limitations"]):
            errors.append(f"finding {f.get('id')!s:.40} limitations must be a list of strings")
    for sg in report["suggestions"]:
        if "based_on" in sg and not _is_str_list(sg["based_on"]):
            errors.append(f"suggestion {sg.get('id')!s:.40} based_on must be a list of strings")
    if "ai" in report and not isinstance(report["ai"], dict):
        errors.append("'ai' must be an object")
    if "ai_findings" in report:
        if not isinstance(report["ai_findings"], list) or not all(isinstance(a, dict) for a in report["ai_findings"]):
            errors.append("'ai_findings' must be a list of objects")
        else:
            for a in report["ai_findings"]:
                for key in ("id", "claim", "basis", "kind", "confidence"):
                    if not isinstance(a.get(key), str):
                        errors.append(f"AI finding {a.get('id')!s:.40} '{key}' must be a string")
                if not _is_str_list(a.get("evidence_ids")):
                    errors.append(f"AI finding {a.get('id')!s:.40} evidence_ids must be a list of strings")
    return errors


def _ai_errors(report: dict[str, Any], evidence_ids: set) -> list[str]:
    """AI-assisted claims are optional; when present they must be inferred, model-based and grounded."""
    errors: list[str] = []
    ai = report.get("ai")
    if "ai_findings" in report and ai is None:
        errors.append("'ai_findings' present without an 'ai' metadata block")
    if isinstance(ai, dict):
        if ai.get("enabled") is not True:
            errors.append("'ai.enabled' must be true when an 'ai' block is present")
        if "rejected" in ai and not (isinstance(ai["rejected"], list) and all(isinstance(r, dict) for r in ai["rejected"])):
            errors.append("'ai.rejected' must be a list of objects")
        if "error" in ai and not isinstance(ai["error"], str):
            errors.append("'ai.error' must be a string")
    seen: set[str] = set()
    for a in report.get("ai_findings", []):
        aid = a["id"]
        if not aid.startswith("A") or aid in seen:
            errors.append(f"AI finding id {aid!s:.40} must be unique and start with 'A'")
        seen.add(aid)
        if a["confidence"] != "inferred":
            errors.append(f"AI finding {aid!s:.40} must be inferred")
        if not a["basis"].startswith("model:"):
            errors.append(f"AI finding {aid!s:.40} basis must name the model ('model:<provider>/<model>')")
        if a["kind"] not in AI_KINDS:
            errors.append(f"AI finding {aid!s:.40} has invalid kind")
        if not a["evidence_ids"]:
            errors.append(f"AI finding {aid!s:.40} cites no evidence")
        for eid in a["evidence_ids"]:
            if eid not in evidence_ids:
                errors.append(f"AI finding {aid!s:.40} cites missing evidence {eid!s:.40}")
    return errors


def validate_report(report: Any) -> list[str]:
    """Structural and referential checks. Returns a list of errors (empty means valid).
    Never raises, whatever JSON value it is given."""
    if not isinstance(report, dict):
        return ["report must be a JSON object"]
    errors: list[str] = []
    for key in ("schema_version", "generated_at", "observed_at", "scope", "policy", "evidence", "denials", "findings", "unknowns", "suggestions"):
        if key not in report:
            errors.append(f"missing top-level key '{key}'")
    if errors:
        return errors
    errors = _type_errors(report)
    if errors:
        return errors
    if report["schema_version"] != SCHEMA_VERSION:
        errors.append(f"unexpected schema_version {report['schema_version']}")

    evidence_ids = set()
    ev_keys = ("id", "target", "observation_type", "observed_at", "summary", "reference", "confidence", "limitations", "source", "permissions_scope")
    for ev in report["evidence"]:
        for k in ev_keys:
            if k not in ev:
                errors.append(f"evidence {ev.get('id', '?')} missing '{k}'")
        if ev.get("confidence") not in CONFIDENCE_LEVELS:
            errors.append(f"evidence {ev.get('id')} has invalid confidence")
        if ev.get("permissions_scope") != report["scope"].get("authorization_id"):
            errors.append(f"evidence {ev.get('id')} is not bound to the report's authorization")
        if ev.get("id") in evidence_ids:
            errors.append(f"duplicate evidence id {ev.get('id')}")
        evidence_ids.add(ev.get("id"))

    finding_ids = set()
    for f in report["findings"]:
        if f.get("confidence") not in ("observed", "inferred"):
            errors.append(f"finding {f.get('id')} must be observed or inferred (unknowns go in 'unknowns')")
        if not f.get("evidence_ids"):
            errors.append(f"finding {f.get('id')} cites no evidence")
        for eid in f.get("evidence_ids", []):
            if eid not in evidence_ids:
                errors.append(f"finding {f.get('id')} cites missing evidence {eid}")
        if f.get("confidence") == "inferred" and not f.get("basis"):
            errors.append(f"inferred finding {f.get('id')} has no basis")
        finding_ids.add(f.get("id"))

    for u in report["unknowns"]:
        if not u.get("topic") or not u.get("reason"):
            errors.append("unknown entry needs topic and reason")
    for s in report["suggestions"]:
        if not s.get("based_on"):
            errors.append(f"suggestion {s.get('id')} is not linked to findings")
        for fid in s.get("based_on", []):
            if fid not in finding_ids:
                errors.append(f"suggestion {s.get('id')} cites missing finding {fid}")
        if "checklist" in s and not (isinstance(s["checklist"], list) and all(isinstance(c, str) for c in s["checklist"])):
            errors.append(f"suggestion {s.get('id')} checklist must be a list of strings")
    errors += _ai_errors(report, evidence_ids)
    return errors


def attach_ai(report: dict[str, Any], findings: list[dict] | None, meta: dict[str, Any]) -> None:
    """Add AI results to a built report. With findings=None (AI step failed) only the metadata,
    including meta['error'], is added. The policy line about model inference is updated."""
    if findings is not None:
        report["ai_findings"] = findings
    report["ai"] = meta
    report["policy"] = [AI_POLICY if p == NO_INFERENCE_POLICY else p for p in report["policy"]]


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _ai_markdown(report: dict[str, Any]) -> list[str]:
    ai = report["ai"]
    out = [
        "",
        "## AI-assisted observations (inferred, local model)",
        "",
        f"> Generated by `{_md_escape(str(ai.get('provider')))}` / `{_md_escape(str(ai.get('model')))}` from the redacted report only. "
        "These are model inferences, not observations: each cites evidence IDs that exist in this report, "
        "but the model may still be wrong. Check every claim against its evidence before relying on it.",
        "",
    ]
    if ai.get("error"):
        out.append(f"- The AI step failed and added no claims: {_md_escape(str(ai['error']))}")
    elif report.get("ai_findings"):
        out += ["| ID | Kind | Claim | Evidence |", "|---|---|---|---|"]
        for a in report["ai_findings"]:
            out.append(f"| {a['id']} | {a['kind']} | {_md_escape(a['claim'])} | {', '.join(a['evidence_ids'])} |")
    else:
        out.append("- No grounded claims were accepted.")
    rejected = ai.get("rejected") or []
    if rejected:
        out += ["", f"{len(rejected)} model claim(s) were rejected:", ""]
        out += [f"- #{r.get('index')}: {_md_escape(str(r.get('reason')))}" for r in rejected]
    return out


def render_markdown(report: dict[str, Any]) -> str:
    s = report["scope"]
    out = [
        f"# NeonREA analysis report: {s['root']}",
        "",
        f"- Generated: {report['generated_at']}",
        f"- Observed: {report['observed_at']}",
        f"- Authorization: `{s['authorization_id']}` ({s['owner']}), valid {s['granted_at']} to {s['expires_at']}",
        f"- Statement: {s['statement']}",
        f"- Allowed observations: {', '.join(s['allowed_observations'])}; deny rules: {', '.join(s['deny_paths']) or 'none'}",
        f"- Tool: {report['tool']['name']} {report['tool']['version']} (schema {report['schema_version']})",
        "",
        "## Policy",
        "",
        *[f"- {p}" for p in report["policy"]],
        "",
        "## Findings",
        "",
        "| ID | Category | Confidence | Claim | Evidence |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        claim = f["claim"] + (f" *Basis: {f['basis']}*" if f.get("basis") else "")
        out.append(f"| {f['id']} | {f['category']} | {f['confidence']} | {_md_escape(claim)} | {', '.join(f['evidence_ids'])} |")
    if isinstance(report.get("ai"), dict):
        out += _ai_markdown(report)
    out += ["", "## Unknowns", ""]
    out += [f"- **{u['topic']}**: {u['reason']}" for u in report["unknowns"]] or ["- None recorded."]
    out += ["", "## Independent implementation suggestions", ""]
    for sg in report["suggestions"]:
        category = f" [{sg['category']}]" if sg.get("category") else ""
        out.append(f"- **{sg['id']} {sg['title']}**{category} ({', '.join(sg['based_on'])}): {sg['detail']}")
        out += [f"  - {step}" for step in sg.get("checklist") or []]
    out += ["", "## Denied targets", ""]
    out += [f"- `{d['target']}`: {d['reason']}" for d in report["denials"]] or ["- None."]
    out += [
        "",
        "## Evidence",
        "",
        "| ID | Type | Target | Source time | Summary | Redactions |",
        "|---|---|---|---|---|---|",
    ]
    for e in report["evidence"]:
        out.append(
            f"| {e['id']} | {e['observation_type']} | `{_md_escape(e['target'])}` | {e['source_timestamp'] or 'n/a'} | "
            f"{_md_escape(e['summary'])} | {', '.join(e['redactions']) or '-'} |"
        )
    limits = sorted({lim for e in report["evidence"] for lim in e["limitations"]})
    out += ["", "## Limitations", "", *[f"- {lim}" for lim in limits], ""]
    return "\n".join(out)
