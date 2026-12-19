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


def build_report(scope: Scope, store: EvidenceStore, analysis: Analysis, generated_at: datetime) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "neonrea", "version": __version__},
        "generated_at": generated_at.isoformat(),
        "observed_at": store.observed_at,
        "scope": scope.summary(),
        "policy": POLICY,
        "evidence": store.to_list(),
        "denials": store.denials,
        # Final pass: nothing derived from observations leaves unredacted.
        **redact(analysis.to_dict())[0],
    }


def validate_report(report: dict[str, Any]) -> list[str]:
    """Structural and referential checks. Returns a list of errors (empty means valid)."""
    errors: list[str] = []
    for key in ("schema_version", "generated_at", "observed_at", "scope", "policy", "evidence", "denials", "findings", "unknowns", "suggestions"):
        if key not in report:
            errors.append(f"missing top-level key '{key}'")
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
    return errors


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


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
    out += ["", "## Unknowns", ""]
    out += [f"- **{u['topic']}**: {u['reason']}" for u in report["unknowns"]] or ["- None recorded."]
    out += ["", "## Independent implementation suggestions", ""]
    for sg in report["suggestions"]:
        out.append(f"- **{sg['id']} {sg['title']}** ({', '.join(sg['based_on'])}): {sg['detail']}")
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
