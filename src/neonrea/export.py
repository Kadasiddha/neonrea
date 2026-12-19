"""Exports of a validated report bundle: self-contained HTML, CSV and SARIF 2.1.0.

Every export validates the report first (invalid reports raise ValueError) and runs the
data through redact() again, so nothing secret-like leaves even if report.json was edited.
"""

from __future__ import annotations

import csv
import html
import io
import re
from typing import Any
from urllib.parse import unquote, urlsplit

from .redact import redact
from .report import validate_report

FORMATS = ("html", "csv", "sarif")
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/Kadasiddha/neonrea"


def _prepare(report: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object")
    errors = validate_report(report)
    if errors:
        raise ValueError("report failed validation: " + "; ".join(errors))
    return redact(report)[0]


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _anchor(prefix: str, ident: Any) -> str:
    # Anchor ids are restricted to a safe character set; the visible text is escaped separately.
    return prefix + re.sub(r"[^A-Za-z0-9_-]", "_", str(ident))


_CSS = """
:root { color-scheme: light dark; --fg: #1b1f24; --bg: #ffffff; --muted: #57606a; --line: #d0d7de;
  --head: #f6f8fa; --obs: #1a7f37; --inf: #9a6700; }
@media (prefers-color-scheme: dark) {
  :root { --fg: #e6edf3; --bg: #0d1117; --muted: #9198a1; --line: #30363d; --head: #161b22;
    --obs: #3fb950; --inf: #d29922; }
}
body { font: 15px/1.5 system-ui, sans-serif; color: var(--fg); background: var(--bg);
  max-width: 72rem; margin: 2rem auto; padding: 0 1rem; }
h1 { font-size: 1.6rem; margin-bottom: .25rem; }
h2 { font-size: 1.2rem; border-bottom: 1px solid var(--line); padding-bottom: .2rem; margin-top: 2rem; }
dl.meta { display: grid; grid-template-columns: max-content 1fr; gap: .15rem 1rem; }
dl.meta dt { color: var(--muted); }
dl.meta dd { margin: 0; overflow-wrap: anywhere; }
table { border-collapse: collapse; width: 100%; font-size: .92rem; }
th, td { border: 1px solid var(--line); padding: .35rem .5rem; text-align: left; vertical-align: top;
  overflow-wrap: anywhere; }
th { background: var(--head); }
code { font: .88em ui-monospace, monospace; }
a { color: inherit; }
.observed { color: var(--obs); font-weight: 600; }
.inferred { color: var(--inf); font-weight: 600; }
.muted { color: var(--muted); }
:target { outline: 2px solid var(--inf); }
@media print {
  body { margin: 0; max-width: none; font-size: 11pt; }
  tr, li { break-inside: avoid; }
  a { text-decoration: none; }
}
"""


def to_html(report: dict[str, Any]) -> str:
    r = _prepare(report)
    s = r["scope"]
    tool = r.get("tool") or {}
    out: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        '<meta name="referrer" content="no-referrer">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>NeonREA report: {_e(s.get('root'))}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        f"<h1>NeonREA analysis report: {_e(s.get('root'))}</h1>",
        '<dl class="meta">',
        f"<dt>Tool</dt><dd>{_e(tool.get('name'))} {_e(tool.get('version'))}</dd>",
        f"<dt>Schema</dt><dd><code>{_e(r['schema_version'])}</code></dd>",
        f"<dt>Generated</dt><dd>{_e(r['generated_at'])}</dd>",
        f"<dt>Observed</dt><dd>{_e(r['observed_at'])}</dd>",
        "</dl>",
        "<h2>Scope</h2>",
        '<dl class="meta">',
    ]
    for label, key in (
        ("Authorization", "authorization_id"),
        ("Owner", "owner"),
        ("Statement", "statement"),
        ("Target kind", "target_kind"),
        ("Root", "root"),
        ("Granted", "granted_at"),
        ("Expires", "expires_at"),
    ):
        if key in s:
            out.append(f"<dt>{_e(label)}</dt><dd>{_e(s[key])}</dd>")
    allowed = s.get("allowed_observations") or []
    deny = s.get("deny_paths") or []
    out.append(f"<dt>Allowed observations</dt><dd>{_e(', '.join(map(str, allowed)) or 'none')}</dd>")
    out.append(f"<dt>Deny rules</dt><dd>{_e(', '.join(map(str, deny)) or 'none')}</dd>")
    out.append("</dl>")

    out += ["<h2>Policy</h2>", "<ul>", *[f"<li>{_e(p)}</li>" for p in r["policy"]], "</ul>"]

    out += [
        f"<h2>Findings ({len(r['findings'])})</h2>",
        "<table>",
        "<thead><tr><th>ID</th><th>Category</th><th>Confidence</th><th>Claim</th><th>Basis</th><th>Evidence</th></tr></thead>",
        "<tbody>",
    ]
    for f in r["findings"]:
        conf = f.get("confidence")
        links = ", ".join(f'<a href="#{_anchor("ev-", eid)}">{_e(eid)}</a>' for eid in f.get("evidence_ids", []))
        basis = _e(f.get("basis")) or '<span class="muted">-</span>'
        css = "observed" if conf == "observed" else "inferred"
        out.append(
            f'<tr id="{_anchor("f-", f.get("id"))}"><td>{_e(f.get("id"))}</td><td>{_e(f.get("category"))}</td>'
            f'<td class="{css}">{_e(conf)}</td><td>{_e(f.get("claim"))}</td><td>{basis}</td>'
            f"<td>{links}</td></tr>"
        )
    out += ["</tbody>", "</table>"]

    out += ["<h2>Unknowns</h2>", "<ul>"]
    out += [f"<li><strong>{_e(u.get('topic'))}</strong>: {_e(u.get('reason'))}</li>" for u in r["unknowns"]] or ["<li>None recorded.</li>"]
    out.append("</ul>")

    out += ["<h2>Independent implementation suggestions</h2>", "<ul>"]
    for sg in r["suggestions"]:
        based = ", ".join(f'<a href="#{_anchor("f-", fid)}">{_e(fid)}</a>' for fid in sg.get("based_on", []))
        out.append(f"<li><strong>{_e(sg.get('id'))} {_e(sg.get('title'))}</strong> ({based}): {_e(sg.get('detail'))}</li>")
    if not r["suggestions"]:
        out.append("<li>None.</li>")
    out.append("</ul>")

    out += ["<h2>Denied targets</h2>", "<ul>"]
    out += [f"<li><code>{_e(d.get('target'))}</code>: {_e(d.get('reason'))}</li>" for d in r["denials"]] or ["<li>None.</li>"]
    out.append("</ul>")

    out += [
        f"<h2>Evidence ({len(r['evidence'])})</h2>",
        "<table>",
        "<thead><tr><th>ID</th><th>Target</th><th>Type</th><th>Summary</th><th>Confidence</th><th>Limitations</th></tr></thead>",
        "<tbody>",
    ]
    for ev in r["evidence"]:
        # Targets are plain text on purpose: never turn observed URLs into clickable links.
        lims = "<br>".join(_e(lim) for lim in ev.get("limitations", [])) or '<span class="muted">-</span>'
        out.append(
            f'<tr id="{_anchor("ev-", ev.get("id"))}"><td>{_e(ev.get("id"))}</td><td><code>{_e(ev.get("target"))}</code></td>'
            f"<td>{_e(ev.get('observation_type'))}</td><td>{_e(ev.get('summary'))}</td>"
            f"<td>{_e(ev.get('confidence'))}</td><td>{lims}</td></tr>"
        )
    out += ["</tbody>", "</table>", "</body>", "</html>", ""]
    return "\n".join(out)


_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


CSV_HEADER = ["id", "category", "confidence", "claim", "basis", "evidence_ids", "evidence_targets"]


def to_csv(report: dict[str, Any]) -> str:
    """One row per finding. Line endings are CRLF (RFC 4180); write the result with newline=""."""
    r = _prepare(report)
    targets = {ev.get("id"): ev.get("target") for ev in r["evidence"]}
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(CSV_HEADER)
    for f in r["findings"]:
        eids = [str(e) for e in f.get("evidence_ids", [])]
        writer.writerow([
            _cell(f.get("id")),
            _cell(f.get("category")),
            _cell(f.get("confidence")),
            _cell(f.get("claim")),
            _cell(f.get("basis")),
            _cell(";".join(eids)),
            _cell(";".join(str(targets.get(e, "")) for e in eids)),
        ])
    return buf.getvalue()


def _rule_id(finding: dict[str, Any]) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(finding.get("category") or "").lower()).strip("-")
    return f"neonrea/{slug}" if slug else "neonrea/finding"


def _sarif_uri(target: Any) -> str | None:
    """Only relative paths and http(s) URLs become SARIF artifact locations."""
    if not isinstance(target, str) or not target or any(c in target for c in "\\\r\n\t "):
        return None
    try:
        parts = urlsplit(target)
        has_userinfo = parts.username is not None or parts.password is not None or "@" in parts.netloc
    except ValueError:
        return None
    if parts.scheme in ("http", "https"):
        return target if parts.netloc and not has_userinfo else None
    if parts.scheme or parts.netloc or target.startswith("/") or ".." in target.split("/"):
        return None
    # Encoded dots, slashes or backslashes could turn into traversal once a consumer decodes the URI.
    if re.search(r"%(?:2e|2f|5c)", target, re.IGNORECASE) or ".." in unquote(target).replace("\\", "/").split("/"):
        return None
    return target


def to_sarif(report: dict[str, Any]) -> dict[str, Any]:
    r = _prepare(report)
    targets = {ev.get("id"): ev.get("target") for ev in r["evidence"]}
    tool = r.get("tool") or {}
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in r["findings"]:
        rule_id = _rule_id(f)
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": rule_id.split("/", 1)[1],
            "shortDescription": {"text": f"NeonREA {f.get('category') or 'finding'} observation"},
        })
        locations = []
        seen = set()
        for eid in f.get("evidence_ids", []):
            uri = _sarif_uri(targets.get(eid))
            if uri and uri not in seen:
                seen.add(uri)
                locations.append({"physicalLocation": {"artifactLocation": {"uri": uri}}})
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": "note",
            "message": {"text": str(f.get("claim", ""))},
            "properties": {
                "finding_id": f.get("id"),
                "confidence": f.get("confidence"),
                "basis": f.get("basis", ""),
                "evidence_ids": list(f.get("evidence_ids", [])),
            },
        }
        if locations:
            result["locations"] = locations
        results.append(result)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "NeonREA",
                "version": str(tool.get("version", "")),
                "informationUri": INFORMATION_URI,
                "rules": list(rules.values()),
            }},
            "results": results,
            "properties": {
                "schema_version": r["schema_version"],
                "generated_at": r["generated_at"],
                "observed_at": r["observed_at"],
                "authorization_id": r["scope"].get("authorization_id"),
                "unknowns": r["unknowns"],
            },
        }],
    }
