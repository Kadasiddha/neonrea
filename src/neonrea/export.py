"""Exports of a validated report bundle: self-contained HTML, CSV, SARIF 2.1.0 and Mermaid.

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

FORMATS = ("html", "csv", "sarif", "mermaid", "markdown-mermaid")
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


def _ai_rows(r: dict[str, Any]) -> list[dict[str, Any]]:
    """AI findings in the same shape as regular findings (always inferred, with a model basis)."""
    rows = []
    for a in r.get("ai_findings") or []:
        if isinstance(a, dict):
            rows.append({
                "id": a.get("id"),
                "category": f"ai-{a.get('kind') or 'claim'}",
                "confidence": "inferred",
                "claim": a.get("claim"),
                "basis": a.get("basis"),
                "evidence_ids": [e for e in a.get("evidence_ids") or [] if isinstance(e, str)],
            })
    return rows


def _findings_table(rows: list[dict[str, Any]]) -> list[str]:
    out = [
        "<table>",
        "<thead><tr><th>ID</th><th>Category</th><th>Confidence</th><th>Claim</th><th>Basis</th><th>Evidence</th></tr></thead>",
        "<tbody>",
    ]
    for f in rows:
        conf = f.get("confidence")
        links = ", ".join(f'<a href="#{_anchor("ev-", eid)}">{_e(eid)}</a>' for eid in f.get("evidence_ids", []))
        basis = _e(f.get("basis")) or '<span class="muted">-</span>'
        css = "observed" if conf == "observed" else "inferred"
        out.append(
            f'<tr id="{_anchor("f-", f.get("id"))}"><td>{_e(f.get("id"))}</td><td>{_e(f.get("category"))}</td>'
            f'<td class="{css}">{_e(conf)}</td><td>{_e(f.get("claim"))}</td><td>{basis}</td>'
            f"<td>{links}</td></tr>"
        )
    return out + ["</tbody>", "</table>"]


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

    out += [f"<h2>Findings ({len(r['findings'])})</h2>", *_findings_table(r["findings"])]
    ai_rows = _ai_rows(r)
    if ai_rows:
        out += [
            f"<h2>AI-assisted observations ({len(ai_rows)})</h2>",
            '<p class="muted">Inferred by a local model from this report\'s evidence. Each claim cites evidence; verify before relying on it.</p>',
            *_findings_table(ai_rows),
        ]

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
    for f in [*r["findings"], *_ai_rows(r)]:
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
    for f in [*r["findings"], *_ai_rows(r)]:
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


# Mermaid architecture view

MERMAID_MAX_NODES = 60
MERMAID_LABEL_CHARS = 80
_MERMAID_SAFE = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ._/:-,()+=?~")
_ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$")
_API_KINDS = ("fetch ", "xhr ")


def _mm_label(value: Any) -> str:
    """Escape untrusted text for a quoted Mermaid label: anything outside a small safe set
    becomes a numeric entity (#NNN;), so quotes, brackets, pipes, angle brackets, backticks,
    semicolons and '#' cannot end the label or start markup."""
    text = re.sub(r"\s+", " ", "" if value is None else str(value)).strip()
    if len(text) > MERMAID_LABEL_CHARS:
        text = text[: MERMAID_LABEL_CHARS - 3] + "..."
    return "".join(c if c in _MERMAID_SAFE else f"#{ord(c)};" for c in text) or "(empty)"


def _ev_data(ev: dict[str, Any]) -> dict[str, Any]:
    data = ev.get("data")
    return data if isinstance(data, dict) else {}


def _str_list(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _origin_of(url: str) -> str | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme in ("http", "https") and parts.hostname:
        return f"{parts.scheme}://{parts.hostname}" + (f":{parts.port}" if parts.port else "")
    return None


def _api_template(path: str) -> str:
    path = path.split("?", 1)[0].split("#", 1)[0]
    return "/".join("{id}" if _ID_SEGMENT.match(seg) else seg for seg in path.split("/")) or "/"


class _Graph:
    def __init__(self) -> None:
        self.ids: dict[tuple[str, str], str] = {}
        self.lines: dict[str, str] = {}
        self.groups: dict[str, list[str]] = {}
        self.edges: list[tuple[str, str, str]] = []
        self.dropped = 0
        self.evidence: set[str] = set()

    def node(self, key: str, label: str, group: str = "", shape: str = "rect") -> str | None:
        if (group, key) in self.ids:
            return self.ids[(group, key)]
        if len(self.ids) >= MERMAID_MAX_NODES - 1:  # keep one slot for the "+N more" node
            self.dropped += 1
            return None
        nid = f"n{len(self.ids) + 1}"
        self.ids[(group, key)] = nid
        open_, close = {"rect": ("[", "]"), "round": ("(", ")"), "db": ("[(", ")]"), "hex": ("{{", "}}")}[shape]
        self.lines[nid] = f'{nid}{open_}"{_mm_label(label)}"{close}'
        self.groups.setdefault(group, []).append(nid)
        return nid

    def edge(self, a: str | None, b: str | None, arrow: str = "-->") -> None:
        if a and b and (a, b, arrow) not in self.edges:
            self.edges.append((a, b, arrow))

    def cite(self, ev: dict[str, Any]) -> None:
        self.evidence.add(re.sub(r"[^A-Za-z0-9_-]", "_", str(ev.get("id")))[:20])

    def render(self, title: str, root: str | None) -> str:
        if self.dropped:
            more = f"n{len(self.ids) + 1}"
            self.lines[more] = f'{more}["+{self.dropped} more (diagram capped at {MERMAID_MAX_NODES} nodes)"]'
            self.groups.setdefault("", []).append(more)
            self.edge(root, more, "-.->")
        out = ["flowchart LR", f"%% {title}", "%% Generated by NeonREA from a validated, redacted report; labels are untrusted observed text."]
        if self.evidence:
            out.append("%% Evidence: " + " ".join(sorted(self.evidence)))
        for gi, (group, nids) in enumerate(self.groups.items(), 1):
            if group:
                out.append(f'subgraph g{gi}["{_mm_label(group)}"]')
                out += [f"  {self.lines[n]}" for n in nids]
                out.append("end")
            else:
                out += [self.lines[n] for n in nids]
        out += [f"{a} {arrow} {b}" for a, b, arrow in self.edges]
        return "\n".join(out) + "\n"


def _mermaid_web(r: dict[str, Any], g: _Graph) -> str | None:
    root_label = str(r["scope"].get("root") or r["scope"].get("authorization_id") or "target")
    root = g.node("root", f"{r['scope'].get('target_kind', 'target')}: {root_label}", shape="round")
    root_origin = _origin_of(root_label)
    pages: list[str] = []
    edges: list[tuple[str, str]] = []
    hosts: dict[str, set[str]] = {}
    apis: set[str] = set()
    entries: set[str] = set()

    def page_key(url: str) -> str:
        if root_origin and url.startswith(root_origin):
            return url[len(root_origin):] or "/"
        return url

    for ev in r["evidence"]:
        data, kind, target = _ev_data(ev), ev.get("observation_type"), str(ev.get("target") or "")
        if kind == "navigation" and "pages" in data:
            g.cite(ev)
            pages += _str_list(data.get("pages"))
            entries.add(page_key(target))
            for e in _str_list(data.get("edges")):
                a, sep, b = e.partition(" -> ")
                if sep:
                    edges.append((a, b))
        elif kind == "navigation" and _origin_of(target) and _origin_of(target) != root_origin:
            g.cite(ev)
            hosts.setdefault(_origin_of(target), set()).add("linked")
        elif kind == "resource_metadata" and (data.get("external") is True or data.get("same_origin") is False):
            if _origin_of(target):
                g.cite(ev)
                hosts.setdefault(_origin_of(target), set()).add(str(data.get("kind") or "resource"))
        elif kind == "browser_render":
            g.cite(ev)
            pages += [page_key(u) for u in _str_list(data.get("pages_visited"))]
            blocked = data.get("blocked")
            for host in blocked if isinstance(blocked, dict) else {}:
                if isinstance(host, str) and _origin_of(host):
                    hosts.setdefault(_origin_of(host), set()).add("blocked")
            for req in _str_list(data.get("request_sample")):
                if req.startswith(_API_KINDS):
                    apis.add(req.split(" ", 1)[0] + " " + _api_template(req.split(" ", 1)[1]))

    page_ids: dict[str, str | None] = {}
    targets = {b for a, b in edges if a != b}
    known = sorted(set(pages))
    for p in known:
        page_ids[p] = g.node(p, p, "Pages")
    for p in sorted(targets - set(known)):
        page_ids[p] = g.node(p, f"{p} (linked, not observed)", "Pages")
    for p in known:
        if p not in targets or p in entries:
            g.edge(root, page_ids[p])
    for a, b in sorted(set(edges)):
        if a != b:
            g.edge(page_ids.get(a), page_ids.get(b))
    for host in sorted(hosts):
        hid = g.node(host, f"{host} ({', '.join(sorted(hosts[host]))})", "External hosts (never fetched)")
        g.edge(root, hid, "-.-x" if hosts[host] == {"blocked"} else "-.->")
    for api in sorted(apis):
        g.edge(root, g.node(api, api, "API endpoints (observed request templates)", shape="hex"))
    return root


def _mermaid_repo(r: dict[str, Any], g: _Graph) -> str | None:
    root = g.node("root", f"repository: {r['scope'].get('root', '.')}", shape="round")
    structure = next((ev for ev in r["evidence"] if ev.get("observation_type") == "repo_structure"), None)
    data = _ev_data(structure) if structure else {}
    if structure:
        g.cite(structure)
    tests = set(_str_list(data.get("test_dirs")))
    for d in _str_list(data.get("top_level_dirs")):
        g.edge(root, g.node(d, f"{d}/" + (" (tests)" if d in tests else ""), "Top-level directories"))
    for ev in r["evidence"]:
        if ev.get("observation_type") != "repo_manifest":
            continue
        g.cite(ev)
        md = _ev_data(ev)
        deps = md.get("dependencies")
        count = f", {len(deps)} dependencies" if isinstance(deps, list) else ""
        eco = str(md.get("ecosystem") or "unknown")
        mid = g.node(str(ev.get("target")), f"{ev.get('target')} ({eco}{count})", "Manifests")
        g.edge(root, mid)
        g.edge(mid, g.node(eco, f"{eco} ecosystem", "Ecosystems", shape="hex"))
    for ci in data.get("ci_configs") or []:
        if isinstance(ci, dict) and isinstance(ci.get("path"), str):
            g.edge(root, g.node(ci["path"], ci["path"], "CI"), "-.->")
    for lic in data.get("license_files") or []:
        if isinstance(lic, dict) and isinstance(lic.get("path"), str):
            g.edge(root, g.node(lic["path"], f"{lic['path']} ({lic.get('spdx') or 'license not identified'})", "License"), "-.->")
    return root


def to_mermaid(report: dict[str, Any]) -> str:
    """A Mermaid flowchart of the observed architecture. Node ids are generated (n1, n2, ...);
    every label is escaped; at most MERMAID_MAX_NODES nodes, the rest summarized as "+N more"."""
    r = _prepare(report)
    g = _Graph()
    if r["scope"].get("target_kind") == "local_repo":
        root = _mermaid_repo(r, g)
        title = "NeonREA component view (static repository audit)"
    else:
        root = _mermaid_web(r, g)
        title = "NeonREA page and dependency view (observed pages, links and hosts)"
    return g.render(title, root)


def to_markdown_mermaid(report: dict[str, Any]) -> str:
    """The Mermaid diagram in a Markdown ```mermaid fence (labels never contain backticks)."""
    r = _prepare(report)
    return (
        f"# NeonREA architecture view: {_mm_label(r['scope'].get('root'))}\n\n"
        "Generated from validated, redacted evidence. Labels are untrusted observed text.\n\n"
        f"```mermaid\n{to_mermaid(r)}```\n"
    )
