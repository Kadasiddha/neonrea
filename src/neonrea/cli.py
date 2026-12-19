"""Command line.

* `neonrea analyze --auth AUTH.json --out DIR [--allow-network] [--browser] [--executor EXE]
  [--ai {off,neoncoder,openai-compatible,offline} ...]`
* `neonrea validate REPORT.json`
* `neonrea export REPORT.json --format {html,csv,sarif,mermaid,markdown-mermaid} --out FILE`
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .analyzer import analyze
from .evidence import EvidenceStore
from .observe_fixture import observe_fixture
from .report import attach_ai, build_report, render_markdown, validate_report
from .scope import AuthorizationError, Scope, load_authorization


class NetworkNotAllowed(AuthorizationError):
    pass


def run(
    auth: Path,
    out: Path,
    entry: str = "index.html",
    now: datetime | None = None,
    *,
    allow_network: bool = False,
    browser: bool = False,
    executor: str | None = None,
    executor_adapter: str = "playwright",
    fetcher=None,
    ca_file: str | None = None,
    ai_provider=None,
) -> dict:
    now = now or datetime.now(timezone.utc)
    scope = load_authorization(auth, now)
    store = EvidenceStore(permissions_scope=scope.auth_id, observed_at=now)
    if isinstance(scope, Scope) and scope.kind == "local_repo":
        if browser or executor or allow_network:
            raise AuthorizationError("repository audits are local and static: --allow-network, --browser and --executor are refused")
        from .observe_repo import observe_repo

        site = observe_repo(scope, store)
    elif isinstance(scope, Scope):
        if browser or executor:
            raise AuthorizationError("browser observation applies to URL targets only")
        site = observe_fixture(scope, store, entry=entry)
    else:
        # Network observation is off by default; loopback apps you own count as local.
        if scope.kind == "public_url" and not allow_network:
            raise NetworkNotAllowed("public URL observation needs --allow-network (network access is off by default)")
        from .observe_http import observe_url

        if ca_file and not Path(ca_file).is_file():
            raise AuthorizationError(f"CA file not found: {ca_file}")
        site = observe_url(scope, store, fetcher=fetcher, ca_file=ca_file)
        if browser:
            from .observe_browser import observe_browser

            observe_browser(scope, store, site)
        if executor:
            from .executor import observe_with_executor

            site.executor_evidence = observe_with_executor(scope, store, executor, adapter=executor_adapter, robots=site.robots)
    report = build_report(scope, store, analyze(site, store), generated_at=now)
    errors = validate_report(report)
    if errors:
        raise ValueError("report failed validation: " + "; ".join(errors))
    if ai_provider is not None:
        _run_ai(report, ai_provider)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "report.md").write_text(render_markdown(report), encoding="utf-8")
    return report


def _run_ai(report: dict, provider) -> None:
    """Optional AI step on the validated, redacted report. It never loses the normal report:
    any failure is recorded as ai.error and the report is written without ai_findings."""
    from .ai import AIError
    from .ai.synthesis import synthesize
    from .redact import redact_text

    try:
        findings, meta = synthesize(report, provider)
        candidate = dict(report)
        attach_ai(candidate, findings, meta)
        errors = validate_report(candidate)
        if errors:
            raise AIError("AI results failed validation: " + "; ".join(errors[:3]))
        report.clear()
        report.update(candidate)
    except Exception as exc:  # noqa: BLE001 - the AI step is optional; the normal report must survive
        message = str(exc) if isinstance(exc, AIError) else f"AI step failed ({type(exc).__name__})"
        attach_ai(report, None, {
            "enabled": True,
            "provider": getattr(provider, "name", "unknown"),
            "model": redact_text(str(getattr(provider, "_model", None) or "unknown")[:200])[0],
            "base_url_host": getattr(provider, "host", None),
            "calls_used": getattr(provider, "calls_used", 0),
            "quota": provider.quota.to_dict() if hasattr(provider, "quota") else {},
            "error": redact_text(message[:500])[0],
            "rejected": [],
        })


def _make_ai_provider(args):
    from .ai import AIQuota, make_provider

    limits = {"max_calls": args.ai_max_calls, "timeout_s": args.ai_timeout}
    quota = AIQuota(**{k: v for k, v in limits.items() if v is not None})
    return make_provider(
        args.ai, base_url=args.ai_base_url, model=args.ai_model, key_env=args.ai_key_env,
        fixture=args.ai_fixture, quota=quota,
    )


def _export(report_path: Path, fmt: str, out: Path) -> int:
    from .export import to_csv, to_html, to_markdown_mermaid, to_mermaid, to_sarif

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
        if fmt == "html":
            text = to_html(report)
        elif fmt == "csv":
            text = to_csv(report)
        elif fmt == "mermaid":
            text = to_mermaid(report)
        elif fmt == "markdown-mermaid":
            text = to_markdown_mermaid(report)
        else:
            text = json.dumps(to_sarif(report), indent=2, ensure_ascii=False) + "\n"
    except Exception as exc:  # noqa: BLE001 - malformed input must end in a clean error, never a traceback
        print(f"error: {exc}" if isinstance(exc, (OSError, ValueError)) else f"error: report could not be exported ({type(exc).__name__}: {exc})", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    # newline="" keeps the CSV writer's CRLF row endings intact on every platform.
    with open(out, "w", encoding="utf-8", newline="" if fmt == "csv" else None) as fh:
        fh.write(text)
    print(out)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="neonrea", description="Authorized, evidence-grounded application analysis.")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("analyze", help="Analyze an authorized local fixture, local repository or URL target.")
    p.add_argument("--auth", type=Path, required=True, help="Authorization record (JSON).")
    p.add_argument("--out", type=Path, required=True, help="Output folder for report.json and report.md.")
    p.add_argument("--entry", default="index.html", help="Entry page for local fixtures (URL targets use the record's entry).")
    p.add_argument("--now", help="Observation time (ISO-8601) for reproducible runs.")
    p.add_argument("--allow-network", action="store_true", help="Permit requests to a non-loopback public_url target.")
    p.add_argument("--browser", action="store_true", help="Also render pages with Playwright (optional extra; needs browser_render).")
    p.add_argument("--executor", metavar="EXE", help="Also replay a read-only plan with NeonSkydive (optional executor), path to its CLI; "
                   "plan-v1 contract, evidence bundle validated against the vendored schema.")
    p.add_argument("--executor-adapter", default="playwright", choices=["playwright", "fake"])
    p.add_argument("--ca-file", help="PEM bundle of trusted root CAs for HTTPS (verification is never disabled).")
    ai = p.add_argument_group(
        "optional local AI (off by default)",
        "Adds model-suggested claims, each citing existing evidence IDs, in a separate 'ai_findings' list. Only a "
        "model server you run on loopback (127.0.0.0/8, ::1, localhost) is contacted; other hosts are refused. "
        "The model sees only the redacted report. Exit code 4: the report was written but the AI step failed "
        "(see 'ai.error' in report.json).",
    )
    ai.add_argument("--ai", choices=["off", "neoncoder", "openai-compatible", "offline"], default="off",
                    help="AI provider: neoncoder (local `neoncoder serve`), openai-compatible (loopback server), offline (fixture).")
    ai.add_argument("--ai-base-url", help="Loopback base URL, e.g. http://127.0.0.1:8080/v1 (neoncoder default).")
    ai.add_argument("--ai-model", help="Model name (default: first entry of /v1/models).")
    ai.add_argument("--ai-key-env", metavar="NAME", help="Name of an environment variable holding the server API key (the key itself is never accepted on the command line).")
    ai.add_argument("--ai-fixture", help="JSON response fixture for --ai offline.")
    ai.add_argument("--ai-max-calls", type=int, help="Model call quota (1-10, default 3).")
    ai.add_argument("--ai-timeout", type=int, help="Seconds to wait for each model response (1-600, default 60); local models can be slow.")
    v = sub.add_parser("validate", help="Validate an existing report.json.")
    v.add_argument("report", type=Path)
    x = sub.add_parser("export", help="Export a validated report.json as HTML, CSV, SARIF or a Mermaid diagram.")
    x.add_argument("report", type=Path)
    x.add_argument("--format", required=True, choices=["html", "csv", "sarif", "mermaid", "markdown-mermaid"],
                   help="mermaid writes a .mmd flowchart; markdown-mermaid wraps it in a Markdown ```mermaid fence.")
    x.add_argument("--out", type=Path, required=True, help="Output file.")
    args = parser.parse_args(argv)

    if args.command == "export":
        return _export(args.report, args.format, args.out)

    if args.command == "validate":
        errors = validate_report(json.loads(args.report.read_text(encoding="utf-8")))
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        print("valid" if not errors else f"{len(errors)} error(s)")
        return 1 if errors else 0

    now = datetime.fromisoformat(args.now.replace("Z", "+00:00")) if args.now else None
    ai_provider = None
    if args.ai != "off":
        from .ai import AIError

        try:
            ai_provider = _make_ai_provider(args)  # configuration only; nothing is contacted yet
        except AIError as exc:
            print(f"denied: {exc}", file=sys.stderr)
            return 2
    elif any(v is not None for v in (args.ai_base_url, args.ai_model, args.ai_key_env, args.ai_fixture, args.ai_max_calls, args.ai_timeout)):
        print("denied: --ai-* options need --ai PROVIDER (AI is off by default)", file=sys.stderr)
        return 2
    try:
        report = run(
            args.auth, args.out, args.entry, now,
            allow_network=args.allow_network, browser=args.browser,
            executor=args.executor, executor_adapter=args.executor_adapter, ca_file=args.ca_file,
            ai_provider=ai_provider,
        )
    except AuthorizationError as exc:
        print(f"denied: {exc}", file=sys.stderr)
        return 2
    except RuntimeError as exc:  # BrowserUnavailable, ExecutorError, BudgetExceeded
        print(f"error: {exc}", file=sys.stderr)
        return 3
    print(
        f"wrote {args.out / 'report.json'} and {args.out / 'report.md'}: "
        f"{len(report['evidence'])} evidence, {len(report['findings'])} findings, "
        f"{len(report['unknowns'])} unknowns, {len(report['denials'])} denials"
        + (f", {len(report['ai_findings'])} AI findings ({len(report['ai']['rejected'])} rejected)" if "ai_findings" in report else "")
    )
    if isinstance(report.get("ai"), dict) and report["ai"].get("error"):
        print(f"warning: AI step failed; report written without AI findings: {report['ai']['error']}", file=sys.stderr)
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
