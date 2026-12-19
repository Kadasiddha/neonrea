"""Regenerate the sample reports in samples/ from original fixtures only.

* samples/fixture/  : fixtures/sample_app (static fixture observer), plus report.html export
* samples/demo-http/: fixtures/demo_app served on 127.0.0.1:8799 (HTTP observer)
* samples/demo-browser/: same, plus optional Playwright rendering (skipped if unavailable)
* samples/repo/      : fixtures/sample_repo (static repository audit), plus HTML, CSV and SARIF exports

No network access beyond loopback. Run: python3 scripts/make_samples.py
"""

from __future__ import annotations

import functools
import sys
import threading
from datetime import datetime, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from neonrea.cli import run  # noqa: E402
import json  # noqa: E402

from neonrea.export import to_csv, to_html, to_sarif  # noqa: E402

NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
PORT = 8799


class DemoHandler(SimpleHTTPRequestHandler):
    server_version = "NeonREA-demo-server"
    sys_version = ""

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Set-Cookie", "demo_session=DEMO-COOKIE-VALUE; Path=/; HttpOnly")
        super().end_headers()

    def log_message(self, *args):
        pass


def main() -> int:
    handler = functools.partial(DemoHandler, directory=str(ROOT / "fixtures" / "demo_app"))
    httpd = ThreadingHTTPServer(("127.0.0.1", PORT), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        out = ROOT / "samples"
        r = run(ROOT / "fixtures" / "authorization.json", out / "fixture", now=NOW)
        print("fixture:", len(r["evidence"]), "evidence,", len(r["findings"]), "findings")
        (out / "fixture" / "report.html").write_text(to_html(r), encoding="utf-8")
        r = run(ROOT / "fixtures" / "repo_authorization.json", out / "repo", now=NOW)
        print("repo:", len(r["evidence"]), "evidence,", len(r["findings"]), "findings")
        (out / "repo" / "report.html").write_text(to_html(r), encoding="utf-8")
        with open(out / "repo" / "report.csv", "w", encoding="utf-8", newline="") as fh:
            fh.write(to_csv(r))
        (out / "repo" / "report.sarif").write_text(json.dumps(to_sarif(r), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        auth = ROOT / "fixtures" / "demo_app_authorization.json"
        r = run(auth, out / "demo-http", now=NOW)
        print("demo-http:", len(r["evidence"]), "evidence,", len(r["findings"]), "findings")
        try:
            r = run(auth, out / "demo-browser", now=NOW, browser=True)
            print("demo-browser:", len(r["evidence"]), "evidence,", len(r["findings"]), "findings")
        except RuntimeError as exc:
            print("demo-browser skipped:", exc)
    finally:
        httpd.shutdown()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
