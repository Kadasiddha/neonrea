"""Optional local AI synthesis: deterministic, offline and loopback-only tests."""

from __future__ import annotations

import io
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from neonrea.ai import AIError, AIQuota, make_provider
from neonrea.ai.offline import OfflineProvider, prompt_sha256
from neonrea.ai.openai_compat import check_loopback_url, strip_thinking
from neonrea.ai.synthesis import build_messages, extract_json_object, synthesize, vet_claims
from neonrea.cli import main, run
from neonrea.report import POLICY, validate_report

ROOT = Path(__file__).resolve().parents[1]
AUTH = ROOT / "fixtures" / "authorization.json"
AI_FIXTURE = ROOT / "fixtures" / "ai" / "offline_response.json"
NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
NOW_ARG = ["--now", "2026-12-19T12:00:00Z"]
FORBIDDEN = [
    "AKIAEXAMPLEFAKE12345", "ghp_FAKEFAKE", "s3cr3t-csrf-value", "hunter2hunter2", "person@example.com",
    "support@lantern.example", "555-123-4567", "PRIVATE-MEMBER-LIST", "ADMIN-SECRET-PAGE", "BUNDLE-CONTENT-MARKER",
]
GOOD_JSON = json.dumps({"claims": [
    {"claim": "Navigation is plain links between documents.", "evidence_ids": ["E0011"], "kind": "architecture"},
    {"claim": "Invented claim.", "evidence_ids": ["E0404"], "kind": "risk"},
]})
API_KEY = "local-test-key-123456"


class FakeModelServer:
    """OpenAI-compatible chat-completions server on 127.0.0.1 (port 0) that records requests."""

    def __init__(self, content: str = GOOD_JSON, *, models=("fake-model",), delay: float = 0.0, raw_body: bytes | None = None,
                 status: int = 200, location: str | None = None):
        self.content, self.models, self.delay, self.raw_body, self.status, self.location = content, models, delay, raw_body, status, location
        self.requests: list[dict] = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def _reply(self, payload: bytes, ctype: str = "application/json"):
                if server.delay:
                    time.sleep(server.delay)
                self.send_response(server.status)
                if server.location:
                    self.send_header("Location", server.location)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_GET(self):  # noqa: N802
                server.requests.append({"method": "GET", "path": self.path, "headers": dict(self.headers), "body": None})
                self._reply(json.dumps({"object": "list", "data": [{"id": m, "object": "model"} for m in server.models]}).encode())

            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"null")
                server.requests.append({"method": "POST", "path": self.path, "headers": dict(self.headers), "body": body})
                if server.raw_body is not None:
                    return self._reply(server.raw_body)
                self._reply(json.dumps({
                    "id": "cmpl-1", "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": server.content}, "finish_reason": "stop"}],
                }).encode())

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()

    def posts(self) -> list[dict]:
        return [r for r in self.requests if r["method"] == "POST"]

    def prompt_text(self) -> str:
        return json.dumps([r["body"]["messages"] for r in self.posts()], ensure_ascii=False)


def _analyze(out: Path, *extra: str) -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(["analyze", "--auth", str(AUTH), "--out", str(out), *NOW_ARG, *extra])
    return code, stdout.getvalue(), stderr.getvalue()


class OfflineEndToEnd(unittest.TestCase):
    def test_offline_cli_produces_grounded_ai_findings(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "o"
            code, stdout, _ = _analyze(out, "--ai", "offline", "--ai-fixture", str(AI_FIXTURE))
            self.assertEqual(code, 0)
            self.assertIn("AI findings", stdout)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(validate_report(report), [])
            ids = {e["id"] for e in report["evidence"]}
            self.assertEqual([a["id"] for a in report["ai_findings"]], ["A001", "A002", "A003", "A004"])
            for a in report["ai_findings"]:
                self.assertEqual(a["confidence"], "inferred")
                self.assertEqual(a["basis"], "model:offline/fixture-v1")
                self.assertTrue(a["evidence_ids"] and set(a["evidence_ids"]) <= ids)
            reasons = [r["reason"] for r in report["ai"]["rejected"]]
            self.assertEqual(len(reasons), 3)
            self.assertTrue(any("unknown evidence: E9999" in r for r in reasons))
            self.assertTrue(any("no evidence" in r for r in reasons))
            self.assertTrue(any("kind" in r for r in reasons))
            self.assertNotIn("person@example.com", json.dumps(report))  # rejected claim text is redacted too
            ai = report["ai"]
            self.assertEqual((ai["enabled"], ai["provider"], ai["calls_used"]), (True, "offline", 1))
            self.assertEqual(len(ai["prompt_sha256"]), 64)
            self.assertNotIn("No scanning, exploit execution, form submission or model inference was performed.", report["policy"])
            md = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn("## AI-assisted observations (inferred, local model)", md)
            self.assertIn("model inferences, not observations", md)
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main(["validate", str(out / "report.json")]), 0)

    def test_ai_off_leaves_report_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            report = run(AUTH, Path(d), now=NOW)
            self.assertNotIn("ai", report)
            self.assertNotIn("ai_findings", report)
            self.assertEqual(report["policy"], POLICY)

    def test_ai_options_without_provider_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            code, _, err = _analyze(Path(d) / "o", "--ai-model", "x")
            self.assertEqual(code, 2)
            self.assertIn("--ai PROVIDER", err)
            self.assertFalse((Path(d) / "o").exists())

    def test_offline_prompt_has_no_planted_secrets_and_is_deterministic(self):
        with tempfile.TemporaryDirectory() as d:
            p1 = OfflineProvider(AI_FIXTURE)
            p2 = OfflineProvider(AI_FIXTURE)
            r1 = run(AUTH, Path(d) / "a", now=NOW, ai_provider=p1)
            r2 = run(AUTH, Path(d) / "b", now=NOW, ai_provider=p2)
            prompt = json.dumps(p1.prompts, ensure_ascii=False)
            for marker in FORBIDDEN:
                self.assertNotIn(marker, prompt)
            self.assertNotIn(str(ROOT), prompt)  # no local paths from the authorization record
            self.assertEqual(r1["ai"]["prompt_sha256"], r2["ai"]["prompt_sha256"])
            self.assertEqual(r1["ai_findings"], r2["ai_findings"])

    def test_offline_fixture_keyed_by_prompt_hash(self):
        with tempfile.TemporaryDirectory() as d:
            report = run(AUTH, Path(d) / "base", now=NOW)
            messages, _ = build_messages(report, AIQuota().max_input_chars)
            keyed = json.dumps({"claims": [{"claim": "Keyed response.", "evidence_ids": ["E0001"], "kind": "question"}]})
            provider = OfflineProvider({"responses": {prompt_sha256(messages): keyed}})
            findings, _ = synthesize(report, provider)
            self.assertEqual([f["claim"] for f in findings], ["Keyed response."])
            with self.assertRaises(AIError):
                OfflineProvider({"responses": {}}).complete(messages, max_tokens=10)

    def test_garbage_output_keeps_report_and_exits_4(self):
        with tempfile.TemporaryDirectory() as d:
            fixture = Path(d) / "garbage.json"
            fixture.write_text(json.dumps("I cannot comply. {not json"), encoding="utf-8")
            out = Path(d) / "o"
            code, _, err = _analyze(out, "--ai", "offline", "--ai-fixture", str(fixture))
            self.assertEqual(code, 4)
            self.assertIn("warning: AI step failed", err)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(validate_report(report), [])
            self.assertNotIn("ai_findings", report)
            self.assertIn("not valid JSON", report["ai"]["error"])
            self.assertEqual(report["ai"]["calls_used"], 2)  # one retry, within the default quota of 3
            self.assertTrue(report["findings"])
            self.assertIn("The AI step failed", (out / "report.md").read_text(encoding="utf-8"))

    def test_bad_offline_configuration_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            code, _, err = _analyze(Path(d) / "o", "--ai", "offline")
            self.assertEqual(code, 2)
            self.assertIn("--ai-fixture", err)
            code, _, _ = _analyze(Path(d) / "o", "--ai", "offline", "--ai-fixture", str(Path(d) / "missing.json"))
            self.assertEqual(code, 2)
            code, _, _ = _analyze(Path(d) / "o", "--ai", "offline", "--ai-fixture", str(AI_FIXTURE), "--ai-max-calls", "50")
            self.assertEqual(code, 2)
            self.assertFalse((Path(d) / "o").exists())


class LoopbackServer(unittest.TestCase):
    def test_think_block_and_code_fence_parsed_request_shape(self):
        content = "<think>The user wants JSON. AKIAEXAMPLEFAKE12345</think>\nSure:\n```json\n" + GOOD_JSON + "\n```\n"
        with FakeModelServer(content) as srv, tempfile.TemporaryDirectory() as d:
            out = Path(d) / "o"
            code, _, _ = _analyze(out, "--ai", "neoncoder", "--ai-base-url", srv.base_url)
            self.assertEqual(code, 0)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual([a["claim"] for a in report["ai_findings"]], ["Navigation is plain links between documents."])
            self.assertEqual(report["ai_findings"][0]["basis"], "model:neoncoder/fake-model")
            self.assertEqual(report["ai"]["rejected"][0]["reason"], "cites unknown evidence: E0404")
            self.assertEqual(report["ai"]["base_url_host"], "127.0.0.1")
            self.assertEqual([r["path"] for r in srv.requests], ["/v1/models", "/v1/chat/completions"])
            body = srv.posts()[0]["body"]
            self.assertIs(body["enable_thinking"], False)
            self.assertIs(body["chat_template_kwargs"]["enable_thinking"], False)
            self.assertEqual(body["temperature"], 0)
            self.assertEqual(body["max_tokens"], 800)
            self.assertIs(body["stream"], False)
            self.assertEqual(body["model"], "fake-model")
            self.assertTrue(all("Authorization" not in r["headers"] for r in srv.requests))
            self.assertNotIn("AKIAEXAMPLEFAKE12345", (out / "report.json").read_text(encoding="utf-8"))

    def test_api_key_only_from_named_env_var_and_never_stored(self):
        with FakeModelServer() as srv, tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"NEONREA_TEST_AI_KEY": API_KEY}):
            out = Path(d) / "o"
            code, stdout, err = _analyze(out, "--ai", "openai-compatible", "--ai-base-url", srv.base_url,
                                         "--ai-model", "m1", "--ai-key-env", "NEONREA_TEST_AI_KEY")
            self.assertEqual(code, 0)
            self.assertEqual([r["path"] for r in srv.requests], ["/v1/chat/completions"])  # model given: no discovery
            self.assertEqual(srv.requests[0]["headers"].get("Authorization"), f"Bearer {API_KEY}")
            for text in ((out / "report.json").read_text(encoding="utf-8"), (out / "report.md").read_text(encoding="utf-8"), stdout, err):
                self.assertNotIn(API_KEY, text)
            # A key value passed where a variable name is expected is refused, not used.
            code, _, err = _analyze(Path(d) / "p", "--ai", "openai-compatible", "--ai-base-url", srv.base_url, "--ai-key-env", "sk-abc/def")
            self.assertEqual(code, 2)
            code, _, err = _analyze(Path(d) / "p", "--ai", "openai-compatible", "--ai-base-url", srv.base_url, "--ai-key-env", "NEONREA_UNSET_VAR_X")
            self.assertEqual(code, 2)
            self.assertIn("not set", err)

    def test_planted_secrets_never_reach_the_model(self):
        with FakeModelServer() as srv, tempfile.TemporaryDirectory() as d:
            report = run(AUTH, Path(d) / "base", now=NOW)
            # Simulate a hand-edited report: a raw secret in a summary and private content in a data blob.
            report["evidence"][0]["summary"] += " token=hunter2hunter2 AKIAEXAMPLEFAKE12345"
            report["evidence"][0]["data"]["blob"] = "BUNDLE-CONTENT-MARKER"
            provider = make_provider("openai-compatible", base_url=srv.base_url, model="m")
            synthesize(report, provider)
            prompt = srv.prompt_text()
            self.assertIn("E0001", prompt)
            for marker in FORBIDDEN:
                self.assertNotIn(marker, prompt)
            # And through the CLI, end to end.
            srv.requests.clear()
            code, _, _ = _analyze(Path(d) / "o", "--ai", "neoncoder", "--ai-base-url", srv.base_url)
            self.assertEqual(code, 0)
            prompt = srv.prompt_text()
            for marker in FORBIDDEN + [str(ROOT)]:
                self.assertNotIn(marker, prompt)

    def test_redirects_not_followed_and_env_proxies_ignored(self):
        with FakeModelServer(status=302, location="http://203.0.113.9/v1/chat/completions") as srv:
            provider = make_provider("openai-compatible", base_url=srv.base_url, model="m")
            with self.assertRaisesRegex(AIError, "HTTP 302"):
                provider.complete([{"role": "user", "content": "x"}], max_tokens=10)
            self.assertEqual(len(srv.requests), 1)
        with FakeModelServer() as srv, mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9", "NO_PROXY": ""}):
            provider = make_provider("openai-compatible", base_url=srv.base_url, model="m")
            self.assertEqual(provider.complete([{"role": "user", "content": "x"}], max_tokens=10), GOOD_JSON)

    def test_garbage_from_server_keeps_report(self):
        with FakeModelServer("no json here, sorry") as srv, tempfile.TemporaryDirectory() as d:
            out = Path(d) / "o"
            code, _, _ = _analyze(out, "--ai", "neoncoder", "--ai-base-url", srv.base_url)
            self.assertEqual(code, 4)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(validate_report(report), [])
            self.assertNotIn("ai_findings", report)
            # Quota 3 = model discovery + chat + one retry.
            self.assertEqual([r["method"] for r in srv.requests], ["GET", "POST", "POST"])
            self.assertEqual(report["ai"]["calls_used"], 3)

    def test_unreachable_server_keeps_report(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "o"
            code, _, err = _analyze(out, "--ai", "neoncoder", "--ai-base-url", f"http://127.0.0.1:{port}/v1")
            self.assertEqual(code, 4)
            self.assertIn("could not reach", err)
            self.assertTrue((out / "report.json").is_file())


class LoopbackOnly(unittest.TestCase):
    REFUSED = [
        "https://api.openai.com/v1",
        "http://10.0.0.1/v1",
        "http://10.0.0.1:8080/v1",
        "http://localhost.evil.com/v1",
        "http://127.0.0.1.nip.io/v1",
        "http://user@127.0.0.1:8080/v1",
        "http://user:pass@127.0.0.1:8080/v1",
        "http://127.0.0.1@evil.com/v1",
        "http://127.0.0.1:8080@evil.com/v1",
        "http://evil.com#@127.0.0.1/v1",
        "http://evil.com\\@127.0.0.1/v1",
        "http://evil.com?@127.0.0.1/v1",
        "http://0.0.0.0:8080/v1",
        "http://2130706433/v1",
        "http://127.1/v1",
        "http://[::ffff:10.0.0.1]/v1",
        "http://[fe80::1]/v1",
        "ftp://127.0.0.1/v1",
        "file:///etc/passwd",
        "127.0.0.1:8080/v1",
        "http://127.0.0.1:99999/v1",
        "http:// 127.0.0.1/v1",
        "",
    ]
    ACCEPTED = ["http://127.0.0.1:8080/v1", "https://127.0.0.2/v1", "http://[::1]:8080/v1", "http://localhost:8080/v1"]

    def test_non_loopback_refused_before_any_socket(self):
        def boom(*a, **k):
            raise AssertionError("a socket was opened")

        with mock.patch("socket.create_connection", side_effect=boom), mock.patch("socket.socket.connect", side_effect=boom):
            for url in self.REFUSED:
                with self.subTest(url=url):
                    with self.assertRaises(AIError):
                        make_provider("openai-compatible", base_url=url, model="m")
                    with self.assertRaises(AIError):
                        make_provider("neoncoder", base_url=url or "http://", model="m")
            for url in self.ACCEPTED:
                with self.subTest(url=url):
                    check_loopback_url(url)
                    make_provider("openai-compatible", base_url=url, model="m")

    def test_cli_refuses_remote_url_before_observing(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("socket.create_connection", side_effect=AssertionError("socket")):
            code, _, err = _analyze(Path(d) / "o", "--ai", "openai-compatible", "--ai-base-url", "https://api.openai.com/v1")
            self.assertEqual(code, 2)
            self.assertIn("not loopback", err)
            self.assertFalse((Path(d) / "o").exists())
            code, _, err = _analyze(Path(d) / "o", "--ai", "openai-compatible")
            self.assertEqual(code, 2)
            self.assertIn("--ai-base-url", err)


class Quotas(unittest.TestCase):
    MSG = [{"role": "user", "content": "x"}]

    def test_quota_bounds(self):
        for kwargs in ({"max_calls": 0}, {"max_calls": 11}, {"max_input_chars": 10}, {"max_output_tokens": 100_000},
                       {"timeout_s": 0}, {"timeout_s": 10_000}, {"max_calls": True}, {"max_calls": 2.5}):
            with self.subTest(kwargs=kwargs), self.assertRaises(AIError):
                AIQuota(**kwargs)
        self.assertEqual(AIQuota().to_dict(), {"max_calls": 3, "max_input_chars": 24000, "max_output_tokens": 800, "timeout_s": 60.0})

    def test_call_quota(self):
        with FakeModelServer("garbage") as srv, tempfile.TemporaryDirectory() as d:
            code, _, _ = _analyze(Path(d) / "o", "--ai", "openai-compatible", "--ai-base-url", srv.base_url, "--ai-model", "m", "--ai-max-calls", "1")
            self.assertEqual(code, 4)
            self.assertEqual(len(srv.requests), 1)
            provider = make_provider("openai-compatible", base_url=srv.base_url, model="m", quota=AIQuota(max_calls=2))
            provider.complete(self.MSG, max_tokens=5)
            provider.complete(self.MSG, max_tokens=5)
            with self.assertRaisesRegex(AIError, "quota exhausted"):
                provider.complete(self.MSG, max_tokens=5)
            self.assertEqual(len(srv.requests), 3)

    def test_input_truncated_to_quota(self):
        with tempfile.TemporaryDirectory() as d:
            report = run(AUTH, Path(d), now=NOW)
            report["evidence"] = report["evidence"] * 40  # inflate (validation is not needed for the prompt)
            messages, omitted = build_messages(report, 2_000)
            self.assertLessEqual(sum(len(m["content"]) for m in messages), 2_000)
            self.assertGreater(omitted, 0)
            self.assertIn("omitted to fit the input quota", messages[1]["content"])
            provider = OfflineProvider({"default": GOOD_JSON}, quota=AIQuota(max_input_chars=2_000))
            synthesize(report, provider)  # does not trip the provider's own input check
            with self.assertRaisesRegex(AIError, "input quota"):
                provider.complete([{"role": "user", "content": "y" * 2_001}], max_tokens=10)
            with self.assertRaisesRegex(AIError, "output quota"):
                provider.complete(self.MSG, max_tokens=801)

    def test_output_size_caps(self):
        with FakeModelServer("z" * 10_000) as srv:
            provider = make_provider("openai-compatible", base_url=srv.base_url, model="m", quota=AIQuota(max_output_tokens=16))
            self.assertEqual(len(provider.complete(self.MSG, max_tokens=16)), 16 * 8)
        with FakeModelServer(raw_body=b"{" + b" " * 1_100_000 + b"}") as srv:
            provider = make_provider("openai-compatible", base_url=srv.base_url, model="m")
            with self.assertRaisesRegex(AIError, "exceeds"):
                provider.complete(self.MSG, max_tokens=10)

    def test_timeout_with_slow_server(self):
        with FakeModelServer(delay=3.0) as srv:
            provider = make_provider("openai-compatible", base_url=srv.base_url, model="m", quota=AIQuota(timeout_s=1))
            started = time.monotonic()
            with self.assertRaisesRegex(AIError, "did not answer within 1 s"):
                provider.complete(self.MSG, max_tokens=10)
            self.assertLess(time.monotonic() - started, 2.5)


class Parsing(unittest.TestCase):
    def test_strip_thinking(self):
        self.assertEqual(strip_thinking("<think>a\nb</think>\n{\"x\":1}"), '{"x":1}')
        self.assertEqual(strip_thinking("ok <THINK>never closed"), "ok")
        self.assertEqual(strip_thinking("<think>1</think>a<think>2</think>b"), "ab")

    def test_extract_json_object(self):
        self.assertEqual(extract_json_object('```json\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(extract_json_object('prefix {bad} then {"b": [1, {"c": 2}]} tail'), {"b": [1, {"c": 2}]})
        self.assertIsNone(extract_json_object("[1, 2]"))
        self.assertIsNone(extract_json_object("nothing"))
        self.assertIsNone(extract_json_object(None))

    def test_vet_claims(self):
        ids = {"E0001", "E0002"}
        accepted, rejected = vet_claims({"claims": [
            {"claim": "ok", "evidence_ids": ["E0001", "E0001", "E0002"], "kind": "risk"},
            {"claim": "missing", "evidence_ids": ["E0001", "E0003"], "kind": "risk"},
            {"claim": "none", "evidence_ids": [], "kind": "risk"},
            {"claim": "ids not list", "evidence_ids": "E0001", "kind": "risk"},
            {"claim": "", "evidence_ids": ["E0001"], "kind": "risk"},
            {"claim": "bad kind", "evidence_ids": ["E0001"], "kind": "fact"},
            "not an object",
            {"claim": "x" * 2000, "evidence_ids": ["E0002"], "kind": "question"},
        ]}, ids)
        self.assertEqual(len(accepted), 2)
        self.assertEqual(accepted[0]["evidence_ids"], ["E0001", "E0002"])
        self.assertLessEqual(len(accepted[1]["claim"]), 500)
        self.assertEqual([r["index"] for r in rejected], [1, 2, 3, 4, 5, 6])
        self.assertEqual(rejected[0]["reason"], "cites unknown evidence: E0003")
        self.assertEqual(vet_claims({"no": "claims"}, ids)[0], [])
        many = {"claims": [{"claim": f"c{i}", "evidence_ids": ["E0001"], "kind": "risk"} for i in range(25)]}
        accepted, rejected = vet_claims(many, ids)
        self.assertEqual((len(accepted), len(rejected)), (20, 5))


class Validation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as d:
            cls.report = run(AUTH, Path(d), now=NOW, ai_provider=OfflineProvider(AI_FIXTURE))

    def _copy(self):
        return json.loads(json.dumps(self.report))

    def test_valid(self):
        self.assertEqual(validate_report(self._copy()), [])

    def test_invalid_ai_findings_detected(self):
        cases = {
            "observed": lambda r: r["ai_findings"][0].update(confidence="observed"),
            "basis": lambda r: r["ai_findings"][0].update(basis="trust me"),
            "missing evidence": lambda r: r["ai_findings"][0].update(evidence_ids=["E9999"]),
            "no evidence": lambda r: r["ai_findings"][0].update(evidence_ids=[]),
            "kind": lambda r: r["ai_findings"][0].update(kind="fact"),
            "duplicate": lambda r: r["ai_findings"][1].update(id="A001"),
            "no ai block": lambda r: r.pop("ai"),
            "disabled": lambda r: r["ai"].update(enabled=False),
        }
        for name, mutate in cases.items():
            with self.subTest(name=name):
                r = self._copy()
                mutate(r)
                self.assertTrue(validate_report(r))

    def test_malformed_ai_input_never_raises(self):
        for value in (None, 1, "x", [1], [None], [{"id": 1}], [{"evidence_ids": "E0001"}], {"a": 1}):
            for key in ("ai_findings", "ai"):
                with self.subTest(key=key, value=value):
                    r = self._copy()
                    r[key] = value
                    self.assertTrue(validate_report(r))
        r = self._copy()
        r["ai"]["rejected"] = "x"
        self.assertTrue(validate_report(r))


if __name__ == "__main__":
    unittest.main()


class AIExports(unittest.TestCase):
    def test_ai_findings_in_html_csv_sarif(self):
        import csv
        import io
        import tempfile
        from pathlib import Path as _P

        from neonrea.cli import main as _main
        from neonrea.export import to_csv, to_html, to_sarif

        root = _P(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as d:
            rc = _main(["analyze", "--auth", str(root / "fixtures" / "authorization.json"), "--out", d,
                        "--now", "2026-12-19T12:00:00Z", "--ai", "offline",
                        "--ai-fixture", str(root / "fixtures" / "ai" / "offline_response.json")])
            self.assertEqual(rc, 0)
            rep = json.loads((_P(d) / "report.json").read_text(encoding="utf-8"))
        ai = rep["ai_findings"]
        self.assertTrue(ai)
        html = to_html(rep)
        self.assertIn("AI-assisted observations", html)
        self.assertNotIn("<script", html)
        rows = list(csv.reader(io.StringIO(to_csv(rep))))
        self.assertEqual(len(rows) - 1, len(rep["findings"]) + len(ai))
        self.assertTrue(any(r[1].startswith("ai-") and r[2] == "inferred" for r in rows[1:]))
        sarif = to_sarif(rep)
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), len(rep["findings"]) + len(ai))
        self.assertTrue(any(x["ruleId"].startswith("neonrea/ai-") for x in results))


class AITimeoutFlag(unittest.TestCase):
    def _run(self, *extra):
        from neonrea.cli import main as _main
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as d, redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()):
            rc = _main(["analyze", "--auth", str(root / "fixtures" / "authorization.json"), "--out", d,
                        "--now", "2026-12-19T12:00:00Z", *extra])
        return rc, err.getvalue()

    def test_timeout_needs_ai_and_is_bounded(self):
        self.assertEqual(self._run("--ai-timeout", "30")[0], 2)
        fixture = str(Path(__file__).resolve().parents[1] / "fixtures" / "ai" / "offline_response.json")
        self.assertEqual(self._run("--ai", "offline", "--ai-fixture", fixture, "--ai-timeout", "0")[0], 2)
        self.assertEqual(self._run("--ai", "offline", "--ai-fixture", fixture, "--ai-timeout", "601")[0], 2)
        self.assertEqual(self._run("--ai", "offline", "--ai-fixture", fixture, "--ai-timeout", "300")[0], 0)
