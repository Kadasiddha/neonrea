"""Regression tests for defects found in the third independent review (repository audit and exports)."""

import copy
import io
import json
import os
import shutil
import tempfile
import unicodedata
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from neonrea import observe_repo as repo_mod
from neonrea.cli import main, run
from neonrea.export import _sarif_uri, to_csv, to_html, to_sarif
from neonrea.observe_repo import (
    ChangedDuringAudit,
    FileRef,
    _open_ref,
    parse_package_json,
    parse_pyproject,
    safe_url,
)
from neonrea.redact import redact_text
from neonrea.report import validate_report
from neonrea.scope import load_authorization

ROOT = Path(__file__).resolve().parents[1]
AUTH_TEMPLATE = json.loads((ROOT / "fixtures" / "repo_authorization.json").read_text(encoding="utf-8"))
NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)


class Review3(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()

    def make(self, files: dict, **target) -> Path:
        repo = self.base / "repo"
        repo.mkdir()
        for rel, content in files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        data = copy.deepcopy(AUTH_TEMPLATE)
        data["target"]["root"] = "repo"
        data["target"]["deny_paths"] = []
        data["target"].update(target)
        auth = self.base / "auth.json"
        auth.write_text(json.dumps(data), encoding="utf-8")
        return auth

    def go(self, auth: Path) -> tuple[dict, str]:
        report = run(auth, self.base / "out", now=NOW)
        out = self.base / "out"
        return report, (out / "report.json").read_text(encoding="utf-8") + (out / "report.md").read_text(encoding="utf-8")

    def test_1_deeply_nested_manifests_are_parse_errors(self):
        depth = 100_000
        auth = self.make({
            "package.json": "[" * depth + "]" * depth,
            "a/pyproject.toml": "a = " + "[" * depth + "]" * depth,
            "b/Cargo.toml": "a = " + "{b=" * 30_000 + "1" + "}" * 30_000,
            "c/package.json": '{"dependencies": {"left-pad": "1.0.0"}}',
        })
        report, _ = self.go(auth)
        manifests = {e["target"]: e["data"] for e in report["evidence"] if e["observation_type"] == "repo_manifest"}
        for rel in ("package.json", "a/pyproject.toml", "b/Cargo.toml"):
            self.assertEqual(manifests[rel]["parse_error"], "RecursionError", rel)
        self.assertEqual(manifests["c/package.json"]["dependencies"][0]["name"], "left-pad")  # audit continued

    def test_2_symlink_loop_is_denied_not_fatal(self):
        auth = self.make({"a.txt": "x"})
        repo = self.base / "repo"
        try:
            os.symlink("loop2", repo / "loop1")
            os.symlink("loop1", repo / "loop2")
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        scope = load_authorization(auth, NOW)
        scope.check_path("loop1/x")  # must not raise (pathlib raises RuntimeError on loops before 3.13)
        with mock.patch.object(Path, "resolve", side_effect=RuntimeError("Symlink loop")):
            self.assertFalse(scope.check_path("loop1/x").allowed)
        report, _ = self.go(auth)
        data = next(e for e in report["evidence"] if e["observation_type"] == "repo_structure")["data"]
        self.assertEqual(data["symlinks_not_followed"], 2)
        self.assertEqual(data["files"], 1)

    def test_3_paths_and_url_credentials_do_not_leak(self):
        pkg = {"name": "x", "dependencies": {
            "a": "/Users/alice/private/projA", "b": "~/work/projB", "c": "C:\\Users\\alice\\projC", "c2": "D:/alice/projD",
            "t": "~1.2.3",
            "h": "git+ssh://deploy:SSHPASSVAL@10.0.0.5/r.git", "i": "http://u:HTTPPASS@10.1.1.1:8080/x.tgz"},
            "engines": {"node": "https://u:ENGINEPASS@10.0.0.1", "npm": ">=9"}}
        pyp = (
            '[project]\nname="x"\nlicense={file="/Users/alice/secretproj/LICENSE"}\n'
            'dependencies=["https://user:PYPASS1@10.0.0.7:8080/pkg.whl", "foo @ file://localhost/Users/alice/wheels/foo.whl",'
            ' "bar >= 1 ; python_version > \'3\'"]\n'
        )
        auth = self.make({"package.json": json.dumps(pkg), "pyproject.toml": pyp})
        _, text = self.go(auth)
        for marker in ("alice", "SSHPASSVAL", "HTTPPASS", "ENGINEPASS", "PYPASS1"):
            self.assertNotIn(marker, text)

        npm = {d["name"]: (d["pin"], d["spec"]) for d in parse_package_json(json.dumps(pkg))["dependencies"]}
        self.assertEqual(npm["a"], ("path", "projA"))
        self.assertEqual(npm["b"], ("path", "projB"))
        self.assertEqual(npm["c"], ("path", "projC"))
        self.assertEqual(npm["c2"], ("path", "projD"))
        self.assertEqual(npm["t"], ("range", "~1.2.3"))  # an npm tilde range, not a home path
        self.assertEqual(parse_package_json(json.dumps(pkg))["engines"], {"node": "redacted-url", "npm": ">=9"})
        py = parse_pyproject(pyp)
        deps = {d["name"]: (d["pin"], d["spec"]) for d in py["dependencies"]}
        self.assertNotIn("https", deps)
        self.assertEqual(deps["pkg.whl"], ("url", "https://10.0.0.7:8080/pkg.whl"))
        self.assertEqual(deps["foo"], ("url", "file:foo.whl"))
        self.assertEqual(deps["bar"][0], "range")
        self.assertEqual(py["declared_license"], "file:LICENSE")
        self.assertEqual(safe_url("file://host/home/alice/x.whl")[0], "file:x.whl")
        self.assertEqual(safe_url("file:///Users/alice/x.whl")[0], "file:x.whl")
        # Defensive pass in the redactor covers any other route into the report or exports.
        red, kinds = redact_text("see ssh://deploy:hunter22@10.0.0.5/r.git and https://tok@github.com/o/r")
        self.assertNotIn("hunter22", red)
        self.assertNotIn("tok@", red)
        self.assertIn("ssh://[REDACTED:URL_CREDENTIALS]@10.0.0.5/r.git", red)
        self.assertIn("URL_CREDENTIALS", kinds)

    def test_4_deny_rules_match_across_unicode_normalization(self):
        nfc = unicodedata.normalize("NFC", "café")
        nfd = unicodedata.normalize("NFD", "café")
        auth = self.make({f"{nfd}/package.json": '{"dependencies": {"NFD-PRIVATE-MARKER": "1.0.0"}}', "a.txt": "x"},
                         deny_paths=[f"{nfc}/*"])
        _, text = self.go(auth)
        self.assertNotIn("NFD-PRIVATE-MARKER", text)
        scope = load_authorization(auth, NOW)
        self.assertFalse(scope.check_path(f"{nfd}/x.txt").allowed)
        self.assertFalse(scope.check_path(f"{nfc}/x.txt").allowed)

    def test_5_denials_and_secret_like_list_are_bounded(self):
        files = {f"k{i}.pem": "x" for i in range(3000)}
        files.update({f"logs/l{i}.log": "x" for i in range(3000)})
        files["a.txt"] = "x"
        auth = self.make(files, max_files=10, deny_paths=["logs/l*"])
        report, text = self.go(auth)
        self.assertLessEqual(len(report["denials"]), 201)
        self.assertIn("more denied path(s) not listed", report["denials"][-1]["reason"])
        data = next(e for e in report["evidence"] if e["observation_type"] == "repo_structure")["data"]
        self.assertTrue(data["truncated"])
        self.assertLessEqual(len(data["secret_like_files"]), 50)
        self.assertLess(len(text), 200_000)

    def test_6_non_utf8_file_names_do_not_break_report_writing(self):
        auth = self.make({"a.txt": "x"})
        repo = self.base / "repo"
        real = os.scandir
        weird = b"\xff.pem".decode("utf-8", "surrogateescape")  # what os.scandir yields for a non-UTF-8 name on Linux

        class FakeEntry:
            def __init__(self, name, path):
                self.name, self.path = name, path

            def is_symlink(self):
                return False

            def is_dir(self, follow_symlinks=True):
                return False

            def is_file(self, follow_symlinks=True):
                return True

            def stat(self, follow_symlinks=True):
                return os.stat(repo / "a.txt")

        class Ctx:
            def __init__(self, items):
                self.items = items

            def __enter__(self):
                return iter(self.items)

            def __exit__(self, *exc):
                return False

        def fake(path):
            with real(path) as it:
                entries = list(it)
            return Ctx(entries + [FakeEntry(weird, str(repo / "x.pem"))])

        with mock.patch.object(repo_mod.os, "scandir", fake):
            report, text = self.go(auth)
        data = next(e for e in report["evidence"] if e["observation_type"] == "repo_structure")["data"]
        self.assertEqual(data["secret_like_files"], ["\ufffd.pem"])
        self.assertNotIn("\udcff", text)

    def test_7_parent_swapped_for_symlink_is_not_followed(self):
        auth = self.make({"sub/package.json": '{"dependencies": {"inside": "1.0.0"}}'})
        repo = self.base / "repo"
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "package.json").write_text('{"dependencies": {"OUTSIDE-TOCTOU-MARKER": "1.0.0"}}', encoding="utf-8")
        try:
            os.symlink(outside, self.base / "probe", target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        real = repo_mod._observe_manifests

        def swapped(*args, **kwargs):
            shutil.rmtree(repo / "sub")
            os.symlink(outside, repo / "sub", target_is_directory=True)
            return real(*args, **kwargs)

        for dir_fd in sorted({repo_mod._DIR_FD, False}):  # POSIX dir_fd walk and the portable lstat fallback
            with self.subTest(dir_fd=dir_fd):
                if (repo / "sub").is_symlink():
                    (repo / "sub").unlink()
                    (repo / "sub").mkdir()
                    (repo / "sub" / "package.json").write_text('{"dependencies": {"inside": "1.0.0"}}', encoding="utf-8")
                with mock.patch.object(repo_mod, "_observe_manifests", swapped), mock.patch.object(repo_mod, "_DIR_FD", dir_fd):
                    report, text = self.go(auth)
                self.assertNotIn("OUTSIDE-TOCTOU-MARKER", text)
                reasons = [d["reason"] for d in report["denials"] if d["target"] == "sub/package.json"]
                self.assertTrue(reasons and "changed after it was listed" in reasons[0], reasons)

        # A same-path file with a different identity (replaced in place) is also refused.
        (self.base / "f.txt").write_text("x", encoding="utf-8")
        st = os.lstat(self.base / "f.txt")
        with _open_ref(FileRef(self.base, ("f.txt",), (st.st_dev, st.st_ino))) as fh:
            self.assertEqual(fh.read(), b"x")
        with self.assertRaises(ChangedDuringAudit):
            _open_ref(FileRef(self.base, ("f.txt",), (st.st_dev, st.st_ino + 1)))

    def test_8_malformed_reports_fail_validation_and_export_cleanly(self):
        report, _ = self.go(self.make({"package.json": '{"dependencies": {"react": "*"}}', "LICENSE": "MIT"}))
        self.assertEqual(validate_report(report), [])
        mutations = {
            "tool str": lambda r: r.__setitem__("tool", "x"),
            "policy int": lambda r: r.__setitem__("policy", 5),
            "limitations int": lambda r: r["evidence"][0].__setitem__("limitations", 5),
            "unknowns str": lambda r: r.__setitem__("unknowns", ["x"]),
            "scope list": lambda r: r.__setitem__("scope", []),
            "denials int": lambda r: r.__setitem__("denials", [1]),
            "findings int": lambda r: r.__setitem__("findings", 5),
            "evidence ids list": lambda r: r["findings"][0].__setitem__("evidence_ids", [["E0001"]]),
            "evidence id list": lambda r: r["evidence"][0].__setitem__("id", ["E0001"]),
        }
        for label, mutate in mutations.items():
            with self.subTest(label):
                bad = copy.deepcopy(report)
                mutate(bad)
                self.assertTrue(validate_report(bad))
                for fn in (to_html, to_csv, to_sarif):
                    with self.assertRaises(ValueError):
                        fn(bad)
        for value in ([], "x", 5, None, {"schema_version": 1}):
            self.assertTrue(validate_report(value))
        for content in (json.dumps({**report, "unknowns": ["x"]}), "[]", "{not json"):
            path = self.base / "bad.json"
            path.write_text(content, encoding="utf-8")
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                rc = main(["export", str(path), "--format", "html", "--out", str(self.base / "o.html")])
            self.assertEqual(rc, 1)
            self.assertTrue(err.getvalue().startswith("error: "))
            self.assertNotIn("Traceback", err.getvalue())

    def test_9_sarif_uri_rejects_credentials_and_encoded_traversal(self):
        for target in ("https://u:p@10.0.0.1/x", "http://tok@h.example/x", "%2e%2e/%2e%2e/etc/passwd",
                       "a/%2E%2E/b", "a%2fb", "a%5c..", "a/./../b"):
            self.assertIsNone(_sarif_uri(target), target)
        for target in ("src/app.py", "https://h.example/x", "package.json"):
            self.assertEqual(_sarif_uri(target), target)


if __name__ == "__main__":
    unittest.main()
