"""Static repository audit (target kind local_repo) against fixtures/sample_repo.

Secret-looking files are created at test time in a temporary copy, so none are committed.
"""

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from neonrea import observe_repo as repo_mod
from neonrea.cli import main, run
from neonrea.evidence import EvidenceStore
from neonrea.observe_repo import (
    detect_spdx,
    is_secret_like,
    observe_repo,
    parse_cargo,
    parse_go_mod,
    parse_package_json,
    parse_pyproject,
    parse_requirements,
    safe_url,
)
from neonrea.report import validate_report
from neonrea.scope import AuthorizationError, load_authorization

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "sample_repo"
AUTH_TEMPLATE = json.loads((ROOT / "fixtures" / "repo_authorization.json").read_text(encoding="utf-8"))
NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
NOW_ARG = "2026-12-19T12:00:00Z"

PLANTED = {
    ".env": "API_KEY=sk_test_FAKE_DO_NOT_LEAK_123\nDB_PASSWORD=FAKE-ENV-PASSWORD-MARKER\n",
    ".env.production": "SESSION=FAKE-ENV-PROD-MARKER\n",
    "deploy.key": "FAKE-PRIVATE-KEY-MATERIAL-XYZ\n",
    "config/id_rsa": "FAKE-SSH-KEY-MARKER\n",
    ".npmrc": "//registry.example.invalid/:_authToken=FAKE-NPM-TOKEN-MARKER\n",
    "config/client_secret.json": '{"secret": "FAKE-CLIENT-SECRET-MARKER"}\n',
    "private/notes.txt": "PRIVATE-NOTES-MARKER\n",
    "node_modules/leftpad/package.json": '{"dependencies": {"NODE-MODULES-MARKER": "1.0.0"}}\n',
    "dist/bundle.js": "DIST-BUNDLE-MARKER\n",
    ".git/config": "[remote]\nurl = https://user:FAKE-GIT-CONFIG-MARKER@git.example.invalid/x\n",
}
FORBIDDEN = [
    "sk_test_FAKE_DO_NOT_LEAK_123", "FAKE-ENV-PASSWORD-MARKER", "FAKE-ENV-PROD-MARKER",
    "FAKE-PRIVATE-KEY-MATERIAL-XYZ", "FAKE-SSH-KEY-MARKER", "FAKE-NPM-TOKEN-MARKER",
    "FAKE-CLIENT-SECRET-MARKER", "PRIVATE-NOTES-MARKER", "NODE-MODULES-MARKER", "DIST-BUNDLE-MARKER",
    "FAKE-GIT-CONFIG-MARKER", "FAKE_TOKEN_DO_NOT_LEAK_456", "FAKE_INDEX_PASSWORD_789", "deploy-bot", "ci-reader",
    "OUTSIDE-SECRET-MARKER",
]


def make_repo(base: Path, planted: bool = True, **target_overrides) -> Path:
    """Copy the fixture into base/sample_repo, plant secret files, and write base/auth.json."""
    shutil.copytree(FIXTURE, base / "sample_repo")
    if planted:
        for rel, text in PLANTED.items():
            path = base / "sample_repo" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    data = json.loads(json.dumps(AUTH_TEMPLATE))
    data["target"].update(target_overrides)
    auth = base / "auth.json"
    auth.write_text(json.dumps(data), encoding="utf-8")
    return auth


def write_auth(base: Path, **target_overrides) -> Path:
    data = json.loads(json.dumps(AUTH_TEMPLATE))
    data["target"].update(target_overrides)
    auth = base / "auth.json"
    auth.write_text(json.dumps(data), encoding="utf-8")
    return auth


class RepoAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        cls.auth = make_repo(cls.base)
        cls.out = cls.base / "out"
        cls.report = run(cls.auth, cls.out, now=NOW)
        cls.json_text = (cls.out / "report.json").read_text(encoding="utf-8")
        cls.md_text = (cls.out / "report.md").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def structure(self):
        return next(e for e in self.report["evidence"] if e["observation_type"] == "repo_structure")

    def manifest(self, path):
        return next(e for e in self.report["evidence"] if e["observation_type"] == "repo_manifest" and e["target"] == path)

    def test_planted_secrets_never_in_outputs(self):
        for marker in FORBIDDEN:
            with self.subTest(marker=marker):
                self.assertNotIn(marker, self.json_text)
                self.assertNotIn(marker, self.md_text)

    def test_secret_files_never_opened(self):
        opened = []
        real = repo_mod._open_regular

        def spy(path, **kwargs):
            opened.append(Path(path).name)
            return real(path, **kwargs)

        scope = load_authorization(self.auth, NOW)
        with mock.patch.object(repo_mod, "_open_regular", spy), mock.patch("builtins.open", side_effect=AssertionError("open() used")):
            observe_repo(scope, EvidenceStore(scope.auth_id, NOW))
        self.assertTrue(opened)
        for name in opened:
            self.assertFalse(is_secret_like(name), name)
        self.assertNotIn("notes.txt", opened)

    def test_secret_files_recorded_as_denials_by_name_only(self):
        denied = {d["target"]: d["reason"] for d in self.report["denials"]}
        for rel in (".env", ".env.production", "deploy.key", "config/id_rsa", ".npmrc", "config/client_secret.json"):
            with self.subTest(rel=rel):
                self.assertIn("contents not read", denied[rel])
        self.assertIn("deny rule", denied["private/"])
        data = self.structure()["data"]
        self.assertEqual(data["secret_like_count"], 6)
        self.assertEqual(data["skipped_dirs"], {".git": 1, "dist": 1, "node_modules": 1})
        claims = " ".join(f["claim"] for f in self.report["findings"] if f["category"] == "security")
        self.assertIn("6 secret-like file(s)", claims)

    def test_credentialed_urls_sanitized(self):
        data = self.manifest("requirements.txt")["data"]
        dep = next(d for d in data["dependencies"] if d["name"] == "garden-shared")
        self.assertEqual(dep["spec"], "git+https://git.example.invalid/lantern/garden-shared.git@v0.2.0")
        self.assertTrue(dep["credentials_removed"])
        self.assertEqual(data["index_urls"][0]["url"], "https://packages.example.invalid/simple")
        self.assertTrue(any("embed credentials" in f["claim"] for f in self.report["findings"]))

    def test_structure_evidence(self):
        data = self.structure()["data"]
        self.assertEqual(data["license_files"][0]["spdx"], "MIT")
        self.assertEqual(len(data["license_files"][0]["sha256"]), 64)
        self.assertEqual([c["path"] for c in data["ci_configs"]], [".github/workflows/ci.yml"])
        self.assertEqual(data["test_dirs"], ["tests"])
        self.assertEqual(data["readmes"][0]["path"], "README.md")
        self.assertEqual(data["lockfiles"], [])
        self.assertIn(".github", data["top_level_dirs"])
        self.assertFalse(data["truncated"])

    def test_manifest_evidence(self):
        pkg = self.manifest("package.json")["data"]
        pins = {d["name"]: d["pin"] for d in pkg["dependencies"]}
        self.assertEqual(pins, {"react": "exact", "react-dom": "range", "date-fns": "range", "tiny-plot-helper": "unbounded", "vite": "range", "eslint": "unbounded"})
        self.assertEqual(pkg["script_names"], ["build", "dev", "test"])
        self.assertNotIn("vite build", self.json_text)  # script commands are never recorded
        py = self.manifest("pyproject.toml")["data"]
        self.assertEqual(py["requires_python"], ">=3.11")
        self.assertEqual(py["build_backend"], "hatchling.build")

    def test_findings_grounded_and_labeled(self):
        self.assertEqual(validate_report(self.report), [])
        ids = {e["id"] for e in self.report["evidence"]}
        for f in self.report["findings"]:
            self.assertTrue(f["evidence_ids"] and set(f["evidence_ids"]) <= ids, f["id"])
            self.assertIn(f["confidence"], ("observed", "inferred"))
            if f["confidence"] == "inferred":
                self.assertTrue(f["basis"])
        claims = [f["claim"] for f in self.report["findings"]]
        self.assertTrue(any("React" in c for c in claims))
        self.assertTrue(any("License file LICENSE declares MIT" in c for c in claims))
        self.assertTrue(any("No npm lockfile" in c for c in claims))
        self.assertTrue(any("tiny-plot-helper (*)" in c and "eslint (latest)" in c for c in claims))
        self.assertTrue(any("CI workflows present" in c for c in claims))
        topics = {u["topic"] for u in self.report["unknowns"]}
        self.assertTrue({"runtime behaviour", "transitive dependencies and their licenses", "secret-like files"} <= topics)
        fids = {f["id"] for f in self.report["findings"]}
        self.assertTrue(self.report["suggestions"])
        for s in self.report["suggestions"]:
            self.assertTrue(set(s["based_on"]) <= fids)

    def test_scope_summary(self):
        s = self.report["scope"]
        self.assertEqual(s["target_kind"], "local_repo")
        self.assertEqual(s["max_files"], 500)
        self.assertEqual(s["root"], "sample_repo")


class RepoScope(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_paths_outside_root_and_deny_rules_refused(self):
        scope = load_authorization(make_repo(self.base, planted=False, deny_paths=["private/*", "*.sqlite"]), NOW)
        self.assertTrue(scope.check_path("src/plots.js").allowed)
        self.assertTrue(scope.check_path("notes#1:draft?.md").allowed)  # literal names, no URL parsing
        for bad in ("../outside.txt", "a/../../x", "private/notes.txt", "PRIVATE/Notes.txt", "data/app.SQLITE"):
            with self.subTest(bad=bad):
                self.assertFalse(scope.check_path(bad).allowed)

    def test_allowed_paths_limit_listing(self):
        auth = make_repo(self.base, planted=False, allowed_paths=["src/*", "package.json"])
        scope = load_authorization(auth, NOW)
        store = EvidenceStore(scope.auth_id, NOW)
        site = observe_repo(scope, store)
        self.assertEqual(site.repo.files, 3)
        self.assertGreater(site.repo.outside_allowed, 0)
        self.assertEqual([m["path"] for m in site.repo.manifests], ["package.json"])

    def test_loader_refusals(self):
        cases = [
            dict(allowed_observations=["repo_structure", "dom"]),
            dict(allowed_observations=["repo_structure", "port_scan"]),
            dict(target={"kind": "local_repo", "root": "sample_repo", "max_files": 0}),
            dict(target={"kind": "local_repo", "root": "sample_repo", "max_files": 10**9}),
            dict(target={"kind": "local_repo", "root": "sample_repo", "max_file_bytes": 10**10}),
            dict(target={"kind": "local_repo", "root": "sample_repo", "deny_paths": "private/*"}),
            dict(target={"kind": "local_repo", "root": "missing"}),
            dict(target={"kind": "local_repo", "root": os.path.abspath(os.sep)}),
        ]
        shutil.copytree(FIXTURE, self.base / "sample_repo")
        for overrides in cases:
            with self.subTest(overrides=overrides):
                data = json.loads(json.dumps(AUTH_TEMPLATE))
                data.update(overrides)
                path = self.base / "auth.json"
                path.write_text(json.dumps(data), encoding="utf-8")
                with self.assertRaises(AuthorizationError):
                    load_authorization(path, NOW)

    def test_fixture_kind_rejects_repo_observations(self):
        data = json.loads(json.dumps(AUTH_TEMPLATE))
        data["target"]["kind"] = "local_fixture"
        shutil.copytree(FIXTURE, self.base / "sample_repo")
        path = self.base / "auth.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(AuthorizationError):
            load_authorization(path, NOW)

    def test_symlink_escape_refused(self):
        auth = make_repo(self.base, planted=False)
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "package.json").write_text('{"dependencies": {"OUTSIDE-SECRET-MARKER": "1.0.0"}}', encoding="utf-8")
        (outside / "LICENSE").write_text("OUTSIDE-SECRET-MARKER", encoding="utf-8")
        repo = self.base / "sample_repo"
        try:
            os.symlink(outside, repo / "linked_dir", target_is_directory=True)
            os.symlink(outside / "package.json", repo / "vendor.json")
            os.symlink(repo / "README.md", repo / "README-alias.md")
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        report = run(auth, self.base / "out", now=NOW)
        text = (self.base / "out" / "report.json").read_text(encoding="utf-8") + (self.base / "out" / "report.md").read_text(encoding="utf-8")
        self.assertNotIn("OUTSIDE-SECRET-MARKER", text)
        denied = {d["target"]: d["reason"] for d in report["denials"]}
        self.assertIn("outside the authorized root", denied["linked_dir"])
        self.assertIn("outside the authorized root", denied["vendor.json"])
        self.assertNotIn("README-alias.md", denied)  # in-root links are simply not followed
        data = next(e for e in report["evidence"] if e["observation_type"] == "repo_structure")["data"]
        self.assertEqual(data["symlinks_not_followed"], 3)
        self.assertTrue(any("point outside the repository root" in f["claim"] for f in report["findings"]))

    def test_symlinked_root_child_license_not_read(self):
        """A LICENSE that is a symlink to an outside file is never opened."""
        auth = make_repo(self.base, planted=False)
        repo = self.base / "sample_repo"
        (repo / "LICENSE").unlink()
        (self.base / "secret.txt").write_text("OUTSIDE-SECRET-MARKER", encoding="utf-8")
        try:
            os.symlink(self.base / "secret.txt", repo / "LICENSE")
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        report = run(auth, self.base / "out", now=NOW)
        self.assertNotIn("OUTSIDE-SECRET-MARKER", json.dumps(report))
        self.assertTrue(any("No LICENSE" in f["claim"] for f in report["findings"]))

    def test_max_files_budget(self):
        auth = make_repo(self.base, planted=False, max_files=3)
        report = run(auth, self.base / "out", now=NOW)
        data = next(e for e in report["evidence"] if e["observation_type"] == "repo_structure")["data"]
        self.assertEqual(data["files"], 3)
        self.assertTrue(data["truncated"])
        self.assertTrue(any("file limit 3 reached" in d["reason"] for d in report["denials"]))
        self.assertTrue(any("max_files budget" in f["claim"] for f in report["findings"]))
        self.assertEqual(validate_report(report), [])

    def test_large_manifest_not_parsed(self):
        auth = make_repo(self.base, planted=False, max_file_bytes=1024)
        pkg = self.base / "sample_repo" / "package.json"
        pkg.write_text(pkg.read_text(encoding="utf-8") + " " * 2000, encoding="utf-8")
        report = run(auth, self.base / "out", now=NOW)
        denied = {d["target"]: d["reason"] for d in report["denials"]}
        self.assertIn("max_file_bytes", denied["package.json"])
        self.assertFalse(any(e["target"] == "package.json" for e in report["evidence"]))

    def test_cli_exit_codes(self):
        auth = make_repo(self.base, planted=False)
        for flags in (["--allow-network"], ["--browser"], ["--executor", "/bin/false"]):
            with self.subTest(flags=flags):
                err = io.StringIO()
                with redirect_stderr(err):
                    code = main(["analyze", "--auth", str(auth), "--out", str(self.base / "refused"), "--now", NOW_ARG, *flags])
                self.assertEqual(code, 2)
                self.assertIn("denied", err.getvalue())
                self.assertFalse((self.base / "refused").exists())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["analyze", "--auth", str(auth), "--out", str(self.base / "ok"), "--now", NOW_ARG]), 0)
            self.assertEqual(main(["validate", str(self.base / "ok" / "report.json")]), 0)


class RepoParsers(unittest.TestCase):
    def test_detect_spdx(self):
        cases = {
            b"                                 Apache License\n                           Version 2.0, January 2004": "Apache-2.0",
            b"MIT License\n\nPermission is hereby granted, free of charge, to any person": "MIT",
            b"Redistribution and use in source and binary forms, with or without\nmodification... 3. Neither the name of": "BSD-3-Clause",
            b"Redistribution and use in source and binary forms, with or without modification": "BSD-2-Clause",
            b"GNU GENERAL PUBLIC LICENSE\n Version 3, 29 June 2007": "GPL-3.0",
            b"GNU LESSER GENERAL PUBLIC LICENSE\n Version 3": "LGPL-3.0",
            b"GNU AFFERO GENERAL PUBLIC LICENSE\n Version 3": "AGPL-3.0",
            b"Mozilla Public License Version 2.0": "MPL-2.0",
            b"This is free and unencumbered software released into the public domain.": "Unlicense",
            b"// SPDX-License-Identifier: Apache-2.0 OR MIT": "Apache-2.0 OR MIT",
            b"All rights reserved. Do not distribute.": "unrecognized",
            b"\xff\xfe\x00garbage": "unrecognized",
        }
        for head, expected in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(detect_spdx(head), expected)

    def test_safe_url(self):
        cases = {
            "git+https://bot:tok3n@git.example.invalid/o/r.git@v1#egg=r": ("git+https://git.example.invalid/o/r.git@v1", True),
            "https://tokenonly@host.example.invalid:8443/simple?x=1": ("https://host.example.invalid:8443/simple", True),
            "git+ssh://git@github.com/o/r.git": ("git+ssh://github.com/o/r.git", False),
            "git@github.com:o/r.git": ("github.com:o/r.git", False),
            "https://[::1": ("invalid-url", False),
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(safe_url(raw), expected)

    def test_is_secret_like(self):
        for name in (".env", ".ENV.local", "prod.env", "server.PEM", "id_ed25519.pub", "creds.p12", "aws_credentials", "my-secret.yaml", ".npmrc", "terraform.tfvars"):
            with self.subTest(name=name):
                self.assertTrue(is_secret_like(name))
        for name in ("package.json", "environment.md", "keyboard.js", "README.md", "monkey.py"):
            with self.subTest(name=name):
                self.assertFalse(is_secret_like(name))

    def test_package_json_variants(self):
        data = parse_package_json(json.dumps({
            "dependencies": {"a": "next", "b": "github:o/r", "c": "file:../c", "d": "git+https://u:p@h.example.invalid/r.git", "e": 3},
            "scripts": {"x": "rm -rf / # FAKE-SCRIPT-MARKER"},
        }))
        pins = {d["name"]: (d["pin"], d["spec"]) for d in data["dependencies"]}
        self.assertEqual(pins["a"][0], "unbounded")
        self.assertEqual(pins["b"][0], "url")
        self.assertEqual(pins["c"], ("path", "file:"))
        self.assertEqual(pins["d"], ("url", "git+https://h.example.invalid/r.git"))
        self.assertEqual(pins["e"][0], "other")
        self.assertNotIn("FAKE-SCRIPT-MARKER", json.dumps(data))
        with self.assertRaises(ValueError):
            parse_package_json("[1, 2]")

    def test_requirements_variants(self):
        data = parse_requirements(
            "-r base.txt\n-e git+https://u:secretpw@h.example.invalid/x/lib.git#egg=lib\n"
            "-e ./local_pkg\nfoo[bar]>=1 ; python_version>'3.8'\nbaz \\\n  ==2.0 --hash=sha256:abc\n"
            "--index-url=https://u:pw@idx.example.invalid/simple\nhttps://files.example.invalid/pkg-1.0.tar.gz\n"
        )
        deps = {d["name"]: d for d in data["dependencies"]}
        self.assertEqual(deps["lib"]["spec"], "git+https://h.example.invalid/x/lib.git")
        self.assertEqual(deps["local_pkg"]["pin"], "path")
        self.assertEqual(deps["foo"]["spec"], ">=1")
        self.assertEqual(deps["baz"]["pin"], "exact")
        self.assertEqual(deps["pkg-1.0.tar.gz"]["pin"], "url")
        self.assertEqual(data["includes"], ["base.txt"])
        self.assertTrue(data["index_urls"][0]["credentials_removed"])
        self.assertNotIn("secretpw", json.dumps(data))

    def test_pyproject_poetry(self):
        data = parse_pyproject(
            '[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "^2.31"\nlocal = {path = "../x"}\n'
            'pinned = "1.2.3"\nany = "*"\n[tool.poetry.group.test.dependencies]\npytest = "^8"\n'
        )
        deps = {d["name"]: (d["pin"], d["group"]) for d in data["dependencies"]}
        self.assertEqual(data["requires_python"], "^3.11")
        self.assertEqual(deps, {"requests": ("range", "runtime"), "local": ("path", "runtime"), "pinned": ("exact", "runtime"), "any": ("unbounded", "runtime"), "pytest": ("range", "group:test")})

    def test_go_mod(self):
        data = parse_go_mod(
            "module example.invalid/app\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n"
            "require (\n\tgolang.org/x/text v0.14.0 // indirect\n\texample.invalid/lib v0.1.0\n)\n"
            "replace (\n\texample.invalid/lib => ../lib\n)\n"
        )
        self.assertEqual(data["go_version"], "1.22")
        self.assertEqual([(d["name"], d["group"]) for d in data["dependencies"]], [
            ("github.com/gin-gonic/gin", "runtime"), ("golang.org/x/text", "indirect"), ("example.invalid/lib", "runtime"),
        ])

    def test_cargo(self):
        data = parse_cargo(
            '[package]\nname = "x"\nlicense = "MIT OR Apache-2.0"\nrust-version = "1.75"\n'
            '[dependencies]\nserde = "1"\nexact = "=0.2.1"\nwild = "*"\npriv = { git = "https://u:tok@h.example.invalid/r" }\n'
            '[dev-dependencies]\nlocal = { path = "../l" }\n'
        )
        deps = {d["name"]: (d["pin"], d["group"]) for d in data["dependencies"]}
        self.assertEqual(deps, {"serde": ("range", "runtime"), "exact": ("exact", "runtime"), "wild": ("unbounded", "runtime"), "priv": ("url", "runtime"), "local": ("path", "dev")})
        self.assertNotIn("tok@", json.dumps(data))
        self.assertEqual(data["declared_license"], "MIT OR Apache-2.0")

    def test_license_mismatch_uses_nearest_license_file(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            auth = make_repo(base, planted=False)
            repo = base / "sample_repo"
            pkg = json.loads((repo / "package.json").read_text(encoding="utf-8"))
            pkg["license"] = "ISC"
            (repo / "package.json").write_text(json.dumps(pkg), encoding="utf-8")
            (repo / "packages" / "core").mkdir(parents=True)
            (repo / "packages" / "core" / "package.json").write_text('{"license": "Apache-2.0", "dependencies": {"x": "1.0.0"}}', encoding="utf-8")
            (repo / "packages" / "core" / "LICENSE").write_text("Apache License\nVersion 2.0, January 2004", encoding="utf-8")
            report = run(auth, base / "out", now=NOW)
            mismatches = [f["claim"] for f in report["findings"] if "differs from" in f["claim"]]
            self.assertEqual(mismatches, ["package.json declares license 'ISC', which differs from LICENSE (MIT)."])

    def test_unparseable_manifest_is_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            auth = make_repo(base, planted=False)
            (base / "sample_repo" / "Cargo.toml").write_text("[dependencies\nbroken", encoding="utf-8")
            report = run(auth, base / "out", now=NOW)
            self.assertTrue(any(u["topic"] == "dependencies in Cargo.toml" for u in report["unknowns"]))
            self.assertEqual(validate_report(report), [])


if __name__ == "__main__":
    unittest.main()
