"""Extended static repository audit: more manifests, containers, CI, hygiene and tooling.

All repositories here are invented and created at test time; values marked FAKE must never
appear in any report.
"""

import copy
import json
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from neonrea import observe_repo as repo_mod
from neonrea.cli import run
from neonrea.observe_repo import (
    MAX_ACTIONS,
    MAX_HYGIENE_PATHS,
    MAX_LISTED,
    UnsafeXML,
    _manifest_kind,
    classify_action,
    classify_image,
    parse_compose,
    parse_composer,
    parse_csproj,
    parse_deno_json,
    parse_dockerfile,
    parse_gemfile,
    parse_gradle,
    parse_justfile,
    parse_makefile,
    parse_package_json,
    parse_pom,
    parse_pubspec,
    parse_pyproject,
    parse_tsconfig,
    parse_workflow,
)
from neonrea.report import validate_report

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_AUTH = ROOT / "fixtures" / "repo_authorization.json"
AUTH_TEMPLATE = json.loads(FIXTURE_AUTH.read_text(encoding="utf-8"))
NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
SHA = "3f1c2b9e8d7a6f5e4d3c2b1a0f9e8d7c6b5a4f3e"
DIGEST = "sha256:" + "ab" * 32

KITCHEN_SINK = {
    "Gemfile": (
        'source "https://gem-bot:FAKE-GEM-SOURCE-PASS@gems.example.invalid"\nruby "3.3.0"\n'
        'gem "rails", "~> 7.1"\ngem "private-gem", git: "https://u:FAKE-GEM-GIT-PASS@git.example.invalid/g.git"\n'
        'group :development, :test do\n  gem "rspec"\nend\n'
    ),
    "composer.json": json.dumps({
        "require": {"php": ">=8.2", "laravel/framework": "^11.0", "ext-json": "*", "acme/tool": "dev-main"},
        "require-dev": {"phpunit/phpunit": "10.5.0"},
        "repositories": [{"type": "composer", "url": "https://u:FAKE-COMPOSER-PASS@repo.example.invalid"}],
        "license": ["MIT"],
    }),
    "java/build.gradle.kts": (
        'plugins {\n  id("org.springframework.boot") version "3.2.0"\n}\n'
        'dependencies {\n  implementation("org.springframework.boot:spring-boot-starter-web:3.2.0")\n'
        '  testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")\n  implementation(project(":core"))\n'
        '  // implementation("com.example:commented-out:1.0")\n}\nkotlin { jvmToolchain(17) }\n'
    ),
    "dotnet/App.csproj": (
        '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>'
        '<ItemGroup><PackageReference Include="Serilog" Version="3.1.1" />'
        '<PackageReference Include="xunit" Version="2.*" PrivateAssets="all" /></ItemGroup></Project>'
    ),
    "deno/deno.json": json.dumps({"imports": {"@std/assert": "jsr:@std/assert@^1.0.0", "chalk": "npm:chalk@5.3.0", "oak": "https://deno.land/x/oak@v12.6.1/mod.ts"}, "tasks": {"dev": "deno run main.ts"}}),
    "app/pubspec.yaml": (
        "name: garden\nenvironment:\n  sdk: '>=3.3.0 <4.0.0'\ndependencies:\n  flutter:\n    sdk: flutter\n"
        "  http: ^1.2.0\n  local_pkg:\n    path: ../local_pkg\ndev_dependencies:\n  flutter_test:\n    sdk: flutter\n  lints: any\n"
    ),
    "web/package.json": json.dumps({"name": "@acme/web", "workspaces": ["packages/*"], "bin": {"garden": "bin/garden.js"}, "main": "index.js", "devDependencies": {"vitest": "^1.0.0", "typescript": "5.4.0"}}),
    "web/tsconfig.json": '{\n  // comment\n  "compilerOptions": {"strict": false,},\n}\n',
    "services/api/Dockerfile": "FROM ubuntu\nRUN echo FAKE-RUN-MARKER\nEXPOSE 80\n",
    "compose.yaml": (
        "services:\n  db:\n    image: postgres:16@" + DIGEST + "\n    environment:\n      POSTGRES_PASSWORD: FAKE-PG-MARKER\n"
        "  tool:\n    image: busybox:latest\n    privileged: true\n"
    ),
    ".github/workflows/release.yml": (
        "on:\n  pull_request_target:\n    types: [opened]\npermissions: write-all\njobs:\n  a:\n    steps:\n"
        "      - uses: actions/checkout@main\n      - uses: docker://alpine:3.19\n"
        "      - uses: ./.github/actions/local\n      - run: echo ${{ secrets.FAKE_SECRET_NAME }}\n"
    ),
    ".github/SECURITY.md": "Report privately.\n",
    "docs/CODEOWNERS": "* @example\n",
    ".gitignore": "out/\n",
    "go/main_test.go": "package main\n",
    "justfile": "set shell := [\"bash\", \"-c\"]\nbuild target='all':\n    echo FAKE-JUST-MARKER\n",
    "ruff.toml": "line-length = 100\n",
}
KITCHEN_FORBIDDEN = [
    "FAKE-GEM-SOURCE-PASS", "FAKE-GEM-GIT-PASS", "FAKE-COMPOSER-PASS", "FAKE-RUN-MARKER", "FAKE-PG-MARKER",
    "FAKE_SECRET_NAME", "FAKE-JUST-MARKER", "commented-out", "gem-bot",
]


def make_repo(base: Path, files: dict[str, str], **target) -> Path:
    repo = base / "repo"
    repo.mkdir()
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    data = copy.deepcopy(AUTH_TEMPLATE)
    data["target"].update({"root": "repo", "deny_paths": []}, **target)
    auth = base / "auth.json"
    auth.write_text(json.dumps(data), encoding="utf-8")
    return auth


def audit(base: Path, auth: Path) -> tuple[dict, str]:
    report = run(auth, base / "out", now=NOW)
    text = (base / "out" / "report.json").read_text(encoding="utf-8") + (base / "out" / "report.md").read_text(encoding="utf-8")
    return report, text


def assert_grounded(test: unittest.TestCase, report: dict) -> None:
    test.assertEqual(validate_report(report), [])
    ids = {e["id"] for e in report["evidence"]}
    for f in report["findings"]:
        test.assertTrue(f["evidence_ids"] and set(f["evidence_ids"]) <= ids, f)
        if f["confidence"] == "inferred":
            test.assertTrue(f["basis"], f)
    fids = {f["id"] for f in report["findings"]}
    for s in report["suggestions"]:
        test.assertTrue(s["based_on"] and set(s["based_on"]) <= fids, s)


class FixtureAudit(unittest.TestCase):
    """The bundled fixture now includes a Dockerfile, Compose file, Gemfile, pom.xml, Makefile and pinned actions."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.report = run(FIXTURE_AUTH, Path(cls.tmp.name) / "out", now=NOW)
        out = Path(cls.tmp.name) / "out"
        cls.text = (out / "report.json").read_text(encoding="utf-8") + (out / "report.md").read_text(encoding="utf-8")
        cls.claims = [f["claim"] for f in cls.report["findings"]]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def ev(self, target):
        return next(e for e in self.report["evidence"] if e["target"] == target)

    def test_grounded_and_valid(self):
        assert_grounded(self, self.report)

    def test_evidence_items(self):
        targets = sorted(e["target"] for e in self.report["evidence"])
        self.assertEqual(targets, sorted([".", ".github/workflows/ci.yml", "Dockerfile", "Gemfile", "Makefile", "docker-compose.yml", "package.json", "pom.xml", "pyproject.toml", "requirements.txt"]))

    def test_env_values_recipes_and_full_sha_never_recorded(self):
        for marker in ("FAKE-COMPOSE-PASSWORD-MARKER", "FAKE-COMPOSE-TOKEN-MARKER", "FAKE-DOCKERFILE-ENV-MARKER", "FAKE-MAKE-RECIPE-MARKER", "DB_PASSWORD", "CACHE_AUTH", SHA):
            self.assertNotIn(marker, self.text)

    def test_dockerfile(self):
        d = self.ev("Dockerfile")["data"]
        self.assertEqual([(s["image"], s["pin"]) for s in d["stages"]], [("node:latest", "unpinned"), ("python:3.12-slim", "tag")])
        self.assertEqual(d["final_user"], "non-root")
        self.assertEqual(d["exposed_ports"], ["8000"])
        self.assertTrue(any("without a version tag or digest: node:latest" in c for c in self.claims))
        self.assertFalse(any("runs as root" in c for c in self.claims))

    def test_compose(self):
        d = self.ev("docker-compose.yml")["data"]
        self.assertEqual([(s["name"], s["image"], s["pin"], s["build"]) for s in d["services"]], [("app", "lantern/garden-app:0.3.0", "tag", True), ("cache", "redis", "unpinned", False)])
        self.assertTrue(any("cache: redis" in c for c in self.claims))

    def test_workflow(self):
        d = self.ev(".github/workflows/ci.yml")["data"]
        self.assertEqual(d["pin_counts"], {"ref": 1, "sha": 1})
        self.assertFalse(d["top_level_permissions"])
        self.assertTrue(any("actions/setup-python@v5" in c and "not pinned to a full commit SHA" in c for c in self.claims))
        self.assertTrue(any("no top-level permissions block" in c for c in self.claims))

    def test_new_manifests(self):
        gem = {d["name"]: (d["pin"], d["group"]) for d in self.ev("Gemfile")["data"]["dependencies"]}
        self.assertEqual(gem, {"sinatra": ("range", "runtime"), "puma": ("unbounded", "runtime"), "rspec": ("exact", "test")})
        pom = {d["name"]: (d["spec"], d["pin"], d["group"]) for d in self.ev("pom.xml")["data"]["dependencies"]}
        self.assertEqual(pom["org.example.lantern:garden-core"], ("0.3.0", "exact", "runtime"))  # property resolved
        self.assertEqual(pom["org.example.lantern:garden-weather"][1], "other")
        self.assertEqual(pom["org.junit.jupiter:junit-jupiter"][2], "test")
        self.assertTrue(any("No ruby lockfile was found for Gemfile" in c for c in self.claims))
        self.assertTrue(any("Sinatra" in c for c in self.claims))
        self.assertTrue(any("Java 21" in c for c in self.claims))

    def test_hygiene_tooling_tests_tasks_languages(self):
        self.assertTrue(any(c.startswith("Project hygiene files present: .editorconfig") for c in self.claims))
        self.assertTrue(any(c.startswith("Not found: .gitignore, security policy") for c in self.claims))
        self.assertTrue(any("ESLint: dev dependency in package.json" in c for c in self.claims))
        tests = next(f for f in self.report["findings"] if f["claim"].startswith("Tests are probably run with"))
        self.assertEqual(tests["confidence"], "inferred")
        for name in ("JUnit 5", "RSpec", "pytest"):
            self.assertIn(name, tests["claim"])
        self.assertIn("Makefile defines target(s): build, test.", self.claims)
        self.assertTrue(any(c.startswith("Files by language (by extension): JavaScript (3), Python (1)") for c in self.claims))

    def test_suggestions(self):
        titles = {s["title"] for s in self.report["suggestions"]}
        self.assertTrue({"Pin container base images", "Pin CI actions to commit SHAs", "Declare least-privilege workflow permissions", "Add a security policy"} <= titles)
        self.assertNotIn("Run containers as a non-root user", titles)

    def test_unknowns(self):
        topics = {u["topic"] for u in self.report["unknowns"]}
        self.assertTrue({"container image contents", "CI workflow behaviour"} <= topics)


class KitchenSinkAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.report, cls.text = audit(base, make_repo(base, KITCHEN_SINK))
        cls.claims = [f["claim"] for f in cls.report["findings"]]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def ev(self, target):
        return next(e for e in self.report["evidence"] if e["target"] == target)

    def test_grounded_and_nothing_leaks(self):
        assert_grounded(self, self.report)
        for marker in KITCHEN_FORBIDDEN:
            self.assertNotIn(marker, self.text, marker)

    def test_every_kind_parsed(self):
        kinds = {e["data"].get("manifest_kind") for e in self.report["evidence"] if e["observation_type"] == "repo_manifest"}
        self.assertTrue({"Gemfile", "composer.json", "build.gradle.kts", "csproj", "deno.json", "pubspec.yaml", "package.json", "tsconfig.json", "Dockerfile", "compose", "github-workflow", "justfile"} <= kinds, kinds)
        for e in self.report["evidence"]:
            self.assertNotIn("parse_error", e["data"], e["target"])

    def test_security_findings(self):
        self.assertTrue(any("The final stage of services/api/Dockerfile runs as root (no USER instruction)" in c for c in self.claims))
        self.assertTrue(any("privileged mode: tool" in c for c in self.claims))
        self.assertTrue(any("pull_request_target" in c for c in self.claims))
        self.assertTrue(any("'write-all'" in c for c in self.claims))
        self.assertTrue(any("actions/checkout@main" in c and "docker://alpine:3.19@" not in c for c in self.claims))
        db = next(s for s in self.ev("compose.yaml")["data"]["services"] if s["name"] == "db")
        self.assertEqual(db["pin"], "digest")
        titles = {s["title"] for s in self.report["suggestions"]}
        self.assertTrue({"Run containers as a non-root user", "Review pull_request_target workflows", "Enable strict type checking"} <= titles)
        self.assertNotIn("Add a security policy", titles)  # .github/SECURITY.md exists

    def test_credentials_removed(self):
        self.assertTrue(any("Gemfile embed credentials" in c for c in self.claims))
        self.assertTrue(any("composer.json embed credentials" in c for c in self.claims))

    def test_architecture_inferences(self):
        for hint in ("Ruby on Rails", "Laravel", "Spring Boot", "Flutter"):
            self.assertTrue(any(hint in c for c in self.claims), hint)
        mono = next(f for f in self.report["findings"] if "monorepo" in f["claim"])
        self.assertEqual(mono["confidence"], "inferred")
        self.assertIn("packages/*", mono["basis"])
        self.assertTrue(any("web/package.json declares command-line entry point(s): garden." == c for c in self.claims))
        self.assertTrue(any("web/package.json declares package entry field(s): main." == c for c in self.claims))
        self.assertTrue(any(".NET net8.0" in c for c in self.claims))

    def test_hygiene_locations(self):
        h = next(e for e in self.report["evidence"] if e["observation_type"] == "repo_structure")["data"]["hygiene"]
        self.assertEqual(h["security_policy"]["paths"], [".github/SECURITY.md"])
        self.assertEqual(h["codeowners"]["paths"], ["docs/CODEOWNERS"])
        self.assertEqual(h["go_test"]["count"], 1)
        self.assertIn("ruff", h)
        tests = next(c for c in self.claims if c.startswith("Tests are probably run with"))
        for name in ("go test", "Vitest", "PHPUnit", "xUnit.net", "RSpec", "flutter_test", "JUnit 5"):
            self.assertIn(name, tests)


class ParserCases(unittest.TestCase):
    def test_manifest_kinds(self):
        cases = {
            "Dockerfile": "Dockerfile", "svc/Dockerfile.prod": "Dockerfile", "api.dockerfile": "Dockerfile", "Containerfile": "Dockerfile",
            "Dockerfile.md": None, "docker-compose.override.yml": "compose", "compose.yaml": "compose", "compose.dev.yml": "compose",
            ".github/workflows/ci.yaml": "github-workflow", "other/workflows/ci.yml": None, ".github/workflows/sub/x.yml": None,
            "src/App.CSPROJ": "csproj", "GNUmakefile": "Makefile", "Gemfile": "Gemfile", "config.yml": None,
        }
        for rel, kind in cases.items():
            with self.subTest(rel=rel):
                self.assertEqual(_manifest_kind(rel), kind)

    def test_image_classification(self):
        cases = {
            "python:3.12-slim": "tag", "node:latest": "unpinned", "redis": "unpinned", "registry.example.invalid:5000/app": "unpinned",
            "registry.example.invalid:5000/app:1.2": "tag", f"alpine@{DIGEST}": "digest", f"alpine:3.19@{DIGEST}": "digest",
            "alpine@sha256:short": "other", "python:${PY}": "variable", "scratch": "scratch", "bad image;rm": "other", '"nginx:1.25"': "tag",
        }
        for ref, pin in cases.items():
            with self.subTest(ref=ref):
                self.assertEqual(classify_image(ref)["pin"], pin)
        self.assertNotIn("ab" * 32, classify_image(f"alpine@{DIGEST}")["image"])  # digests are shortened

    def test_action_classification(self):
        cases = {
            f"actions/checkout@{SHA}": "sha", "actions/checkout@" + "c" * 64: "sha", "actions/checkout@v4": "ref",
            "actions/checkout@main": "ref", f"'actions/checkout@{SHA[:39]}'": "ref", "actions/checkout": "unpinned",
            "octo/repo/.github/workflows/build.yml@v1": "ref", "./.github/actions/x": "local", f"docker://alpine@{DIGEST}": "docker-digest",
            "docker://alpine:3.19": "docker-tag", "docker://alpine": "docker-unpinned", "${{ matrix.action }}": "expression",
            f'"actions/setup-node@{SHA}"': "sha",
        }
        for value, pin in cases.items():
            with self.subTest(value=value):
                self.assertEqual(classify_action(value)["pin"], pin)
        self.assertEqual(classify_action("octo/repo/.github/workflows/build.yml@v1")["kind"], "reusable-workflow")
        self.assertNotIn(SHA, json.dumps(classify_action(f"actions/checkout@{SHA}")))

    def test_dockerfile_variants(self):
        d = parse_dockerfile(
            "# syntax=docker/dockerfile:1\nFROM --platform=$BUILDPLATFORM golang:1.22 AS build\nRUN go build \\\n  -o /app\n"
            "FROM build AS test\nFROM gcr.io/distroless/static@" + DIGEST + "\nUSER 0:0\nEXPOSE 8080/tcp 9000-9001 $PORT bogus\n"
            "HEALTHCHECK CMD true\n"
        )
        self.assertEqual([s["pin"] for s in d["stages"]], ["tag", "stage", "digest"])
        self.assertEqual(d["final_user"], "root")
        self.assertEqual(d["exposed_ports"], ["8080/tcp", "9000-9001", "variable"])
        self.assertTrue(d["healthcheck"])
        self.assertIsNone(parse_dockerfile("FROM alpine:3\nUSER app\nFROM alpine:3\n")["final_user"])  # USER is per stage
        self.assertEqual(parse_dockerfile("FROM alpine:3\nUSER $APP_USER\n")["final_user"], "variable")
        with self.assertRaises(ValueError):
            parse_dockerfile("RUN echo no base\n")

    def test_compose_variants(self):
        d = parse_compose(
            "version: '3.9'\nservices:\n  web:\n    image: 'nginx:1.25' # pinned\n    environment:\n    - SECRET_KEY=FAKE-LIST-AT-SAME-INDENT\n"
            "    command: [\"echo\", \"FAKE-COMMAND-MARKER\"]\n  \"quoted-svc\":\n    image: ${REGISTRY}/app:${TAG:-latest}\n"
            "volumes:\n  data:\n    image: not-a-service\n"
        )
        self.assertEqual([(s["name"], s["pin"]) for s in d["services"]], [("web", "tag"), ("quoted-svc", "variable")])
        self.assertNotIn("FAKE", json.dumps(d))
        self.assertTrue(parse_compose("services: {web: {image: nginx}}\n")["flow_style"])
        with self.assertRaises(ValueError):
            parse_compose("services:\n\tweb:\n\t\timage: x\n")

    def test_workflow_variants(self):
        d = parse_workflow(
            "'on':\n  push:\n  pull_request:\npermissions:\n  contents: read\njobs:\n  build:\n    permissions:\n      id-token: write\n"
            "    steps:\n      - name: x\n        uses: \"actions/checkout@" + SHA + "\"   # v4\n      - run: echo pull_request_target\n"
        )
        self.assertTrue(d["top_level_permissions"])
        self.assertEqual(d["job_permissions_blocks"], 1)
        self.assertFalse(d["pull_request_target"])  # only the 'on' block counts
        self.assertFalse(d["write_all"])
        self.assertEqual(d["pin_counts"], {"sha": 1})
        self.assertTrue(parse_workflow("on: [push, pull_request_target]\n")["pull_request_target"])

    def test_gemfile(self):
        d = parse_gemfile(
            "gem 'a'\ngem 'b', '= 1.2.3'\ngem 'c', '>= 1', '< 3', require: false\ngem 'd', path: '../d'\n"
            "gem 'e', github: 'o/e'\ngem 'f', group: :development\nplatforms :jruby do\n  gem 'g', '1.0'\nend\ngem 'h' # c\n"
        )
        deps = {x["name"]: (x["pin"], x["group"], x["spec"]) for x in d["dependencies"]}
        self.assertEqual(deps["a"][0], "unbounded")
        self.assertEqual(deps["b"][0], "exact")
        self.assertEqual(deps["c"][:1] + deps["c"][2:], ("range", ">= 1, < 3"))
        self.assertEqual(deps["d"][0], "path")
        self.assertEqual(deps["e"][2], "github:o/e")
        self.assertEqual(deps["f"][1], "dev")
        self.assertEqual(deps["g"][1], "runtime")
        self.assertEqual(deps["h"][1], "runtime")  # 'end' closed the platforms block

    def test_composer_and_malformed_json(self):
        d = parse_composer(KITCHEN_SINK["composer.json"])
        deps = {x["name"]: (x["pin"], x["group"]) for x in d["dependencies"]}
        self.assertEqual(deps, {"laravel/framework": ("range", "runtime"), "ext-json": ("unbounded", "platform"), "acme/tool": ("unbounded", "runtime"), "phpunit/phpunit": ("exact", "dev")})
        self.assertEqual(d["php_version"], ">=8.2")
        self.assertTrue(d["index_urls"][0]["credentials_removed"])
        self.assertNotIn("FAKE-COMPOSER-PASS", json.dumps(d))
        self.assertEqual(parse_composer('{"require": {"a/b": "1.0.0@beta"}}')["dependencies"][0]["pin"], "range")
        for fn in (parse_composer, parse_deno_json, parse_tsconfig):
            with self.subTest(fn=fn.__name__), self.assertRaises(ValueError):
                fn("[1, 2]")
        with self.assertRaises(ValueError):
            parse_tsconfig("{not json")

    def test_gradle(self):
        d = parse_gradle(
            "/* implementation 'com.example:hidden:1.0' */\ndependencies {\n  implementation 'com.example:lib:1.+'\n"
            "  api group: 'com.example', name: 'mapped', version: '2.0'\n  compileOnly \"com.example:co:[1.0,2.0)\"\n"
            "  runtimeOnly 'com.example:nov'\n  testRuntimeOnly 'com.example:snap:1.0-SNAPSHOT'\n  implementation libs.foo\n"
            "  implementation(platform(\"com.example:bom:3.0\"))\n  implementation \"com.example:var:$ver\"\n}\n"
            "java { sourceCompatibility = JavaVersion.VERSION_11 }\n"
        )
        deps = {x["name"]: (x["pin"], x["group"]) for x in d["dependencies"]}
        self.assertNotIn("com.example:hidden", deps)
        self.assertEqual(deps["com.example:lib"], ("unbounded", "runtime"))
        self.assertEqual(deps["com.example:mapped"], ("exact", "runtime"))
        self.assertEqual(deps["com.example:co"], ("range", "compile-only"))
        self.assertEqual(deps["com.example:nov"], ("other", "runtime"))
        self.assertEqual(deps["com.example:snap"], ("unbounded", "test"))
        self.assertEqual(deps["com.example:bom"], ("exact", "runtime"))
        self.assertEqual(deps["com.example:var"], ("other", "runtime"))
        self.assertEqual(d["version_catalog_references"], 1)
        self.assertEqual(d["java_version"], "11")

    def test_csproj_and_pom_shapes(self):
        d = parse_csproj(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0;net6.0</TargetFrameworks></PropertyGroup><ItemGroup>'
            '<PackageReference Include="A" Version="[1.0.0]" /><PackageReference Include="B" Version="[1.0,2.0)" />'
            '<PackageReference Include="C"><Version>4.0.0</Version></PackageReference><PackageReference Include="D" />'
            '<PackageReference Include="E" Version="*" /><ProjectReference Include="..\\x\\x.csproj" /></ItemGroup></Project>'
        )
        self.assertEqual({x["name"]: x["pin"] for x in d["dependencies"]}, {"A": "exact", "B": "range", "C": "exact", "D": "other", "E": "unbounded"})
        self.assertEqual(d["target_frameworks"], ["net6.0", "net8.0"])
        self.assertEqual(d["project_references"], 1)
        with self.assertRaises(ValueError):
            parse_csproj("<NotAProject/>")
        with self.assertRaises(ET.ParseError):
            parse_pom("<project><dependencies>")  # malformed XML
        with self.assertRaises(ValueError):
            parse_pom("<settings/>")
        pom = parse_pom(
            "<project><modules><module>a</module><module>b</module></modules><dependencyManagement><dependencies><dependency>"
            "<groupId>g</groupId><artifactId>m</artifactId><version>LATEST</version></dependency></dependencies></dependencyManagement>"
            "<build><plugins><plugin><artifactId>maven-surefire-plugin</artifactId><version>3.2.5</version></plugin></plugins></build></project>"
        )
        self.assertEqual(pom["module_count"], 2)
        self.assertEqual({x["name"]: (x["pin"], x["group"]) for x in pom["dependencies"]}, {"g:m": ("unbounded", "managed"), "org.apache.maven.plugins:maven-surefire-plugin": ("exact", "build-plugin")})

    def test_deno_pubspec_tsconfig_tasks(self):
        d = parse_deno_json(KITCHEN_SINK["deno/deno.json"])
        self.assertEqual({x["name"]: (x["pin"], x["spec"]) for x in d["dependencies"]}, {"@std/assert": ("range", "jsr:^1.0.0"), "chalk": ("exact", "npm:5.3.0"), "oak": ("url", "https://deno.land/x/oak@v12.6.1/mod.ts")})
        p = parse_pubspec(KITCHEN_SINK["app/pubspec.yaml"])
        self.assertEqual({x["name"]: (x["pin"], x["group"]) for x in p["dependencies"]}, {"flutter": ("other", "runtime"), "http": ("range", "runtime"), "local_pkg": ("path", "runtime"), "flutter_test": ("other", "dev"), "lints": ("unbounded", "dev")})
        self.assertEqual(p["dart_sdk"], ">=3.3.0 <4.0.0")
        with self.assertRaises(ValueError):
            parse_pubspec("dependencies:\n\thttp: ^1.0.0\n")
        t = parse_tsconfig('{"extends": "./base.json", /* c */ "compilerOptions": {"strict": true, "outDir": "http://x//y"}}')
        self.assertEqual((t["strict"], t["extends"]), (True, True))
        self.assertIsNone(parse_tsconfig("{}")["strict"])
        m = parse_makefile("VAR := 1\nOTHER ?= 2\n.PHONY: all\nall build: dep\n\techo FAKE\n%.o: %.c\nout/file.txt:\nclean::\n")
        self.assertEqual(m["targets"], ["all", "build", "clean"])
        j = parse_justfile("set dotenv-load := true\nalias b := build\nbuild target='x':\n  echo FAKE\n@quiet:\n[private]\nhidden:\n")
        self.assertEqual(j["targets"], ["build", "quiet", "hidden"])
        self.assertNotIn("FAKE", json.dumps([m, j]))

    def test_entry_points_and_workspaces(self):
        pkg = parse_package_json(json.dumps({"name": "@o/tool", "bin": "cli.js", "exports": {}, "workspaces": {"packages": ["apps/*", "/Users/alice/x"]}}))
        self.assertEqual(pkg["bin_names"], ["tool"])
        self.assertEqual(pkg["entry_fields"], ["exports"])
        self.assertEqual(pkg["workspace_patterns"], ["apps/*", "x"])
        py = parse_pyproject('[project]\nname="x"\n[project.scripts]\nneon = "x.cli:main"\n[project.gui-scripts]\nneon-gui = "x.gui:main"\n[tool.ruff]\nline-length=100\n[tool.pytest.ini_options]\n')
        self.assertEqual(py["entry_points"], ["neon", "neon-gui"])
        self.assertEqual(py["tools"], ["pytest", "ruff"])
        self.assertNotIn("x.cli", json.dumps(py))


class XmlSafety(unittest.TestCase):
    XXE = '<?xml version="1.0"?>\n<!DOCTYPE project [<!ENTITY xxe SYSTEM "file:///etc/hostname">]>\n<project><dependencies><dependency><groupId>&xxe;</groupId><artifactId>a</artifactId></dependency></dependencies></project>'
    LAUGHS = '<?xml version="1.0"?>\n<!DOCTYPE lolz [<!ENTITY lol "LOL-EXPANDED-MARKER"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>\n<project><name>&lol2;</name></project>'

    def test_declarations_refused_before_parsing(self):
        with mock.patch.object(ET, "fromstring", side_effect=AssertionError("parser reached")):
            for text in (self.XXE, self.LAUGHS, "<!doctype project><project/>", "<project><!ENTITY x 'y'></project>", "<project>\x00</project>"):
                with self.subTest(text=text[:30]):
                    with self.assertRaises(UnsafeXML):
                        parse_pom(text)
                    with self.assertRaises(UnsafeXML):
                        parse_csproj(text.replace("project", "Project"))

    def test_comments_and_cdata_still_accepted(self):
        pom = parse_pom("<!-- c --><project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version><![CDATA[1.0]]></version></dependency></dependencies></project>")
        self.assertEqual(pom["dependencies"][0]["spec"], "1.0")

    def test_unsafe_pom_in_audit_is_parse_error_and_never_expanded(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            report, text = audit(base, make_repo(base, {"pom.xml": self.LAUGHS, "a/pom.xml": self.XXE, "b/App.csproj": self.XXE.replace("project", "Project")}))
            for target in ("pom.xml", "a/pom.xml", "b/App.csproj"):
                ev = next(e for e in report["evidence"] if e["target"] == target)
                self.assertEqual(ev["data"]["parse_error"], "UnsafeXML", target)
                self.assertEqual(ev["data"]["dependencies"], [])
            self.assertNotIn("LOL-EXPANDED-MARKER", text)
            self.assertNotIn("hostname", text)
            self.assertTrue(any(u["topic"] == "dependencies in pom.xml" for u in report["unknowns"]))
            assert_grounded(self, report)


class Bounds(unittest.TestCase):
    def test_parser_lists_are_bounded(self):
        wf = parse_workflow("jobs:\n  a:\n    steps:\n" + "".join(f"      - uses: o/a{i}@v1\n" for i in range(500)))
        self.assertEqual(len(wf["actions"]), MAX_ACTIONS)
        self.assertEqual(wf["action_count"], 500)
        compose = parse_compose("services:\n" + "".join(f"  s{i}:\n    image: x:{i}\n" for i in range(200)))
        self.assertEqual(len(compose["services"]), 50)
        self.assertEqual(compose["service_count"], 200)
        self.assertTrue(compose["services_truncated"])
        self.assertEqual(len(parse_makefile("".join(f"t{i}:\n" for i in range(500)))["targets"]), 50)
        self.assertEqual(len(parse_dockerfile("FROM a:1\n" + "".join(f"EXPOSE {i}\n" for i in range(1, 200)))["exposed_ports"]), 20)
        self.assertEqual(len(parse_dockerfile("".join(f"FROM a:{i}\n" for i in range(100)))["stages"]), MAX_LISTED)

    def test_infra_files_and_hygiene_paths_are_bounded(self):
        files = {f"svc{i}/Dockerfile": "FROM alpine\n" for i in range(MAX_LISTED + 10)}
        files.update({f"pkg{i}/conftest.py": "" for i in range(MAX_HYGIENE_PATHS + 5)})
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            report, text = audit(base, make_repo(base, files))
            dockerfiles = [e for e in report["evidence"] if e["data"].get("manifest_kind") == "Dockerfile"]
            self.assertEqual(len(dockerfiles), MAX_LISTED)
            h = next(e for e in report["evidence"] if e["observation_type"] == "repo_structure")["data"]["hygiene"]["pytest"]
            self.assertEqual((h["count"], len(h["paths"])), (MAX_HYGIENE_PATHS + 5, MAX_HYGIENE_PATHS))
            unpinned = next(f for f in report["findings"] if "builds from base image(s) without" in f["claim"])
            self.assertIn("alpine", unpinned["claim"])
            self.assertLess(len(text), 400_000)
            assert_grounded(self, report)

    def test_oversized_infra_file_not_parsed(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            report, _ = audit(base, make_repo(base, {"Dockerfile": "FROM alpine:3\n" + "# pad\n" * 400, "docker-compose.yml": "services:\n  a:\n    image: x:1\n"}, max_file_bytes=1024))
            denied = {x["target"]: x["reason"] for x in report["denials"]}
            self.assertIn("max_file_bytes", denied["Dockerfile"])
            self.assertFalse(any(e["target"] == "Dockerfile" for e in report["evidence"]))
            self.assertTrue(any(e["target"] == "docker-compose.yml" for e in report["evidence"]))

    def test_long_hostile_lines_parse_in_linear_time(self):
        """Whitespace runs once made several line regexes quadratic; 250 KB lines must stay fast."""
        n = 250_000
        cases = [
            (parse_compose, "services:\n  a" + " " * n + "x\n"), (parse_workflow, "on" + " " * n + "x\n"),
            (parse_makefile, "a" + " " * n + "b\n"), (parse_justfile, "a" + " " * n + "b\n"),
            (parse_gradle, "implementation" + " " * n + "\n"), (parse_gradle, "id" + " " * n), (parse_gradle, "/*" * (n // 2)),
            (parse_gemfile, "gem" + " " * n), (parse_gemfile, "ruby" + " " * n), (parse_tsconfig, "{" + "/*" * (n // 2)),
            (parse_pubspec, "dependencies:\n  a" + " " * n + "b\n"), (parse_dockerfile, "FROM " + "a " * (n // 2)),
        ]
        start = time.monotonic()
        for fn, text in cases:
            try:
                fn(text)
            except ValueError:
                pass
        self.assertLess(time.monotonic() - start, 10.0)

    def test_every_new_kind_respects_max_file_bytes(self):
        names = ["Gemfile", "composer.json", "pom.xml", "build.gradle", "x/build.gradle.kts", "App.csproj", "deno.json",
                 "pubspec.yaml", "Dockerfile", "compose.yml", ".github/workflows/ci.yml", "tsconfig.json", "Makefile", "justfile"]
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            report, _ = audit(base, make_repo(base, {n: "#" + "x" * 2000 + "\n" for n in names}, max_file_bytes=1024))
            denied = {x["target"]: x["reason"] for x in report["denials"]}
            for name in names:
                with self.subTest(name=name):
                    self.assertIn("max_file_bytes", denied[name])
            self.assertEqual([e["observation_type"] for e in report["evidence"]], ["repo_structure"])

    def test_malformed_infra_files_become_unknowns(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            report, _ = audit(base, make_repo(base, {"Dockerfile": "RUN nothing\n", "compose.yml": "services:\n\tx: 1\n", "tsconfig.json": "{bad"}))
            topics = {u["topic"] for u in report["unknowns"]}
            self.assertTrue({"contents of Dockerfile", "contents of compose.yml", "contents of tsconfig.json"} <= topics)
            assert_grounded(self, report)

    def test_secret_like_infra_names_never_opened(self):
        opened = []
        real = repo_mod._open_regular

        def spy(path, **kwargs):
            opened.append(Path(path).name)
            return real(path, **kwargs)

        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            auth = make_repo(base, {"Dockerfile": "FROM alpine:3\n", "secrets.compose.yml": "x: FAKE\n", "docker-compose.secret.yml": "services:\n  a:\n    image: FAKE:1\n"})
            with mock.patch.object(repo_mod, "_open_regular", spy):
                report, text = audit(base, auth)
        self.assertIn("Dockerfile", opened)
        self.assertNotIn("docker-compose.secret.yml", opened)
        self.assertNotIn("secrets.compose.yml", opened)
        self.assertNotIn("FAKE", text)


if __name__ == "__main__":
    unittest.main()
