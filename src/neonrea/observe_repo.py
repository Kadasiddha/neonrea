"""Read-only static audit of a source repository on local disk that the owner authorized.

The walk never follows symbolic links, never leaves the authorized root, and skips
vendored or generated folders. Secret-like files (``.env``, keys, keystores,
credential files) are recorded as denials by name only; their contents are never
opened. Other files are listed by count and extension; only a few notable files
(license, CI, lockfiles, README, manifests) are opened, and of those only license
headers (first 2 KB, for SPDX detection), dependency manifests and a few build, container
and CI files are parsed. The evidence stores names, sizes, hashes, dependency specifiers,
image and action references and target names, never file contents: environment values,
commands and recipes are never recorded. XML is refused if it declares a DTD or entities.
"""

from __future__ import annotations

import fnmatch
import hashlib
import errno
import json
import os
import re
import stat
import tomllib
import xml.etree.ElementTree as ET
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

from .evidence import EvidenceStore
from .observe_fixture import SiteModel
from .scope import OUTSIDE_ALLOWED, AuthorizationError, Scope, fold_path

SOURCE = "neonrea.observe_repo"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
SECRET_PATTERNS = (
    ".env", ".env.*", "*.env", "*.pem", "*.key", "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*",
    "*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx", "*.ppk", "*.asc", "*.gpg",
    ".npmrc", ".pypirc", ".netrc", "_netrc", ".htpasswd", ".git-credentials", ".dockercfg",
    "credentials", "credentials.*", "*credential*", "*secret*", "*.tfvars", "*.tfstate", "*.tfstate.*",
    "service-account*.json", "*serviceaccount*.json",
)
LICENSE_NAMES = ("license", "license.*", "licence", "licence.*", "copying", "copying.*", "unlicense")
README_NAMES = ("readme", "readme.*")
TEST_DIRS = {"tests", "test", "__tests__", "spec", "specs"}
LICENSE_HEAD_BYTES = 2048
HASH_LIMIT = 50_000_000
MAX_MANIFESTS = 50
MAX_DEPS = 500
MAX_LISTED = 20
MAX_DENIALS = 200  # denials recorded per repository audit; the rest are counted in one summary entry
MAX_SECRET_LISTED = 200

LOCKFILES = {
    "npm": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock"),
    "python": ("poetry.lock", "uv.lock", "pipfile.lock", "pdm.lock", "pylock.toml"),
    "cargo": ("cargo.lock",),
    "go": ("go.sum",),
    "ruby": ("gemfile.lock",),
    "php": ("composer.lock",),
    "dart": ("pubspec.lock",),
    "deno": ("deno.lock",),
    "nuget": ("packages.lock.json",),
    "gradle": ("gradle.lockfile",),
}
LOCKFILE_NAMES = {name: eco for eco, names in LOCKFILES.items() for name in names}
CI_FILES = {
    ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml", "jenkinsfile", "bitbucket-pipelines.yml",
    ".circleci/config.yml", ".drone.yml", "appveyor.yml",
}
CI_GLOBS = (".github/workflows/*.yml", ".github/workflows/*.yaml", ".buildkite/*.yml", ".woodpecker/*.yml")


def is_secret_like(name: str) -> bool:
    """True for file names that conventionally hold credentials or key material."""
    folded = name.casefold()
    if folded in {".env.example", ".env.sample", ".env.template"}:
        return True  # usually placeholders, but still never read: they are not needed for this audit
    return any(fnmatch.fnmatchcase(folded, p) for p in SECRET_PATTERNS)


_SIMPLE_KINDS = {
    "package.json": "package.json", "pyproject.toml": "pyproject.toml", "go.mod": "go.mod", "cargo.toml": "Cargo.toml",
    "gemfile": "Gemfile", "composer.json": "composer.json", "pom.xml": "pom.xml", "build.gradle": "build.gradle",
    "build.gradle.kts": "build.gradle.kts", "deno.json": "deno.json", "pubspec.yaml": "pubspec.yaml",
    "tsconfig.json": "tsconfig.json", "makefile": "Makefile", "gnumakefile": "Makefile", "justfile": "justfile",
    ".justfile": "justfile",
}
# What each kind is parsed for. "dependencies" kinds feed dependency findings; the others are
# build, container, CI and tooling files whose parsers record references and names only.
KIND_ROLE = {
    "package.json": "dependencies", "pyproject.toml": "dependencies", "requirements.txt": "dependencies",
    "go.mod": "dependencies", "Cargo.toml": "dependencies", "Gemfile": "dependencies", "composer.json": "dependencies",
    "pom.xml": "dependencies", "build.gradle": "dependencies", "build.gradle.kts": "dependencies",
    "csproj": "dependencies", "deno.json": "dependencies", "pubspec.yaml": "dependencies",
    "Dockerfile": "container", "compose": "compose", "github-workflow": "ci",
    "tsconfig.json": "config", "Makefile": "tasks", "justfile": "tasks",
}
MAX_PER_ROLE = {"dependencies": MAX_MANIFESTS, "container": MAX_LISTED, "compose": MAX_LISTED, "ci": MAX_LISTED, "config": MAX_LISTED, "tasks": MAX_LISTED}


def _manifest_kind(rel: str) -> str | None:
    path = PurePosixPath(rel)
    folded = path.name.casefold()
    parent = path.parent.name.casefold()
    if folded in _SIMPLE_KINDS:
        return _SIMPLE_KINDS[folded]
    if folded.endswith(".csproj"):
        return "csproj"
    if folded in {"dockerfile", "containerfile"} or folded.endswith(".dockerfile") or (
        folded.startswith(("dockerfile.", "containerfile.")) and not folded.endswith((".md", ".txt", ".rst"))
    ):
        return "Dockerfile"
    if folded.endswith((".yml", ".yaml")):
        if fnmatch.fnmatchcase(folded, "docker-compose*.y*ml") or fnmatch.fnmatchcase(folded, "compose.y*ml") or fnmatch.fnmatchcase(folded, "compose.*.y*ml"):
            return "compose"
        if path.parent.as_posix().casefold() == ".github/workflows":
            return "github-workflow"
    if fnmatch.fnmatchcase(folded, "requirements*.txt") or (parent == "requirements" and folded.endswith(".txt")):
        return "requirements.txt"
    return None


# File names (casefolded) that show project hygiene and tooling. Names only; never opened for this.
_HYGIENE_DIRS = {"", ".github", "docs"}
_HYGIENE_RULES: tuple[tuple[str, tuple[str, ...], frozenset[str] | None], ...] = (
    # (key, name patterns, allowed parent folders or None for anywhere)
    ("gitignore", (".gitignore",), frozenset({""})),
    ("editorconfig", (".editorconfig",), frozenset({""})),
    ("codeowners", ("codeowners",), frozenset(_HYGIENE_DIRS)),
    ("security_policy", ("security.md", "security.rst", "security.txt", "security"), frozenset(_HYGIENE_DIRS)),
    ("contributing", ("contributing", "contributing.*"), frozenset(_HYGIENE_DIRS)),
    ("changelog", ("changelog", "changelog.*", "changes", "changes.*", "history.md", "history.rst", "news.md", "news.rst"), frozenset({""})),
    ("code_of_conduct", ("code_of_conduct", "code_of_conduct.*"), frozenset(_HYGIENE_DIRS)),
    ("pre_commit", (".pre-commit-config.yaml", ".pre-commit-config.yml"), frozenset({""})),
    ("dependency_updates", ("dependabot.yml", "dependabot.yaml", "renovate.json", "renovate.json5", ".renovaterc", ".renovaterc.json"), frozenset(_HYGIENE_DIRS)),
    ("mypy", ("mypy.ini", ".mypy.ini"), None),
    ("pyright", ("pyrightconfig.json",), None),
    ("typescript", ("tsconfig.json",), None),
    ("ruff", ("ruff.toml", ".ruff.toml"), None),
    ("flake8", (".flake8",), None),
    ("pylint", (".pylintrc", "pylintrc"), None),
    ("eslint", (".eslintrc", ".eslintrc.*", "eslint.config.*"), None),
    ("prettier", (".prettierrc", ".prettierrc.*", "prettier.config.*"), None),
    ("biome", ("biome.json", "biome.jsonc"), None),
    ("pytest", ("pytest.ini", "conftest.py"), None),
    ("tox", ("tox.ini",), None),
    ("jest", ("jest.config.*",), None),
    ("vitest", ("vitest.config.*",), None),
    ("playwright", ("playwright.config.*",), None),
    ("go_test", ("*_test.go",), None),
    ("makefile", ("makefile", "gnumakefile"), None),
    ("justfile", ("justfile", ".justfile"), None),
)
MAX_HYGIENE_PATHS = 5

_LANGUAGES = {
    ".py": "Python", ".pyi": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".go": "Go", ".rs": "Rust", ".rb": "Ruby", ".php": "PHP", ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin",
    ".cs": "C#", ".fs": "F#", ".swift": "Swift", ".m": "Objective-C", ".c": "C", ".h": "C/C++ header",
    ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hpp": "C++", ".hh": "C++", ".dart": "Dart", ".scala": "Scala",
    ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang", ".hs": "Haskell", ".lua": "Lua", ".r": "R", ".jl": "Julia",
    ".sh": "Shell", ".bash": "Shell", ".zsh": "Shell", ".ps1": "PowerShell", ".sql": "SQL", ".html": "HTML",
    ".htm": "HTML", ".css": "CSS", ".scss": "CSS", ".sass": "CSS", ".less": "CSS", ".vue": "Vue", ".svelte": "Svelte",
    ".groovy": "Groovy", ".clj": "Clojure", ".ml": "OCaml", ".zig": "Zig", ".nim": "Nim", ".tf": "Terraform",
    ".sol": "Solidity", ".pl": "Perl",
}


@dataclass
class RepoModel:
    structure_evidence: str | None = None
    files: int = 0
    total_bytes: int = 0
    extensions: dict[str, int] = field(default_factory=dict)
    top_level_dirs: list[str] = field(default_factory=list)
    test_dirs: list[str] = field(default_factory=list)
    ci_configs: list[dict] = field(default_factory=list)
    license_files: list[dict] = field(default_factory=list)
    readmes: list[dict] = field(default_factory=list)
    lockfiles: list[dict] = field(default_factory=list)
    secret_like: list[str] = field(default_factory=list)  # first MAX_SECRET_LISTED only
    secret_like_count: int = 0
    manifests: list[dict] = field(default_factory=list)  # {"path", "kind", "evidence", "data"}
    languages: dict[str, int] = field(default_factory=dict)  # by file extension, top 20
    hygiene: dict[str, dict] = field(default_factory=dict)  # key -> {"count", "paths"}
    truncated: bool = False
    skipped_dirs: dict[str, int] = field(default_factory=dict)
    symlinks_skipped: int = 0
    escaping_symlinks: int = 0
    outside_allowed: int = 0


# --- safe file access -------------------------------------------------------

class ChangedDuringAudit(OSError):
    """A file or one of its parent folders was replaced (for example by a symlink) after it was listed."""


@dataclass(frozen=True)
class FileRef:
    """A file found by the walk: its path, its on-disk name components under root and its
    (st_dev, st_ino) at listing time. Files are reopened only if they are still that file."""

    root: Path
    parts: tuple[str, ...]
    ident: tuple[int, int] | None

    @property
    def path(self) -> Path:
        return self.root.joinpath(*self.parts)


_DIR_FD = (
    os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW")
)
_SWAPPED_ERRNOS = {errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", errno.ELOOP)}


def _open_regular(path: Path | str, dir_fd: int | None = None):
    """Open a regular file read-only without following a final symlink, refusing FIFOs and devices."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags) if dir_fd is None else os.open(path, flags, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _open_ref(ref: FileRef):
    """Reopen a listed file without following any symlink below root, and only if it is the
    same file (device and inode) that was listed. POSIX walks with directory descriptors and
    O_NOFOLLOW; elsewhere every parent is lstat-checked. Both paths compare fstat at the end."""
    if ref.ident is None:
        raise ChangedDuringAudit("file identity was not recorded")
    if _DIR_FD:
        dir_flags = os.O_RDONLY | os.O_DIRECTORY
        cur = os.open(ref.root, dir_flags)
        try:
            for part in ref.parts[:-1]:
                try:
                    nxt = os.open(part, dir_flags | os.O_NOFOLLOW, dir_fd=cur)
                except OSError as exc:
                    if exc.errno in _SWAPPED_ERRNOS:
                        raise ChangedDuringAudit(f"parent folder '{part}' is no longer a folder") from exc
                    raise
                os.close(cur)
                cur = nxt
            try:
                fh = _open_regular(ref.parts[-1], dir_fd=cur)
            except OSError as exc:
                if exc.errno in _SWAPPED_ERRNOS:
                    raise ChangedDuringAudit("file was replaced by a symbolic link") from exc
                raise
        finally:
            os.close(cur)
    else:
        for i in range(1, len(ref.parts)):
            st = os.lstat(ref.root.joinpath(*ref.parts[:i]))
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or getattr(st, "st_reparse_tag", 0):
                raise ChangedDuringAudit("a parent folder was replaced by a link")
        fh = _open_regular(ref.path)
    st = os.fstat(fh.fileno())
    if (st.st_dev, st.st_ino) != ref.ident:
        fh.close()
        raise ChangedDuringAudit("file was replaced after it was listed")
    return fh


def _hash_file(ref: FileRef) -> tuple[int, str | None]:
    digest = hashlib.sha256()
    size = 0
    with _open_ref(ref) as fh:
        while chunk := fh.read(65536):
            size += len(chunk)
            if size > HASH_LIMIT:
                return size, None
            digest.update(chunk)
    return size, digest.hexdigest()


def _read_head(ref: FileRef, limit: int) -> bytes:
    with _open_ref(ref) as fh:
        return fh.read(limit)


# --- license detection ------------------------------------------------------

_SPDX_TAG = re.compile(r"SPDX-License-Identifier:\s*([A-Za-z0-9.+-]+(?:\s+(?:OR|AND|WITH)\s+[A-Za-z0-9.+-]+)*)")
_LICENSE_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("AGPL-3.0", ("gnu affero general public license", "version 3")),
    ("LGPL-3.0", ("gnu lesser general public license", "version 3")),
    ("LGPL-2.1", ("gnu lesser general public license", "version 2.1")),
    ("GPL-3.0", ("gnu general public license", "version 3")),
    ("GPL-2.0", ("gnu general public license", "version 2")),
    ("Apache-2.0", ("apache license", "version 2.0")),
    ("MPL-2.0", ("mozilla public license", "2.0")),
    ("EPL-2.0", ("eclipse public license", "2.0")),
    ("BSL-1.0", ("boost software license", "1.0")),
    ("Unlicense", ("free and unencumbered software released into the public domain",)),
    ("CC0-1.0", ("cc0 1.0 universal",)),
    ("ISC", ("permission to use, copy, modify, and/or distribute this software for any purpose",)),
    ("MIT", ("permission is hereby granted, free of charge",)),
    ("BSD-3-Clause", ("redistribution and use in source and binary forms", "neither the name")),
    ("BSD-2-Clause", ("redistribution and use in source and binary forms",)),
)


def detect_spdx(head: bytes) -> str:
    """Heuristic SPDX id from the first bytes of a license file, else 'unrecognized'."""
    text = head.decode("utf-8", errors="replace")
    tag = _SPDX_TAG.search(text)
    if tag:
        return tag.group(1)[:64]
    folded = " ".join(text.casefold().split())
    for spdx, needles in _LICENSE_RULES:
        if all(n in folded for n in needles):
            return spdx
    return "unrecognized"


# --- dependency specifiers --------------------------------------------------

def safe_url(raw: str) -> tuple[str, bool]:
    """Reduce a dependency URL to scheme://host[:port]/path. Returns (url, had_credentials).

    Userinfo, query and fragment are dropped, so tokens embedded as
    ``https://user:token@host`` never reach the evidence store.
    """
    raw = raw.strip()
    vcs = re.match(r"^(git|hg|svn|bzr)\+", raw, re.IGNORECASE)
    prefix = vcs.group(0).lower() if vcs else ""
    rest = raw[len(prefix):]
    try:
        parsed = urlparse(rest)
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return "invalid-url", "@" in rest
    if parsed.scheme.lower() == "file":  # file://host/abs/path: keep only the file name, never the machine path
        return prefix + "file:" + _basename(parsed.path), parsed.username is not None or parsed.password is not None
    if parsed.scheme and host:
        user = parsed.username
        creds = parsed.password is not None or bool(user and user.casefold() not in {"git", "hg", "anonymous"})
        netloc = host + (f":{port}" if port else "")
        return f"{prefix}{parsed.scheme.lower()}://{netloc}{parsed.path}", creds
    scp = re.match(r"^([^@/\s]+)@([^:/\s]+):([^?#\s]*)", rest)  # git@host:org/repo.git
    if scp:
        return f"{prefix}{scp.group(2).lower()}:{scp.group(3)}", scp.group(1).casefold() not in {"git", "hg"}
    if rest.startswith(("./", "../", "/")):
        return prefix + "file:" + _basename(parsed.path or rest), False
    return "unparsed-url", "@" in rest


def _basename(raw: str) -> str:
    """Last component of a POSIX or Windows path, so machine paths never reach the evidence."""
    return PurePosixPath(raw.replace("\\", "/")).name


_ABS_PATH = re.compile(r"^(?:/|~[\\/]|[A-Za-z]:[\\/])")  # "~1.2" is an npm range, "~/x" a home path
_NPM_EXACT = re.compile(r"^=?v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_PY_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$", re.DOTALL)


def _dep(name: str, spec: str, group: str, pin: str, credentials_removed: bool = False) -> dict:
    out = {"name": name[:200], "spec": spec[:200], "group": group, "pin": pin}
    if credentials_removed:
        out["credentials_removed"] = True
    return out


def _npm_dep(name: str, spec, group: str) -> dict:
    if not isinstance(spec, str):
        return _dep(name, "(not a string)", group, "other")
    s = spec.strip()
    if s in {"", "*", "x", "X", "latest"} or re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", s):
        return _dep(name, s or "(empty)", group, "unbounded")  # empty, wildcard or a dist-tag
    if _NPM_EXACT.match(s):
        return _dep(name, s, group, "exact")
    if s.casefold().startswith(("file:", "link:", "workspace:", "./", "../", "portal:")):
        return _dep(name, s.split(":", 1)[0].lower() + ":" if ":" in s else "path", group, "path")
    if _ABS_PATH.match(s):  # absolute, home-relative or drive-letter path: the file name only
        return _dep(name, _basename(s) or "path", group, "path")
    if "://" in s or s.startswith(("git+", "git@", "github:", "gitlab:", "bitbucket:")) or re.fullmatch(r"[\w.-]+/[\w.-]+(#\S*)?", s):
        url, creds = safe_url(s) if "://" in s or s.startswith(("git+", "git@")) else (s.split("#", 1)[0], False)
        return _dep(name, url, group, "url", creds)
    return _dep(name, s, group, "range")


def _py_pin(spec: str) -> str:
    spec = spec.strip().strip("()").strip()
    if not spec or spec == "*":
        return "unbounded"
    if re.fullmatch(r"===?\s*[^,*\s]+", spec):
        return "exact"
    return "range"


def _pep508(line: str, group: str) -> dict | None:
    m = _PY_NAME.match(line)
    if not m:
        return None
    name, rest = m.group(1), m.group(3).strip()
    if rest.startswith(("://", ":")) and "://" in line:  # a bare URL requirement, not "name spec"
        return _url_requirement(line.split(";", 1)[0].strip(), group)
    if rest.startswith("@"):
        url, creds = safe_url(rest[1:].split(";", 1)[0].strip())
        return _dep(name, url, group, "url", creds)
    spec = rest.split(";", 1)[0].strip()
    if "://" in spec:
        url, creds = safe_url(spec)
        return _dep(name, url, group, "url", creds)
    return _dep(name, spec or "(none)", group, _py_pin(spec))


def _cargo_dep(name: str, value, group: str) -> dict:
    if isinstance(value, str):
        version = value
    elif isinstance(value, dict):
        if "git" in value:
            url, creds = safe_url(str(value["git"]))
            return _dep(name, url, group, "url", creds)
        if "path" in value:
            return _dep(name, "path", group, "path")
        if value.get("workspace") is True:
            return _dep(name, "workspace", group, "other")
        version = str(value.get("version", ""))
    else:
        return _dep(name, "(unrecognized)", group, "other")
    version = version.strip()
    if version in {"", "*"}:
        return _dep(name, version or "(none)", group, "unbounded")
    return _dep(name, version, group, "exact" if version.startswith("=") else "range")


# --- manifest parsers (each returns a JSON-safe dict; strings are redacted by the store) ---

def parse_package_json(text: str) -> dict:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("top level is not an object")
    deps = []
    for key, group in (("dependencies", "runtime"), ("devDependencies", "dev"), ("peerDependencies", "peer"), ("optionalDependencies", "optional")):
        section = data.get(key)
        if isinstance(section, dict):
            deps += [_npm_dep(str(n), s, group) for n, s in section.items()]
    engines = data.get("engines") if isinstance(data.get("engines"), dict) else {}
    return {
        "ecosystem": "npm",
        "dependencies": deps[:MAX_DEPS],
        "dependencies_truncated": len(deps) > MAX_DEPS,
        "script_names": sorted(str(k) for k in data["scripts"])[:50] if isinstance(data.get("scripts"), dict) else [],
        "engines": {str(k)[:40]: _engine_value(v) for k, v in list(engines.items())[:10]},
        "declared_license": str(data["license"])[:64] if isinstance(data.get("license"), str) else None,
        "private": data.get("private") is True,
        "workspaces": isinstance(data.get("workspaces"), (list, dict)),
        "workspace_patterns": _workspace_patterns(data.get("workspaces")),
        "bin_names": _bin_names(data),
        "entry_fields": [k for k in ("main", "module", "exports", "types", "browser") if k in data],
        "config_keys": [k for k in ("eslintConfig", "prettier", "jest") if k in data],
    }


def _short_name(value) -> str | None:
    """A bounded name-like string, or None. Absolute and home paths are reduced to their last part."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if _ABS_PATH.match(text):
        text = _basename(text)
    return text[:100]


def _workspace_patterns(value) -> list[str]:
    if isinstance(value, dict):
        value = value.get("packages")
    if not isinstance(value, list):
        return []
    return [n for v in value[:20] if (n := _short_name(v))]


def _bin_names(data: dict) -> list[str]:
    value = data.get("bin")
    if isinstance(value, dict):
        return sorted(str(k)[:100] for k in value)[:30]
    if isinstance(value, str) and isinstance(data.get("name"), str):
        return [data["name"].rsplit("/", 1)[-1][:100]]  # a string "bin" installs one command named after the package
    return []


def _engine_value(value) -> str:
    text = str(value)
    return "redacted-url" if "@" in text or "://" in text else text[:80]


def parse_pyproject(text: str) -> dict:
    data = tomllib.loads(text)
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    deps = [d for line in project.get("dependencies", []) or [] if isinstance(line, str) and (d := _pep508(line, "runtime"))]
    optional = project.get("optional-dependencies")
    if isinstance(optional, dict):
        for extra, lines in optional.items():
            deps += [d for line in lines or [] if isinstance(line, str) and (d := _pep508(line, f"optional:{str(extra)[:40]}"))]
    requires_python = project.get("requires-python")
    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
    if isinstance(poetry, dict):
        sections = [(poetry.get("dependencies"), "runtime"), (poetry.get("dev-dependencies"), "dev")]
        groups = poetry.get("group") if isinstance(poetry.get("group"), dict) else {}
        sections += [(g.get("dependencies"), f"group:{str(n)[:40]}") for n, g in groups.items() if isinstance(g, dict)]
        for section, group in sections:
            if not isinstance(section, dict):
                continue
            for name, value in section.items():
                if name == "python":
                    requires_python = requires_python or (value if isinstance(value, str) else None)
                    continue
                deps.append(_poetry_dep(str(name), value, group))
    build = data.get("build-system") if isinstance(data.get("build-system"), dict) else {}
    lic = project.get("license")
    declared = lic if isinstance(lic, str) else (f"file:{_basename(lic['file'])}" if isinstance(lic, dict) and isinstance(lic.get("file"), str) else None)
    return {
        "ecosystem": "python",
        "dependencies": deps[:MAX_DEPS],
        "dependencies_truncated": len(deps) > MAX_DEPS,
        "requires_python": str(requires_python)[:80] if requires_python else None,
        "build_backend": str(build.get("build-backend"))[:120] if build.get("build-backend") else None,
        "build_requires": [d for r in build.get("requires", []) or [] if isinstance(r, str) and (d := _pep508(r, "build"))][:50],
        "declared_license": str(declared)[:64] if declared else None,
        "entry_points": _pyproject_entry_points(project, poetry),
        "tools": sorted(str(k)[:40] for k in data["tool"])[:30] if isinstance(data.get("tool"), dict) else [],
    }


def _pyproject_entry_points(project: dict, poetry) -> list[str]:
    """Names of console and GUI scripts ([project.scripts], [project.gui-scripts], [tool.poetry.scripts])."""
    names: list[str] = []
    for table in (project.get("scripts"), project.get("gui-scripts"), poetry.get("scripts") if isinstance(poetry, dict) else None):
        if isinstance(table, dict):
            names += [str(k)[:100] for k in table]
    return sorted(set(names))[:50]


def _poetry_dep(name: str, value, group: str) -> dict:
    if isinstance(value, dict):
        if "git" in value or "url" in value:
            url, creds = safe_url(str(value.get("git") or value.get("url")))
            return _dep(name, url, group, "url", creds)
        if "path" in value:
            return _dep(name, "path", group, "path")
        value = value.get("version", "")
    if not isinstance(value, str):
        return _dep(name, "(unrecognized)", group, "other")
    value = value.strip()
    if value in {"", "*"}:
        return _dep(name, value or "(none)", group, "unbounded")
    exact = re.fullmatch(r"=*\s*\d[\w.!+-]*", value) and not value.startswith(("^", "~"))
    return _dep(name, value, group, "exact" if exact else "range")


def parse_requirements(text: str) -> dict:
    deps: list[dict] = []
    includes: list[str] = []
    indexes: list[dict] = []
    logical = re.sub(r"\\\r?\n", " ", text)
    for raw in logical.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        line = re.sub(r"\s--hash[=\s]\S+", "", line).strip()
        if not line:
            continue
        if line.startswith("-"):
            opt, _, value = line.partition(" ") if " " in line else line.partition("=")
            value = value.strip().lstrip("=").strip()
            if opt in {"-r", "--requirement", "-c", "--constraint"}:
                includes.append(PurePosixPath(value).name[:120])
            elif opt in {"-i", "--index-url", "--extra-index-url", "-f", "--find-links"}:
                url, creds = safe_url(value)
                indexes.append({"option": opt, "url": url, **({"credentials_removed": True} if creds else {})})
            elif opt in {"-e", "--editable"}:
                deps.append(_url_requirement(value, "editable"))
            continue
        if "://" in line.split(";", 1)[0] and not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\])?\s*@", line):
            deps.append(_url_requirement(line, "runtime"))
            continue
        dep = _pep508(line, "runtime")
        if dep:
            deps.append(dep)
    return {
        "ecosystem": "python",
        "dependencies": deps[:MAX_DEPS],
        "dependencies_truncated": len(deps) > MAX_DEPS,
        "includes": includes[:20],
        "index_urls": indexes[:10],
    }


def _url_requirement(value: str, group: str) -> dict:
    egg = re.search(r"#egg=([A-Za-z0-9._-]+)", value)
    if "://" not in value and not value.startswith("git@"):
        return _dep(egg.group(1) if egg else PurePosixPath(value).name or "(local path)", "path", group, "path")
    url, creds = safe_url(value)
    last = url.rstrip("/").rsplit("/", 1)[-1].split("@", 1)[0].removesuffix(".git")
    return _dep(egg.group(1) if egg else last or "(unnamed)", url, group, "url", creds)


def parse_go_mod(text: str) -> dict:
    deps: list[dict] = []
    go_version = None
    block: str | None = None  # directive whose parenthesized block we are inside
    for raw in text.splitlines():
        indirect = "// indirect" in raw
        words = raw.split("//", 1)[0].split()
        if not words:
            continue
        if block:
            if words == [")"]:
                block = None
                continue
            directive, parts = block, words
        elif len(words) == 2 and words[1] == "(":
            block = words[0]
            continue
        else:
            directive, parts = words[0], words[1:]
        if directive == "go" and parts:
            go_version = parts[0][:20]
        if directive == "require" and len(parts) >= 2:
            deps.append(_dep(parts[0], parts[1], "indirect" if indirect else "runtime", "exact"))
    return {"ecosystem": "go", "dependencies": deps[:MAX_DEPS], "dependencies_truncated": len(deps) > MAX_DEPS, "go_version": go_version}


def parse_cargo(text: str) -> dict:
    data = tomllib.loads(text)
    deps: list[dict] = []
    for key, group in (("dependencies", "runtime"), ("dev-dependencies", "dev"), ("build-dependencies", "build")):
        section = data.get(key)
        if isinstance(section, dict):
            deps += [_cargo_dep(str(n), v, group) for n, v in section.items()]
    package = data.get("package") if isinstance(data.get("package"), dict) else {}
    lic = package.get("license")
    return {
        "ecosystem": "cargo",
        "dependencies": deps[:MAX_DEPS],
        "dependencies_truncated": len(deps) > MAX_DEPS,
        "rust_version": str(package["rust-version"])[:20] if isinstance(package.get("rust-version"), str) else None,
        "declared_license": lic[:64] if isinstance(lic, str) else None,
        "workspace": isinstance(data.get("workspace"), dict),
    }


# --- shared helpers for line-based and XML formats --------------------------

class UnsafeXML(ValueError):
    """The XML declares a DTD, entities or other markup declarations; it is refused, never expanded."""


def _safe_xml(text: str) -> ET.Element:
    """Parse XML only if it has no DOCTYPE, ENTITY or other '<!' declarations (comments and CDATA
    excepted), so external entities and entity expansion (XXE, billion laughs) cannot occur."""
    if "\x00" in text:
        raise UnsafeXML("NUL byte in XML")
    for m in re.finditer(r"<!", text):
        rest = text[m.end(): m.end() + 7]
        if not (rest.startswith("--") or rest.startswith("[CDATA[")):
            raise UnsafeXML("XML markup declarations (DOCTYPE/ENTITY) are not accepted")
    return ET.fromstring(text)


def _local(tag) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _child(el: ET.Element | None, name: str) -> ET.Element | None:
    if el is None:
        return None
    for c in el:
        if _local(c.tag) == name:
            return c
    return None


def _child_text(el: ET.Element | None, name: str) -> str:
    c = _child(el, name)
    return (c.text or "").strip()[:200] if c is not None else ""


def _strip_hash_comment(line: str) -> str:
    """Drop a '#' comment (YAML, shell, Ruby) that is not inside single or double quotes."""
    quote = ""
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def _unquote(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    return v


# Every pattern below is written so that no two adjacent quantifiers can match the same
# characters, keeping matching linear on long hostile lines (files may be up to max_file_bytes).
_YAML_KEY = re.compile(r"""^(?:"([^"]*)"[ \t]*|'([^']*)'[ \t]*|([^\s:'"#\-\[\]{}][^:#]*)):(?:\s(.*))?$""")
_CALL = r"(?:\s*\(\s*|\s+)"  # "name(" or "name " before an argument, without \s*\(?\s* backtracking


def _yaml_kv(stripped: str) -> tuple[str | None, str]:
    """(key, raw value) for a simple 'key: value' line, else (None, '')."""
    m = _YAML_KEY.match(stripped)
    if not m:
        return None, ""
    key = next(g for g in m.groups()[:3] if g is not None)
    if m.group(3) is not None:
        key = key.rstrip()
    return key, (m.group(4) or "").strip()


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


_IMAGE_CHARS = re.compile(r"^[A-Za-z0-9$][A-Za-z0-9._/:@${}+-]{0,250}$")


def classify_image(ref: str) -> dict:
    """An image reference and how it is pinned: digest, tag, unpinned (':latest' or no tag),
    variable (resolved at build time), scratch, or other. Digests are shortened."""
    ref = _unquote(ref)
    if not _IMAGE_CHARS.match(ref):
        return {"image": "(unrecognized)", "pin": "other"}
    if "$" in ref:
        return {"image": ref[:200], "pin": "variable"}
    if ref.casefold() == "scratch":
        return {"image": "scratch", "pin": "scratch"}
    if "@" in ref:
        name, digest = ref.split("@", 1)
        if re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            return {"image": f"{name[:150]}@sha256:{digest[7:19]}…", "pin": "digest"}
        return {"image": name[:200], "pin": "other"}
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        tag = last.split(":", 1)[1]
        return {"image": ref[:200], "pin": "unpinned" if tag.casefold() == "latest" or not tag else "tag"}
    return {"image": ref[:200], "pin": "unpinned"}


def _jvm_pin(version: str) -> str:
    """Pin class of a Maven or Gradle version string."""
    v = version.strip()
    if not v:
        return "other"
    if "$" in v:
        return "other"  # an unresolved property or variable
    if v.endswith("+") or v.casefold() in {"latest", "release"} or v.casefold().startswith("latest.") or v.upper().endswith("-SNAPSHOT"):
        return "unbounded"  # dynamic, LATEST/RELEASE or a mutable SNAPSHOT
    if v[0] in "[(" or "," in v:
        return "range"
    return "exact"


# --- Ruby, PHP, Dart, Deno ----------------------------------------------------

_GEM = re.compile(r"^gem" + _CALL + r"""(['"])([^'"]{1,200})\1(.*)$""")
_RUBY_VERSION = re.compile(r"^ruby" + _CALL + r"""['"]([^'"]{1,40})['"]""")
_GEM_SOURCE = re.compile(r"^source" + _CALL + r"""['"]([^'"]{1,500})['"]""")
_RUBY_BLOCK = re.compile(r"(?:\bdo(?:\s*\|[^|]*\|)?\s*$)|^(?:if|unless|case|while|until|begin|def)\b")


def _ruby_group(name: str) -> str:
    name = name.lstrip(":").strip("'\"")
    return {"development": "dev", "test": "test", "default": "runtime"}.get(name, f"group:{name[:40]}")


def parse_gemfile(text: str) -> dict:
    deps: list[dict] = []
    indexes: list[dict] = []
    ruby_version = None
    stack: list[str | None] = []
    for raw in text.splitlines():
        line = _strip_hash_comment(raw).strip()
        if not line:
            continue
        if line == "end" or line.startswith("end "):
            if stack:
                stack.pop()
            continue
        if line.startswith("group ") or line.startswith("group("):
            groups = re.findall(r":(\w+)|['\"](\w+)['\"]", line.split(" do", 1)[0])
            stack.append(_ruby_group(groups[0][0] or groups[0][1]) if groups else None)
            continue
        if _RUBY_BLOCK.search(line) and not line.startswith("gem"):
            stack.append(None)
            continue
        if m := _RUBY_VERSION.match(line):
            ruby_version = m.group(1)
            continue
        if m := _GEM_SOURCE.match(line):
            url, creds = safe_url(m.group(1))
            indexes.append({"option": "source", "url": url, **({"credentials_removed": True} if creds else {})})
            continue
        m = _GEM.match(line)
        if not m:
            continue
        name = m.group(2)
        group = next((g for g in reversed(stack) if g), "runtime")
        versions: list[str] = []
        options: dict[str, str] = {}
        for part in m.group(3).strip().rstrip(")").split(","):
            part = part.strip()
            if not part:
                continue
            if re.fullmatch(r"""(['"])[^'"]*\1""", part) and not options:
                versions.append(part[1:-1].strip())
                continue
            opt = re.match(r"""^:?(\w+)\s*(?::|=>)\s*(.*)$""", part)
            if opt:
                options[opt.group(1)] = opt.group(2).strip()
        if "group" in options:
            g = re.findall(r":(\w+)|['\"](\w+)['\"]", options["group"])
            if g:
                group = _ruby_group(g[0][0] or g[0][1])
        if "git" in options:
            url, creds = safe_url(_unquote(options["git"]))
            deps.append(_dep(name, url, group, "url", creds))
        elif "github" in options:
            deps.append(_dep(name, "github:" + _unquote(options["github"])[:150], group, "url"))
        elif "path" in options:
            deps.append(_dep(name, "path", group, "path"))
        elif not versions:
            deps.append(_dep(name, "(none)", group, "unbounded"))
        else:
            spec = ", ".join(versions)
            exact = len(versions) == 1 and re.fullmatch(r"=?\s*\d[\w.]*", versions[0])
            deps.append(_dep(name, spec, group, "exact" if exact else "range"))
    return {
        "ecosystem": "ruby",
        "dependencies": deps[:MAX_DEPS],
        "dependencies_truncated": len(deps) > MAX_DEPS,
        "ruby_version": ruby_version,
        "index_urls": indexes[:10],
    }


def _composer_pin(spec: str) -> str:
    s = spec.strip()
    if s in {"", "*"} or s.casefold().startswith("dev-") or s.casefold().endswith("@dev"):
        return "unbounded"  # wildcard or a moving branch
    if re.fullmatch(r"v?\d+(\.\d+){0,3}", s):
        return "exact"
    return "range"


def parse_composer(text: str) -> dict:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("top level is not an object")
    deps: list[dict] = []
    php_version = None
    for key, group in (("require", "runtime"), ("require-dev", "dev")):
        section = data.get(key)
        if not isinstance(section, dict):
            continue
        for name, spec in section.items():
            name = str(name)
            if not isinstance(spec, str):
                deps.append(_dep(name, "(not a string)", group, "other"))
                continue
            if name.casefold() == "php":
                php_version = spec[:80]
                continue
            if "://" in spec:
                url, creds = safe_url(spec)
                deps.append(_dep(name, url, group, "url", creds))
                continue
            platform = name.casefold().startswith(("ext-", "lib-"))
            deps.append(_dep(name, spec.strip() or "(empty)", "platform" if platform else group, _composer_pin(spec)))
    indexes = []
    repos = data.get("repositories")
    for r in (repos if isinstance(repos, list) else list(repos.values()) if isinstance(repos, dict) else [])[:10]:
        if isinstance(r, dict) and isinstance(r.get("url"), str):
            url, creds = safe_url(r["url"])
            indexes.append({"option": "repository", "url": url, **({"credentials_removed": True} if creds else {})})
    lic = data.get("license")
    if isinstance(lic, list):
        lic = " OR ".join(str(x) for x in lic[:5])
    return {
        "ecosystem": "php",
        "dependencies": deps[:MAX_DEPS],
        "dependencies_truncated": len(deps) > MAX_DEPS,
        "php_version": php_version,
        "declared_license": lic[:64] if isinstance(lic, str) else None,
        "index_urls": indexes,
        "bin_names": [_basename(str(b))[:100] for b in data["bin"][:30]] if isinstance(data.get("bin"), list) else [],
    }


def _semverish_pin(spec: str) -> str:
    s = _unquote(spec).strip()
    if s in {"", "any", "*"}:
        return "unbounded"
    if re.fullmatch(r"=?v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", s):
        return "exact"
    return "range"


_PUBSPEC_SECTIONS = {"dependencies": "runtime", "dev_dependencies": "dev", "dependency_overrides": "override"}


def parse_pubspec(text: str) -> dict:
    """Line-based reading of pubspec.yaml dependency sections; no YAML library is used."""
    deps: list[dict] = []
    section: str | None = None
    top: str | None = None
    child = None
    current: dict | None = None
    dart_sdk = None
    for raw in text.splitlines():
        if raw[: len(raw) - len(raw.lstrip())].count("\t"):
            raise ValueError("tab indentation")
        line = _strip_hash_comment(raw).rstrip()
        if not line.strip() or line.strip() in {"---", "..."}:
            continue
        indent = _indent(line)
        key, value = _yaml_kv(line.strip())
        if indent == 0:
            top = key
            section = _PUBSPEC_SECTIONS.get(key or "")
            child, current = None, None
            continue
        if top == "environment" and key == "sdk" and value:
            dart_sdk = _unquote(value)[:80]
            continue
        if section is None or key is None:
            continue
        if child is None:
            child = indent
        if indent == child:
            if value and not value.startswith("{"):
                current = _dep(key, _unquote(value), section, _semverish_pin(value))
            else:
                current = _dep(key, "(map)" if not value else "(inline map)", section, "other")
            deps.append(current)
        elif indent > child and current is not None:
            if key == "path":
                current.update(spec="path", pin="path")
            elif key == "git":
                current.update(spec="git", pin="url")
            elif key == "sdk":
                current.update(spec=f"sdk:{_unquote(value)[:40]}", pin="other")
            elif key == "version" and current["pin"] == "other":
                current.update(spec=_unquote(value)[:200], pin=_semverish_pin(value))
    return {
        "ecosystem": "dart",
        "dependencies": deps[:MAX_DEPS],
        "dependencies_truncated": len(deps) > MAX_DEPS,
        "dart_sdk": dart_sdk,
    }


def _deno_dep(name: str, spec, group: str) -> dict:
    if not isinstance(spec, str):
        return _dep(name, "(not a string)", group, "other")
    s = spec.strip()
    scheme = s.split(":", 1)[0].casefold()
    if scheme in {"jsr", "npm"} and ":" in s:
        pkg = s.split(":", 1)[1].lstrip("/")
        at = pkg.find("@", 1) if pkg.startswith("@") else pkg.find("@")
        version = pkg[at + 1:].split("/", 1)[0] if at > 0 else ""
        if not version:
            return _dep(name, f"{scheme}:(none)", group, "unbounded")
        return _dep(name, f"{scheme}:{version}", group, "exact" if _NPM_EXACT.match(version) else "range")
    if "://" in s:
        url, creds = safe_url(s)
        return _dep(name, url, group, "url", creds)
    if s.startswith(("./", "../", "/")):
        return _dep(name, "path", group, "path")
    return _dep(name, "(unrecognized)", group, "other")


def parse_deno_json(text: str) -> dict:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("top level is not an object")
    imports = data.get("imports")
    deps = [_deno_dep(str(n), s, "runtime") for n, s in imports.items()] if isinstance(imports, dict) else []
    tasks = data.get("tasks")
    return {
        "ecosystem": "deno",
        "dependencies": deps[:MAX_DEPS],
        "dependencies_truncated": len(deps) > MAX_DEPS,
        "script_names": sorted(str(k) for k in tasks)[:50] if isinstance(tasks, dict) else [],
        "workspace_patterns": _workspace_patterns(data.get("workspace")),
        "declared_license": data["license"][:64] if isinstance(data.get("license"), str) else None,
    }


# --- JVM and .NET -------------------------------------------------------------

_MAVEN_SCOPES = {"compile": "runtime", "runtime": "runtime", "test": "test", "provided": "provided", "system": "system", "import": "import"}


def parse_pom(text: str) -> dict:
    root = _safe_xml(text)
    if _local(root.tag) != "project":
        raise ValueError("not a Maven POM")
    props: dict[str, str] = {}
    properties = _child(root, "properties")
    for c in (list(properties) if properties is not None else [])[:300]:
        props[_local(c.tag)] = (c.text or "").strip()[:200]
    own_version = _child_text(root, "version")
    if own_version:
        props.setdefault("project.version", own_version)

    def resolve(value: str) -> str:
        m = re.fullmatch(r"\$\{([^}]{1,100})\}", value)
        if m and m.group(1) in props and "$" not in props[m.group(1)]:
            return props[m.group(1)]
        return value

    deps: list[dict] = []

    def collect(container: ET.Element | None, element: str, group_for, default_group: str = "") -> None:
        for d in (list(container) if container is not None else [])[: MAX_DEPS + 1]:
            if _local(d.tag) != element:
                continue
            gid, aid = _child_text(d, "groupId") or default_group or "(no groupId)", _child_text(d, "artifactId")
            if not aid:
                continue
            version = _child_text(d, "version")
            group = group_for(d)
            if not version:
                deps.append(_dep(f"{gid}:{aid}", "(managed or inherited)", group, "other"))
            else:
                resolved = resolve(version)
                deps.append(_dep(f"{gid}:{aid}", resolved, group, _jvm_pin(resolved)))

    collect(_child(root, "dependencies"), "dependency", lambda d: _MAVEN_SCOPES.get(_child_text(d, "scope") or "compile", "other"))
    collect(_child(_child(root, "dependencyManagement"), "dependencies"), "dependency", lambda d: "managed")
    collect(_child(_child(root, "build"), "plugins"), "plugin", lambda d: "build-plugin", "org.apache.maven.plugins")
    java = next((props[k] for k in ("maven.compiler.release", "maven.compiler.source", "java.version") if props.get(k)), None)
    modules = _child(root, "modules")
    return {
        "ecosystem": "maven",
        "dependencies": deps[:MAX_DEPS],
        "dependencies_truncated": len(deps) > MAX_DEPS,
        "java_version": resolve(java)[:20] if java else None,
        "packaging": _child_text(root, "packaging")[:40] or None,
        "has_parent": _child(root, "parent") is not None,
        "module_count": sum(1 for c in modules if _local(c.tag) == "module") if modules is not None else 0,
    }


_GRADLE_CONF = (
    r"(implementation|api|compileOnly|runtimeOnly|testImplementation|testCompileOnly|testRuntimeOnly|"
    r"androidTestImplementation|debugImplementation|annotationProcessor|kapt|ksp|classpath|developmentOnly|"
    r"compile|testCompile|runtime)"
)
_GRADLE_STR = re.compile(r"^" + _GRADLE_CONF + _CALL + r"""(?:(?:enforced)?[pP]latform\s*\(\s*)?(['"])([^'"\s]{1,300})\2""")
_GRADLE_MAP = re.compile(
    r"^" + _GRADLE_CONF + _CALL + r"""group\s*[:=]\s*(['"])([^'"]{1,150})\2\s*,\s*name\s*[:=]\s*(['"])([^'"]{1,150})\4"""
    r"""(?:\s*,\s*version\s*[:=]\s*(['"])([^'"]{1,100})\6)?"""
)
_GRADLE_OTHER = re.compile(r"^" + _GRADLE_CONF + _CALL + r"(project|libs)\b")
_GRADLE_PLUGIN = re.compile(r"^id" + _CALL + r"""(['"])([A-Za-z0-9_.-]{1,150})\1\)?(?:\s+version""" + _CALL + r"""(['"])([^'"]{1,60})\3)?""")
_GRADLE_JAVA = re.compile(r"JavaVersion\.VERSION_(\d+(?:_\d+)?)|JavaLanguageVersion\.of\(\s*(\d+)\s*\)|jvmToolchain\(\s*(\d+)\s*\)")
_COORD = re.compile(r"^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(?::([^:\s@]+))?(?::[^:\s@]+)?(?:@\w+)?$")


def _gradle_group(conf: str) -> str:
    if conf.startswith(("test", "androidTest")):
        return "test"
    if conf in {"classpath", "annotationProcessor", "kapt", "ksp"}:
        return "build"
    if conf == "compileOnly":
        return "compile-only"
    if conf in {"developmentOnly", "debugImplementation"}:
        return "dev"
    return "runtime"


def _strip_block_comments(text: str) -> str:
    """Remove /* ... */ comments in one linear pass (an unclosed comment runs to the end)."""
    out: list[str] = []
    i = 0
    while (start := text.find("/*", i)) >= 0:
        out.append(text[i:start])
        end = text.find("*/", start + 2)
        if end < 0:
            return "".join(out)
        out.append(" ")
        i = end + 2
    out.append(text[i:])
    return "".join(out)


def parse_gradle(text: str) -> dict:
    """Conservative regex reading of dependency coordinates in build.gradle or build.gradle.kts."""
    text = _strip_block_comments(text)
    deps: list[dict] = []
    project_refs = catalog_refs = 0
    java_version = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        if java_version is None and (j := _GRADLE_JAVA.search(line)):
            java_version = next(g for g in j.groups() if g).replace("_", ".")
        if m := _GRADLE_MAP.match(line):
            version = m.group(7) or ""
            deps.append(_dep(f"{m.group(3)}:{m.group(5)}", version or "(none)", _gradle_group(m.group(1)), _jvm_pin(version)))
        elif (m := _GRADLE_STR.match(line)) and (c := _COORD.match(m.group(3))):
            version = c.group(3) or ""
            deps.append(_dep(f"{c.group(1)}:{c.group(2)}", version or "(none)", _gradle_group(m.group(1)), _jvm_pin(version)))
        elif m := _GRADLE_OTHER.match(line):
            if m.group(2) == "project":
                project_refs += 1
            else:
                catalog_refs += 1
        elif m := _GRADLE_PLUGIN.match(line):
            version = m.group(4) or ""
            deps.append(_dep(m.group(2), version or "(none)", "plugin", _jvm_pin(version) if version else "other"))
    return {
        "ecosystem": "gradle",
        "dependencies": deps[:MAX_DEPS],
        "dependencies_truncated": len(deps) > MAX_DEPS,
        "java_version": java_version[:20] if java_version else None,
        "project_references": project_refs,
        "version_catalog_references": catalog_refs,
    }


def _nuget_pin(version: str) -> str:
    v = version.strip()
    if not v:
        return "other"
    if v == "*":
        return "unbounded"
    if "*" in v:
        return "range"  # floating version
    if re.fullmatch(r"\[[^,\]]+\]", v):
        return "exact"
    if v[0] in "[(":
        return "range"
    return "exact"  # a bare version is a minimum, but NuGet resolves the lowest match, i.e. this version


def parse_csproj(text: str) -> dict:
    root = _safe_xml(text)
    if _local(root.tag) != "Project":
        raise ValueError("not an MSBuild project")
    deps: list[dict] = []
    frameworks: list[str] = []
    project_refs = 0
    for el in root.iter():
        tag = _local(el.tag)
        if tag == "PackageReference":
            name = el.get("Include") or el.get("Update")
            if not name:
                continue
            version = el.get("Version") or _child_text(el, "Version")
            private = (el.get("PrivateAssets") or _child_text(el, "PrivateAssets")).casefold() == "all"
            deps.append(_dep(name, version or "(central)", "dev" if private else "runtime", _nuget_pin(version)))
        elif tag in {"TargetFramework", "TargetFrameworks"} and el.text:
            frameworks += [f.strip()[:40] for f in el.text.split(";") if f.strip()]
        elif tag == "ProjectReference":
            project_refs += 1
        if len(deps) > MAX_DEPS:
            break
    return {
        "ecosystem": "nuget",
        "dependencies": deps[:MAX_DEPS],
        "dependencies_truncated": len(deps) > MAX_DEPS,
        "sdk": (root.get("Sdk") or "")[:80] or None,
        "target_frameworks": sorted(set(frameworks))[:10],
        "project_references": project_refs,
    }


# --- containers and CI ----------------------------------------------------------

_FROM = re.compile(r"^FROM\s+(?:--[\w-]+=\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*$", re.IGNORECASE)
_PORT = re.compile(r"^\d{1,5}(?:-\d{1,5})?(?:/(?:tcp|udp|sctp))?$", re.IGNORECASE)


def _dockerfile_lines(text: str) -> list[str]:
    """Logical instructions: comments dropped and backslash continuations joined."""
    out: list[str] = []
    buf: list[str] = []
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("#"):
            continue
        if s.endswith("\\"):
            buf.append(s[:-1])
            continue
        line = " ".join([*buf, s]).strip()
        buf = []
        if line:
            out.append(line)
    if buf and (line := " ".join(buf).strip()):
        out.append(line)
    return out


def _user_class(value: str) -> str:
    v = value.strip().split()[0] if value.strip() else ""
    if "$" in v:
        return "variable"
    user = v.split(":", 1)[0]
    return "root" if user in {"root", "0"} else "non-root"


def parse_dockerfile(text: str) -> dict:
    """Base images, exposed ports and the USER of each stage. ENV, ARG, RUN and COPY values are never recorded."""
    stages: list[dict] = []
    aliases: set[str] = set()
    ports: list[str] = []
    healthcheck = False
    for line in _dockerfile_lines(text):
        word = line.split(None, 1)[0].upper()
        if word == "FROM":
            m = _FROM.match(line)
            if not m:
                stages.append({"image": "(unrecognized)", "pin": "other", "user": None})
                continue
            image = m.group(1)
            if image.casefold() in aliases:
                stage = {"image": "(earlier stage)", "pin": "stage"}
            else:
                stage = classify_image(image)
            stage["user"] = None
            stages.append(stage)
            if m.group(2):
                aliases.add(m.group(2).casefold())
        elif word == "USER" and stages:
            stages[-1]["user"] = _user_class(line[4:])
        elif word == "EXPOSE":
            for tok in line.split()[1:]:
                tok = "variable" if "$" in tok else tok if _PORT.match(tok) else None
                if tok and tok not in ports and len(ports) < 20:
                    ports.append(tok)
        elif word == "HEALTHCHECK":
            healthcheck = line.upper().split()[1:2] != ["NONE"]
    if not stages:
        raise ValueError("no FROM instruction")
    return {
        "ecosystem": "docker",
        "dependencies": [],
        "stages": stages[:MAX_LISTED],
        "stage_count": len(stages),
        "exposed_ports": ports,
        "final_user": stages[-1]["user"],
        "healthcheck": healthcheck,
    }


def parse_compose(text: str) -> dict:
    """Service names, image references, and build/privileged flags from a Compose file, read line
    by line (block style only). Environment, secrets, volumes and commands are never recorded."""
    services: list[dict] = []
    total = 0
    in_services = False
    flow = False
    svc_indent = child_indent = None
    current: dict | None = None
    for raw in text.splitlines():
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise ValueError("tab indentation")
        line = _strip_hash_comment(raw).rstrip()
        stripped = line.strip()
        if not stripped or stripped in {"---", "..."}:
            continue
        indent = _indent(line)
        key, value = _yaml_kv(stripped)
        if indent == 0:
            in_services = key == "services"
            flow = flow or (in_services and value.startswith("{"))
            svc_indent = child_indent = None
            current = None
            continue
        if not in_services or key is None:
            continue
        if svc_indent is None:
            svc_indent = indent
        if indent == svc_indent:
            total += 1
            current = {"name": key[:100] if re.fullmatch(r"[A-Za-z0-9._-]{1,100}", key) else "(unrecognized)", "image": None, "pin": None, "build": False, "privileged": False}
            if len(services) < 50:
                services.append(current)
            child_indent = None
            continue
        if current is None or indent < svc_indent:
            continue
        if child_indent is None:
            child_indent = indent
        if indent != child_indent:
            continue  # nested values (environment entries, ports, volumes) are never read
        if key == "image" and value:
            current.update(classify_image(value))
        elif key == "build":
            current["build"] = True
        elif key == "privileged":
            current["privileged"] = _unquote(value).casefold() in {"true", "yes", "on"}
    return {
        "ecosystem": "compose",
        "dependencies": [],
        "services": services,
        "service_count": total,
        "services_truncated": total > len(services),
        "flow_style": flow,
    }


_USES = re.compile(r"^\s*(?:-\s+)?uses\s*:\s*(\S.*)$")
_ACTION = re.compile(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(/[^@\s]*)?@(\S+)$")
_PRT = re.compile(r"(?<![\w-])pull_request_target(?![\w-])")
MAX_ACTIONS = 100


def classify_action(value: str) -> dict:
    """A workflow 'uses:' reference and how it is pinned: sha (full commit), ref (tag or branch),
    local, docker-digest, docker-tag, docker-unpinned, expression, or unpinned."""
    v = _unquote(value)
    if v.startswith("./"):
        return {"uses": v[:200], "kind": "local", "pin": "local"}
    if "${{" in v:
        return {"uses": "(expression)", "kind": "action", "pin": "expression"}
    if v.casefold().startswith("docker://"):
        img = classify_image(v[9:])
        pin = {"digest": "docker-digest", "tag": "docker-tag"}.get(img["pin"], "docker-unpinned")
        return {"uses": "docker://" + img["image"], "kind": "docker", "pin": pin}
    m = _ACTION.match(v)
    if not m:
        return {"uses": v[:200] if re.fullmatch(r"[\w./-]{1,200}", v) else "(unrecognized)", "kind": "action", "pin": "unpinned"}
    name = m.group(1) + (m.group(2) or "")
    ref = m.group(3)
    kind = "reusable-workflow" if name.casefold().endswith((".yml", ".yaml")) else "action"
    if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", ref):
        return {"uses": name[:200], "ref": ref[:12] + "…", "kind": kind, "pin": "sha"}
    return {"uses": name[:200], "ref": ref[:80], "kind": kind, "pin": "ref"}


def parse_workflow(text: str) -> dict:
    """GitHub Actions workflow: action references, permissions blocks and pull_request_target, read line by line."""
    actions: list[dict] = []
    counts: Counter[str] = Counter()
    top_permissions = False
    job_permissions = 0
    write_all = False
    prt = False
    top: str | None = None
    for raw in text.splitlines():
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise ValueError("tab indentation")
        line = _strip_hash_comment(raw).rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        indent = _indent(line)
        key, value = _yaml_kv(stripped.removeprefix("- ").strip() if stripped.startswith("- ") else stripped)
        if indent == 0:
            top = key
            if key == "permissions":
                top_permissions = True
        elif key == "permissions":
            job_permissions += 1
        if key == "permissions" and _unquote(value) == "write-all":
            write_all = True
        if top in {"on", "true"} and _PRT.search(stripped):
            prt = True  # YAML 1.1 reads a bare 'on' key as true
        m = _USES.match(line)
        if m:
            act = classify_action(m.group(1).strip())
            counts[act["pin"]] += 1
            if len(actions) < MAX_ACTIONS:
                actions.append(act)
    return {
        "ecosystem": "github-actions",
        "dependencies": [],
        "actions": actions,
        "action_count": sum(counts.values()),
        "pin_counts": dict(sorted(counts.items())),
        "top_level_permissions": top_permissions,
        "job_permissions_blocks": job_permissions,
        "write_all": write_all,
        "pull_request_target": prt,
    }


# --- tooling and task runners ---------------------------------------------------

def _strip_json_comments(text: str) -> str:
    """Remove // and /* */ comments outside strings, and trailing commas (tsconfig is JSONC)."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(ch)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def parse_tsconfig(text: str) -> dict:
    try:
        data = json.loads(text)
    except ValueError:
        data = json.loads(_strip_json_comments(text))
    if not isinstance(data, dict):
        raise ValueError("top level is not an object")
    options = data.get("compilerOptions") if isinstance(data.get("compilerOptions"), dict) else {}
    strict = options.get("strict")
    return {
        "ecosystem": "typescript",
        "dependencies": [],
        "strict": strict if isinstance(strict, bool) else None,
        "extends": "extends" in data,
    }


_MAKE_TARGET = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9_.%/-]*(?:[ \t]+[A-Za-z0-9_][A-Za-z0-9_.%/-]*)*)[ \t]*::?(?!=)")
_JUST_RECIPE = re.compile(r"^@?([A-Za-z_][A-Za-z0-9_-]*)(?:[ \t][^:]*)?:(?!=)")
_JUST_KEYWORDS = {"set", "export", "alias", "import", "mod"}


def parse_makefile(text: str) -> dict:
    """Target names only; recipes are never recorded."""
    targets: list[str] = []
    for raw in text.splitlines():
        if not raw or raw[0] in " \t#.":
            continue
        m = _MAKE_TARGET.match(raw)
        if not m:
            continue
        for name in m.group(1).split():
            if "%" not in name and "/" not in name and name not in targets and len(targets) < 50:
                targets.append(name[:60])
    return {"ecosystem": "make", "dependencies": [], "targets": targets}


def parse_justfile(text: str) -> dict:
    """Recipe names only; recipe bodies are never recorded."""
    targets: list[str] = []
    for raw in text.splitlines():
        if not raw or raw[0] in " \t#[":
            continue
        m = _JUST_RECIPE.match(raw)
        if m and m.group(1) not in _JUST_KEYWORDS and m.group(1) not in targets and len(targets) < 50:
            targets.append(m.group(1)[:60])
    return {"ecosystem": "just", "dependencies": [], "targets": targets}


PARSERS = {
    "package.json": parse_package_json,
    "pyproject.toml": parse_pyproject,
    "requirements.txt": parse_requirements,
    "go.mod": parse_go_mod,
    "Cargo.toml": parse_cargo,
    "Gemfile": parse_gemfile,
    "composer.json": parse_composer,
    "pom.xml": parse_pom,
    "build.gradle": parse_gradle,
    "build.gradle.kts": parse_gradle,
    "csproj": parse_csproj,
    "deno.json": parse_deno_json,
    "pubspec.yaml": parse_pubspec,
    "Dockerfile": parse_dockerfile,
    "compose": parse_compose,
    "github-workflow": parse_workflow,
    "tsconfig.json": parse_tsconfig,
    "Makefile": parse_makefile,
    "justfile": parse_justfile,
}


# --- the walk ---------------------------------------------------------------

def _dir_deny_rule(scope: Scope, rel: str) -> str | None:
    """Deny rules such as 'private/*' cover the directory itself, so it is not entered."""
    folded = fold_path(rel)
    for pattern in scope.deny_paths:
        rule = fold_path(pattern)
        if fnmatch.fnmatchcase(folded + "/", rule) or fnmatch.fnmatchcase(folded, rule):
            return pattern
    return None


class _Denials:
    """Records at most MAX_DENIALS denials for one audit and counts the rest, so a tree
    full of denied or secret-like files cannot grow the report without bound."""

    def __init__(self, store: EvidenceStore):
        self.store = store
        self.recorded = 0
        self.more = 0

    def deny(self, target: str, reason: str) -> None:
        if self.recorded < MAX_DENIALS:
            self.recorded += 1
            self.store.deny(target, reason)
        else:
            self.more += 1

    def finish(self) -> None:
        if self.more:
            self.store.deny("(more)", f"{self.more} more denied path(s) not listed (limit {MAX_DENIALS})")


def _display_name(name: str) -> str:
    """A UTF-8-safe form of a file name. Undecodable bytes (surrogates from os.scandir) become U+FFFD."""
    try:
        return name.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    except UnicodeEncodeError:
        return name.encode("utf-8", "replace").decode("utf-8", "replace")


def _within(path: str, root: Path) -> bool:
    try:
        Path(path).relative_to(root)
    except ValueError:
        return False
    return True


def _symlink_escapes(link_path: str, root: Path) -> bool:
    """Whether a symlink points outside root, decided from os.readlink without pathlib
    resolution, so link loops can neither hang nor raise. A target that leaves root
    lexically is confirmed with os.path.realpath (non-strict: loop-safe), which accepts
    in-root targets reached through an alias of root such as /tmp -> /private/tmp."""
    target = os.readlink(link_path)
    lexical = os.path.normpath(os.path.join(os.path.dirname(link_path), target))
    if _within(lexical, root):
        return False
    return not _within(os.path.realpath(link_path), root)


def _is_ci(rel: str) -> bool:
    folded = rel.casefold()
    return folded in CI_FILES or any(fnmatch.fnmatchcase(folded, g) for g in CI_GLOBS)


def observe_repo(scope: Scope, store: EvidenceStore) -> SiteModel:
    if scope.kind != "local_repo":
        raise AuthorizationError("repository observation needs a local_repo authorization")
    if not (scope.permits("repo_structure") or scope.permits("repo_manifest")):
        raise AuthorizationError("authorization does not include repo_structure or repo_manifest")
    site = SiteModel(kind="local_repo")
    repo = RepoModel()
    site.repo = repo
    extensions: Counter[str] = Counter()
    languages: Counter[str] = Counter()
    skipped: Counter[str] = Counter()
    manifest_paths: list[tuple[str, str, FileRef]] = []
    denials = _Denials(store)
    dirs_seen = 0
    examined = 0
    examine_limit = max(4 * scope.max_files, 1000)  # every entry looked at counts, listed or not
    queue: deque[tuple[str, Path, tuple[str, ...]]] = deque([("", scope.root, ())])

    while queue:
        rel_dir, abs_dir, parts_dir = queue.popleft()
        dirs_seen += 1
        try:
            with os.scandir(abs_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            denials.deny(rel_dir or ".", f"directory could not be listed ({type(exc).__name__})")
            continue
        for entry in entries:
            examined += 1
            if examined > examine_limit:
                repo.truncated = True
                denials.deny(rel_dir or ".", f"examination limit {examine_limit} entries reached; later entries were not examined")
                queue.clear()
                break
            name = _display_name(entry.name)
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if name.casefold() in SKIP_DIRS:
                skipped[name] += 1
                continue
            try:
                if entry.is_symlink():
                    if _symlink_escapes(entry.path, scope.root):
                        repo.escaping_symlinks += 1
                        denials.deny(rel, "symbolic link path resolves outside the authorized root; not followed")
                    else:
                        repo.symlinks_skipped += 1
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except (OSError, RuntimeError, ValueError):
                continue
            if is_dir:
                rule = _dir_deny_rule(scope, rel)
                if rule:
                    denials.deny(rel + "/", f"directory matches deny rule '{rule}'; not entered")
                    continue
                if dirs_seen + len(queue) >= scope.max_files:
                    repo.truncated = True
                    continue
                if not rel_dir:
                    repo.top_level_dirs.append(name)
                if name.casefold() in TEST_DIRS and len(repo.test_dirs) < MAX_LISTED:
                    repo.test_dirs.append(rel)
                queue.append((rel, Path(entry.path), (*parts_dir, entry.name)))
                continue
            if not is_file:
                continue  # sockets, FIFOs, devices: never opened
            decision = scope.check_path(rel)
            if not decision.allowed:
                if decision.reason == OUTSIDE_ALLOWED:
                    repo.outside_allowed += 1
                else:
                    denials.deny(rel, decision.reason)
                continue
            if repo.files >= scope.max_files:
                if not repo.truncated:
                    denials.deny(rel, f"file limit {scope.max_files} reached; this and later files were not listed")
                repo.truncated = True
                queue.clear()
                break
            if is_secret_like(name):
                repo.secret_like_count += 1
                if len(repo.secret_like) < MAX_SECRET_LISTED:
                    repo.secret_like.append(rel)
                denials.deny(rel, "secret-like file name; contents not read")
                continue
            repo.files += 1
            try:
                st = entry.stat(follow_symlinks=False)
                if not st.st_ino:  # Windows DirEntry.stat() leaves st_ino/st_dev at zero
                    st = os.lstat(entry.path)
                size, ident = st.st_size, (st.st_dev, st.st_ino)
            except OSError:
                size, ident = 0, None
            repo.total_bytes += size
            suffix = PurePosixPath(name).suffix.casefold()
            extensions[suffix or "(none)"] += 1
            if suffix in _LANGUAGES:
                languages[_LANGUAGES[suffix]] += 1
            _classify(scope, repo, rel, name, FileRef(scope.root, (*parts_dir, entry.name), ident), size, manifest_paths)

    repo.extensions = dict(sorted(extensions.items(), key=lambda kv: (-kv[1], kv[0]))[:15])
    repo.languages = dict(sorted(languages.items(), key=lambda kv: (-kv[1], kv[0]))[:20])
    repo.skipped_dirs = dict(sorted(skipped.items()))

    if scope.permits("repo_manifest"):
        _observe_manifests(scope, store, repo, manifest_paths, denials)
    denials.finish()
    if scope.permits("repo_structure"):
        repo.structure_evidence = store.add(
            target=".",
            observation_type="repo_structure",
            summary=f"Repository tree: {repo.files} files in {len(repo.top_level_dirs)} top-level directories; "
            f"{len(repo.ci_configs)} CI config(s), {len(repo.license_files)} license file(s), "
            f"{len(repo.lockfiles)} lockfile(s), {repo.secret_like_count} secret-like file(s) not read",
            reference="repo:.",
            data={
                "files": repo.files,
                "total_bytes": repo.total_bytes,
                "extensions_top15": repo.extensions,
                "top_level_dirs": repo.top_level_dirs[:50],
                "test_dirs": repo.test_dirs,
                "ci_configs": repo.ci_configs,
                "license_files": repo.license_files,
                "readmes": repo.readmes,
                "lockfiles": repo.lockfiles,
                "manifests": [m[0] for m in manifest_paths if KIND_ROLE[m[1]] == "dependencies"][:MAX_MANIFESTS],
                "build_and_ci_files": [{"path": m[0], "kind": m[1]} for m in manifest_paths if KIND_ROLE[m[1]] != "dependencies"],
                "languages_by_extension": repo.languages,
                "hygiene": repo.hygiene,
                "secret_like_files": repo.secret_like[:50],
                "secret_like_count": repo.secret_like_count,
                "skipped_dirs": repo.skipped_dirs,
                "symlinks_not_followed": repo.symlinks_skipped + repo.escaping_symlinks,
                "outside_allowed_paths": repo.outside_allowed,
                "truncated": repo.truncated,
                "max_files": scope.max_files,
            },
            source=SOURCE,
            limitations=[
                "Static listing only; no code was executed, built or installed.",
                "Only names, sizes and SHA-256 hashes of notable files were recorded; source contents were not copied.",
                f"Folders named {', '.join(sorted(SKIP_DIRS))} were skipped and symbolic links were not followed.",
                "License ids are a heuristic match on the first 2 KB of each license file.",
                "Hygiene and tooling files were detected by conventional names and locations only.",
            ],
        )
    return site


def _classify(scope: Scope, repo: RepoModel, rel: str, name: str, path: FileRef, size: int, manifests: list) -> None:
    folded = name.casefold()
    depth = rel.count("/")
    kind = _manifest_kind(rel)
    if kind:
        role = KIND_ROLE[kind]
        if sum(1 for m in manifests if KIND_ROLE[m[1]] == role) < MAX_PER_ROLE[role]:
            manifests.append((rel, kind, path))
    parent = PurePosixPath(rel).parent.as_posix().casefold()
    parent = "" if parent == "." else parent
    for key, patterns, dirs in _HYGIENE_RULES:
        if (dirs is None or parent in dirs) and any(fnmatch.fnmatchcase(folded, p) for p in patterns):
            entry = repo.hygiene.setdefault(key, {"count": 0, "paths": []})
            entry["count"] += 1
            if len(entry["paths"]) < MAX_HYGIENE_PATHS:
                entry["paths"].append(rel)
    if folded in LOCKFILE_NAMES:
        repo.lockfiles.append({"path": rel, "ecosystem": LOCKFILE_NAMES[folded], **_meta(path, size)})
    if _is_ci(rel) and len(repo.ci_configs) < MAX_LISTED:
        repo.ci_configs.append({"path": rel, **_meta(path, size)})
    if any(fnmatch.fnmatchcase(folded, p) for p in LICENSE_NAMES) and len(repo.license_files) < MAX_LISTED:
        try:
            spdx = detect_spdx(_read_head(path, LICENSE_HEAD_BYTES))
        except OSError:
            spdx = "unreadable"
        repo.license_files.append({"path": rel, "spdx": spdx, **_meta(path, size)})
    if depth == 0 and any(fnmatch.fnmatchcase(folded, p) for p in README_NAMES):
        repo.readmes.append({"path": rel, "bytes": size})


def _meta(path: FileRef, size: int) -> dict:
    try:
        nbytes, digest = _hash_file(path)
    except OSError:
        return {"bytes": size, "sha256": None}
    return {"bytes": nbytes, "sha256": digest}


_ROLE_LIMITATIONS = {
    "dependencies": "Only dependency names, version specifiers and selected metadata were recorded.",
    "container": "Only base image references, exposed ports and whether a USER is set were recorded; ENV, ARG, RUN and COPY values were not.",
    "compose": "Only service names, image references and build/privileged flags were recorded; environment values, secrets, volumes and commands were not.",
    "ci": "Only action references, permissions blocks and triggers were recorded; run steps and secrets were not.",
    "config": "Only selected compiler options were recorded.",
    "tasks": "Only target or recipe names were recorded; their commands were not read or run.",
}


def _manifest_summary(kind: str, rel: str, data: dict) -> str:
    role = KIND_ROLE[kind]
    if role == "container":
        return f"Dockerfile {rel}: {data['stage_count']} stage(s), {len(data['exposed_ports'])} exposed port(s)"
    if role == "compose":
        return f"Compose file {rel}: {data['service_count']} service(s)"
    if role == "ci":
        return f"Workflow {rel}: {data['action_count']} action reference(s)"
    if role == "config":
        return f"{kind} {rel}: strict={data['strict']}"
    if role == "tasks":
        return f"{kind} {rel}: {len(data['targets'])} target name(s)"
    return f"{kind} manifest {rel}: {len(data['dependencies'])} dependency entries"


def _observe_manifests(scope: Scope, store: EvidenceStore, repo: RepoModel, manifests: list, denials: _Denials | None = None) -> None:
    deny = denials.deny if denials else store.deny
    for rel, kind, ref in manifests:
        try:
            too_big = os.lstat(ref.path).st_size > scope.max_file_bytes
        except OSError:
            continue
        if too_big:
            deny(rel, f"manifest larger than max_file_bytes ({scope.max_file_bytes}); not parsed")
            continue
        try:
            with _open_ref(ref) as fh:
                raw = fh.read(scope.max_file_bytes + 1)
        except ChangedDuringAudit as exc:
            deny(rel, f"manifest changed after it was listed ({exc}); not read")
            continue
        except OSError as exc:
            deny(rel, f"manifest could not be opened ({type(exc).__name__})")
            continue
        if len(raw) > scope.max_file_bytes:
            deny(rel, f"manifest larger than max_file_bytes ({scope.max_file_bytes}); not parsed")
            continue
        role = KIND_ROLE[kind]
        limitations = [_ROLE_LIMITATIONS[role]]
        try:
            data = PARSERS[kind](raw.decode("utf-8", errors="replace"))
            summary = _manifest_summary(kind, rel, data)
        except Exception as exc:  # noqa: BLE001 - any failure (incl. RecursionError on deep nesting) is this manifest's parse error
            data = {"ecosystem": None, "dependencies": [], "parse_error": type(exc).__name__}
            summary = f"{kind} {'manifest ' if role == 'dependencies' else 'file '}{rel} could not be parsed ({type(exc).__name__})"
            limitations.append("The manifest did not parse; its dependencies are unknown." if role == "dependencies" else "The file did not parse; its contents are unknown.")
        data["manifest_kind"] = kind
        data["role"] = role
        data["sha256"] = hashlib.sha256(raw).hexdigest()
        data["bytes"] = len(raw)
        eid = store.add(
            target=rel,
            observation_type="repo_manifest",
            summary=summary,
            reference=f"repo:{rel}",
            data=data,
            source=SOURCE,
            limitations=limitations,
        )
        # Keep the redacted copy the store holds, so analysis never sees unredacted strings.
        repo.manifests.append({"path": rel, "kind": kind, "evidence": eid, "data": store.items[-1].data})
