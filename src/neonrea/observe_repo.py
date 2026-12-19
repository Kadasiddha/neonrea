"""Read-only static audit of a source repository on local disk that the owner authorized.

The walk never follows symbolic links, never leaves the authorized root, and skips
vendored or generated folders. Secret-like files (``.env``, keys, keystores,
credential files) are recorded as denials by name only; their contents are never
opened. Other files are listed by count and extension; only a few notable files
(license, CI, lockfiles, README, manifests) are opened, and of those only license
headers (first 2 KB, for SPDX detection) and dependency manifests are parsed. The
evidence stores names, sizes, hashes and dependency specifiers, never file contents.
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
    "other": ("gemfile.lock", "composer.lock"),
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


def _manifest_kind(rel: str) -> str | None:
    folded = PurePosixPath(rel).name.casefold()
    if folded == "package.json":
        return "package.json"
    if folded == "pyproject.toml":
        return "pyproject.toml"
    if folded == "go.mod":
        return "go.mod"
    if folded == "cargo.toml":
        return "Cargo.toml"
    parent = PurePosixPath(rel).parent.name.casefold()
    if fnmatch.fnmatchcase(folded, "requirements*.txt") or (parent == "requirements" and folded.endswith(".txt")):
        return "requirements.txt"
    return None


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
    }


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
    }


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


PARSERS = {
    "package.json": parse_package_json,
    "pyproject.toml": parse_pyproject,
    "requirements.txt": parse_requirements,
    "go.mod": parse_go_mod,
    "Cargo.toml": parse_cargo,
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
            _classify(scope, repo, rel, name, FileRef(scope.root, (*parts_dir, entry.name), ident), size, manifest_paths)

    repo.extensions = dict(sorted(extensions.items(), key=lambda kv: (-kv[1], kv[0]))[:15])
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
                "manifests": [m[0] for m in manifest_paths][:MAX_MANIFESTS],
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
            ],
        )
    return site


def _classify(scope: Scope, repo: RepoModel, rel: str, name: str, path: FileRef, size: int, manifests: list) -> None:
    folded = name.casefold()
    depth = rel.count("/")
    kind = _manifest_kind(rel)
    if kind and len(manifests) < MAX_MANIFESTS:
        manifests.append((rel, kind, path))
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
        limitations = ["Only dependency names, version specifiers and selected metadata were recorded."]
        try:
            data = PARSERS[kind](raw.decode("utf-8", errors="replace"))
            summary = f"{kind} manifest {rel}: {len(data['dependencies'])} dependency entries"
        except Exception as exc:  # noqa: BLE001 - any failure (incl. RecursionError on deep nesting) is this manifest's parse error
            data = {"ecosystem": None, "dependencies": [], "parse_error": type(exc).__name__}
            summary = f"{kind} manifest {rel} could not be parsed ({type(exc).__name__})"
            limitations.append("The manifest did not parse; its dependencies are unknown.")
        data["manifest_kind"] = kind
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
