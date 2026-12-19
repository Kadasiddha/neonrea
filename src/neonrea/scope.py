"""Authorization record loading and scope validation.

Every observation must pass `Scope.check()` first. Anything outside the
authorization is denied, and the denial is recorded without content.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import posixpath
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path, PurePosixPath
from urllib.parse import quote, unquote, urljoin, urlparse

FIXTURE_OBSERVATIONS = {"dom", "navigation", "resource_metadata"}
REPO_OBSERVATIONS = {"repo_structure", "repo_manifest"}
URL_OBSERVATIONS = FIXTURE_OBSERVATIONS | {"http_response", "browser_render"}
ALLOWED_OBSERVATIONS = URL_OBSERVATIONS
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
REQUIRED_FIELDS = (
    "id",
    "owner",
    "statement",
    "target",
    "granted_at",
    "expires_at",
    "allowed_observations",
)


OUTSIDE_ALLOWED = "path is outside the authorized path rules"


def fold_path(text: str) -> str:
    """Case- and Unicode-normalized form for path rule matching. File systems may store
    names decomposed (NFD) while rules are typed composed (NFC), so both sides are NFC."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", text).casefold())


class AuthorizationError(ValueError):
    """The authorization record is missing, invalid or expired."""


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    path: str | None = None  # canonical path relative to root; the only path that may be opened


@dataclass
class Scope:
    auth_id: str
    owner: str
    statement: str
    kind: str  # "local_fixture" (static site folder) or "local_repo" (source repository audit)
    root: Path
    granted_at: datetime
    expires_at: datetime
    allowed_observations: frozenset[str]
    deny_paths: tuple[str, ...] = field(default_factory=tuple)
    max_pages: int = 50
    allowed_paths: tuple[str, ...] = ("*",)
    max_files: int = 5000  # local_repo: files listed before the walk stops
    max_file_bytes: int = 262_144  # local_repo: largest manifest that is parsed

    def check(self, target: str) -> Decision:
        """Decide whether a target (path relative to root, or URL) may be observed."""
        parsed = urlparse(target)
        if parsed.scheme and len(parsed.scheme) > 1:  # ignore Windows drive letters
            return Decision(False, f"origin '{parsed.scheme}://{parsed.netloc}' is not in the authorized scope")
        if parsed.netloc:  # protocol-relative URL such as //host/path
            return Decision(False, f"origin '//{parsed.netloc}' is not in the authorized scope")
        return self.check_path(parsed.path.lstrip("/"))

    def check_path(self, relative: str) -> Decision:
        """Decide whether a path relative to root may be read. No URL parsing, so file
        names containing ':', '#' or '?' are checked as the literal names they are."""
        rel = PurePosixPath(relative.replace("\\", "/").lstrip("/"))
        if ".." in rel.parts:
            return Decision(False, "path traversal outside the authorized root")
        try:
            resolved = (self.root / rel).resolve()
        except (OSError, RuntimeError):  # symlink loop (RuntimeError before Python 3.13), unreadable link
            return Decision(False, "path could not be resolved (symbolic link loop or unreadable link)")
        try:
            canonical = resolved.relative_to(self.root).as_posix()
        except ValueError:
            return Decision(False, "path resolves outside the authorized root")
        # Match deny rules against both the requested and the resolved (symlink-free)
        # path, case-folded and NFC-normalized, because file systems may be case-insensitive
        # and may store names in a different Unicode normalization form.
        candidates = {fold_path(rel.as_posix()), fold_path(canonical)}
        for pattern in self.deny_paths:
            if any(fnmatch.fnmatchcase(c, fold_path(pattern)) for c in candidates):
                return Decision(False, f"path matches deny rule '{pattern}'")
        if not any(fnmatch.fnmatchcase(fold_path(canonical), fold_path(p)) for p in self.allowed_paths):
            return Decision(False, OUTSIDE_ALLOWED)
        return Decision(True, "within authorized scope", canonical)

    def permits(self, observation_type: str) -> bool:
        return observation_type in self.allowed_observations

    def summary(self) -> dict:
        return {
            "authorization_id": self.auth_id,
            "owner": self.owner,
            "statement": self.statement,
            "target_kind": self.kind,
            "root": self.root.name,
            "granted_at": self.granted_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "allowed_observations": sorted(self.allowed_observations),
            "deny_paths": list(self.deny_paths),
            **(
                {
                    "allowed_paths": list(self.allowed_paths),
                    "max_files": self.max_files,
                    "max_file_bytes": self.max_file_bytes,
                }
                if self.kind == "local_repo"
                else {"max_pages": self.max_pages}
            ),
        }


def _parse_time(value: str, name: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise AuthorizationError(f"'{name}' is not an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise AuthorizationError(f"'{name}' must include a timezone")
    return parsed



def origin_string(scheme: str, host: str, port: int | None) -> str:
    """scheme://host[:port] with IPv6 hosts bracketed and default ports omitted."""
    default = 443 if scheme == "https" else 80
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}" + (f":{port}" if port and port != default else "")


HASH_ROUTE = re.compile(r"^#/[A-Za-z0-9/_\-.]{0,100}$")


def is_loopback(host: str) -> bool:
    host = (host or "").lower().strip("[]")
    if host in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass
class UrlScope:
    """Authorization for one HTTP(S) origin, limited by path rules and request budgets."""

    auth_id: str
    owner: str
    statement: str
    kind: str  # "public_url" or "local_app"
    origin: str  # scheme://host[:port], lower-case, no trailing slash
    entry: str
    granted_at: datetime
    expires_at: datetime
    allowed_observations: frozenset[str]
    allowed_paths: tuple[str, ...] = ("/*",)
    deny_paths: tuple[str, ...] = field(default_factory=tuple)
    max_pages: int = 1
    max_requests: int = 2
    max_redirects: int = 3
    timeout_s: float = 10.0
    max_bytes: int = 2_000_000
    min_interval_s: float = 1.0
    respect_robots: bool = True
    browser_max_requests: int = 50
    browser_max_resources: int = 300  # browser resource inventory entries listed before a summary entry
    seed_routes: tuple[str, ...] = field(default_factory=tuple)  # owner-listed hash routes for browser observation

    def check(self, target: str, base: str | None = None) -> Decision:
        """Decide whether a URL may be requested. Decision.path is the canonical URL
        (origin + normalized path, no query or fragment)."""
        try:
            absolute = urljoin(base or self.origin + "/", target.strip())
            parsed = urlparse(absolute)
            port = parsed.port
        except ValueError:
            return Decision(False, "invalid URL")
        if parsed.username is not None or parsed.password is not None:
            return Decision(False, "URLs with embedded credentials are refused")
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            return Decision(False, f"scheme '{scheme or 'none'}' is not allowed")
        host = (parsed.hostname or "").lower()
        origin = origin_string(scheme, host, port)
        if origin != self.origin:
            return Decision(False, f"destination origin {origin} is not authorized")
        raw_path = unquote(parsed.path or "/")
        if "\\" in raw_path or "\x00" in raw_path:
            return Decision(False, "path contains backslash or NUL")
        if ";" in raw_path:
            return Decision(False, "path parameters (';') are refused")
        if ".." in raw_path.split("/"):
            return Decision(False, "path traversal is refused")
        raw_path = re.sub(r"/{2,}", "/", raw_path)  # '//admin' must not dodge '/admin/*'
        norm = posixpath.normpath(raw_path)
        if raw_path.endswith("/") and norm != "/":
            norm += "/"
        if not any(fnmatch.fnmatchcase(norm, pat) for pat in self.allowed_paths):
            return Decision(False, "path is outside the authorized path rules")
        for pattern in self.deny_paths:
            if fnmatch.fnmatchcase(norm.casefold(), pattern.casefold()):
                return Decision(False, f"path matches deny rule '{pattern}'")
        return Decision(True, "within authorized scope", origin + quote(norm, safe="/:@!$&'()*+,;=-._~"))

    def permits(self, observation_type: str) -> bool:
        return observation_type in self.allowed_observations

    def summary(self) -> dict:
        return {
            "authorization_id": self.auth_id,
            "owner": self.owner,
            "statement": self.statement,
            "target_kind": self.kind,
            "root": self.origin,
            "origin": self.origin,
            "entry": self.entry,
            "granted_at": self.granted_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "allowed_observations": sorted(self.allowed_observations),
            "allowed_paths": list(self.allowed_paths),
            "deny_paths": list(self.deny_paths),
            "max_pages": self.max_pages,
            "max_requests": self.max_requests,
            "max_redirects": self.max_redirects,
            "timeout_s": self.timeout_s,
            "max_bytes": self.max_bytes,
            "min_interval_s": self.min_interval_s,
            "respect_robots": self.respect_robots,
            "browser_max_requests": self.browser_max_requests,
            "browser_max_resources": self.browser_max_resources,
            "seed_routes": list(self.seed_routes),
        }


def _number(target: dict, key: str, default, low, high):
    value = target.get(key, default)
    try:
        value = type(default)(value)
    except (TypeError, ValueError) as exc:
        raise AuthorizationError(f"'{key}' must be a number") from exc
    if not low <= value <= high:
        raise AuthorizationError(f"'{key}' must be between {low} and {high}")
    return value


def _load_url_scope(data: dict, common: dict) -> UrlScope:
    target = data["target"]
    kind = target["kind"]
    try:
        parsed = urlparse(str(target.get("origin", "")))
        port = parsed.port
    except ValueError as exc:
        raise AuthorizationError("target origin is not a valid URL") from exc
    scheme, host = parsed.scheme.lower(), (parsed.hostname or "").lower()
    if scheme not in {"http", "https"} or not host:
        raise AuthorizationError("target origin must be an http(s) URL with a host")
    if parsed.username or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise AuthorizationError("target origin must be scheme://host[:port] only")
    loopback = is_loopback(host)
    if scheme == "http" and not loopback:
        raise AuthorizationError("plain http is allowed only for loopback hosts; use https")
    if kind == "local_app" and not loopback:
        raise AuthorizationError("'local_app' targets must be on a loopback host")
    origin = origin_string(scheme, host, port)
    respect_robots = bool(target.get("respect_robots", True))
    if not respect_robots and not loopback:
        raise AuthorizationError("robots.txt can be ignored only for loopback targets you own")

    scope = UrlScope(
        **common,
        kind=kind,
        origin=origin,
        entry="",
        allowed_paths=tuple(target.get("allowed_paths", ["/*"])),
        deny_paths=tuple(target.get("deny_paths", [])),
        max_pages=_number(target, "max_pages", 1, 1, 200),
        max_requests=_number(target, "max_requests", 2, 1, 500),
        max_redirects=_number(target, "max_redirects", 3, 0, 5),
        timeout_s=_number(target, "timeout_s", 10.0, 1.0, 60.0),
        max_bytes=_number(target, "max_bytes", 2_000_000, 1_024, 20_000_000),
        min_interval_s=_number(target, "min_interval_s", 1.0, 0.0 if loopback else 0.5, 60.0),
        respect_robots=respect_robots,
        browser_max_requests=_number(target, "browser_max_requests", 50, 1, 1000),
        browser_max_resources=_number(target, "browser_max_resources", 300, 1, 5000),
    )
    seeds = target.get("seed_routes", [])
    if not isinstance(seeds, list) or len(seeds) > 50 or not all(isinstance(r, str) and HASH_ROUTE.match(r) for r in seeds):
        raise AuthorizationError("seed_routes must be a list of at most 50 hash routes like '#/settings'")
    scope.seed_routes = tuple(seeds)
    entry = scope.check(str(target.get("entry", "/")))
    if not entry.allowed:
        raise AuthorizationError(f"entry URL is not within the authorization: {entry.reason}")
    scope.entry = entry.path
    return scope


def load_authorization(path: Path, now: datetime) -> Scope | UrlScope:
    """Load and validate an authorization record. Relative fixture roots resolve from the record's folder."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AuthorizationError(f"cannot read authorization record: {exc}") from exc
    if not isinstance(data, dict):
        raise AuthorizationError("authorization record must be a JSON object")
    missing = [k for k in REQUIRED_FIELDS if not data.get(k)]
    if missing:
        raise AuthorizationError(f"authorization record missing: {', '.join(missing)}")

    target = data["target"]
    kind = target.get("kind") if isinstance(target, dict) else None
    if kind not in {"local_fixture", "local_repo", "public_url", "local_app"}:
        raise AuthorizationError(f"target kind '{kind}' is not supported")

    granted = _parse_time(data["granted_at"], "granted_at")
    expires = _parse_time(data["expires_at"], "expires_at")
    if not granted <= now < expires:
        raise AuthorizationError("authorization is not valid at the observation time")

    observations = set(data["allowed_observations"])
    supported = {"local_fixture": FIXTURE_OBSERVATIONS, "local_repo": REPO_OBSERVATIONS}.get(kind, URL_OBSERVATIONS)
    unknown = observations - supported
    if unknown:
        raise AuthorizationError(f"unsupported observation types for {kind}: {', '.join(sorted(unknown))}")

    common = dict(
        auth_id=str(data["id"]),
        owner=str(data["owner"]),
        statement=str(data["statement"]),
        granted_at=granted,
        expires_at=expires,
        allowed_observations=frozenset(observations),
    )
    if kind not in {"local_fixture", "local_repo"}:
        return _load_url_scope(data, common)

    root = (Path(path).parent / target.get("root", "")).resolve()
    if not root.is_dir():
        raise AuthorizationError(f"fixture root does not exist: {root.name}")
    if kind == "local_repo":
        return _load_repo_scope(target, common, root)
    return Scope(
        **common,
        kind=kind,
        root=root,
        deny_paths=tuple(target.get("deny_paths", [])),
        max_pages=int(target.get("max_pages", 50)),
    )


def _load_repo_scope(target: dict, common: dict, root: Path) -> Scope:
    """A source repository on local disk that the owner audits read-only."""
    if root.parent == root or root == Path.home().resolve():
        raise AuthorizationError("repository root must be a project folder, not a filesystem or home root")
    patterns = {}
    for key, default in (("allowed_paths", ["*"]), ("deny_paths", [])):
        value = target.get(key, default)
        if not isinstance(value, list) or len(value) > 200 or not all(isinstance(p, str) and p for p in value):
            raise AuthorizationError(f"'{key}' must be a list of at most 200 non-empty glob patterns")
        patterns[key] = tuple(value)
    return Scope(
        **common,
        kind="local_repo",
        root=root,
        allowed_paths=patterns["allowed_paths"],
        deny_paths=patterns["deny_paths"],
        max_pages=0,
        max_files=_number(target, "max_files", 5000, 1, 100_000),
        max_file_bytes=_number(target, "max_file_bytes", 262_144, 1_024, 5_000_000),
    )
