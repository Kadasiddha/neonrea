"""Redaction of secret-like and personal data before anything is stored."""

from __future__ import annotations

import re
from typing import Any

# Order matters: specific token formats run before generic ones.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("API_KEY", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b")),
    ("API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("BEARER", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{12,}=*")),
    (
        "SECRET_PARAM",
        re.compile(
            r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd|session(?:id)?|sig|signature)"
            r"(\s*[=:]\s*[\"']?)([^\s\"'&;,<>]{4,})"
        ),
    ),
    # scheme://user[:password]@host -> scheme://[REDACTED:URL_CREDENTIALS]@host (before EMAIL, which would eat the host)
    ("URL_CREDENTIALS", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/?#@\"'<>\[\]]+@")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("CARD", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
    ("PHONE", re.compile(r"(?<![\w.])\+?\d{1,3}[ .-]?\(?\d{2,4}\)?[ .-]?\d{3,4}[ .-]?\d{3,4}\b")),
]


def redact_text(text: str) -> tuple[str, list[str]]:
    """Return redacted text and the kinds of data removed."""
    kinds: list[str] = []
    for kind, pattern in _PATTERNS:
        if kind == "SECRET_PARAM":
            new = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED:SECRET]", text)
        elif kind == "URL_CREDENTIALS":
            new = pattern.sub(lambda m: f"{m.group(1)}[REDACTED:URL_CREDENTIALS]@", text)
        else:
            new = pattern.sub(f"[REDACTED:{kind}]", text)
        if new != text:
            kinds.append(kind if kind != "SECRET_PARAM" else "SECRET")
            text = new
    return text, kinds


def redact(value: Any) -> tuple[Any, set[str]]:
    """Recursively redact strings in dicts/lists, including dict keys."""
    found: set[str] = set()
    if isinstance(value, str):
        out, kinds = redact_text(value)
        return out, set(kinds)
    if isinstance(value, dict):
        result = {}
        for k, v in value.items():
            if isinstance(k, str):
                k, key_kinds = redact_text(k)
                found |= set(key_kinds)
            result[k], sub = redact(v)
            found |= sub
        return result, found
    if isinstance(value, (list, tuple)):
        items = []
        for v in value:
            r, sub = redact(v)
            items.append(r)
            found |= sub
        return items, found
    return value, found
