"""robots.txt matching per RFC 9309 (standard library only).

* Groups are selected by product token: the group naming our token (case-insensitive)
  wins; otherwise the `*` group. Several groups for the same agent are merged.
* The longest matching rule wins; on a tie, `allow` wins. `*` matches any run of
  characters and a trailing `$` anchors the end. Rules are matched against path+query.
* /robots.txt itself is always allowed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import quote, unquote, urlsplit

MAX_RULES = 5000


def _normalize(path: str) -> str:
    # Compare in a canonical percent-encoding so '%7E' and '~' match alike.
    return quote(unquote(path), safe="/?=&*$:@!,;+-._~")


def _compile(pattern: str) -> re.Pattern[str]:
    anchored = pattern.endswith("$")
    body = _normalize(pattern[:-1] if anchored else pattern)
    regex = "".join(".*" if ch == "*" else re.escape(ch) for ch in body)
    return re.compile(regex + ("$" if anchored else ""))


@dataclass
class RobotsRules:
    rules: list[tuple[bool, str, re.Pattern[str]]] = field(default_factory=list)  # (allow, raw, regex)

    def allows(self, url: str) -> bool:
        parts = urlsplit(url)
        target = _normalize((parts.path or "/") + (f"?{parts.query}" if parts.query else ""))
        if target == "/robots.txt":
            return True
        best_len, best_allow = -1, True
        for allow, raw, regex in self.rules:
            if regex.match(target):
                length = len(raw)
                if length > best_len or (length == best_len and allow):
                    best_len, best_allow = length, allow
        return best_allow


def parse_robots(text: str, product: str) -> RobotsRules:
    product = product.lower()
    groups: list[tuple[set[str], list[tuple[bool, str]]]] = []
    agents: set[str] = set()
    rules: list[tuple[bool, str]] = []
    last_was_agent = False
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = (x.strip() for x in line.split(":", 1))
        key = key.lower()
        if key == "user-agent":
            if not last_was_agent and agents:
                groups.append((agents, rules))
                agents, rules = set(), []
            agents.add(value.lower())
            last_was_agent = True
        elif key in {"allow", "disallow"}:
            last_was_agent = False
            if agents and value and len(rules) < MAX_RULES:
                rules.append((key == "allow", value))
        else:
            last_was_agent = False
    if agents:
        groups.append((agents, rules))

    mine = [r for a, r in groups if any(agent == product for agent in a)]
    chosen = mine or [r for a, r in groups if "*" in a]
    merged = [rule for group in chosen for rule in group]
    return RobotsRules([(allow, raw, _compile(raw)) for allow, raw in merged])
