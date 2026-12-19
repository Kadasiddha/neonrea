"""Provider protocol, quotas and errors for optional local AI synthesis.

AI assistance is off by default. When it is on, every provider is bounded by an AIQuota:
a fixed number of calls, a maximum prompt size, a maximum output size and a timeout.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Protocol, runtime_checkable

# Hard bounds: user-supplied quota values outside these ranges are refused.
BOUNDS = {
    "max_calls": (1, 10),
    "max_input_chars": (2_000, 200_000),
    "max_output_tokens": (16, 8_192),
    "timeout_s": (1.0, 600.0),
}
# Output characters accepted per requested output token (generous; tokens are ~4 chars).
CHARS_PER_TOKEN = 8


class AIError(RuntimeError):
    """The AI step failed or was refused. The normal report is never affected."""


@dataclass(frozen=True)
class AIQuota:
    max_calls: int = 3
    max_input_chars: int = 24_000
    max_output_tokens: int = 800
    timeout_s: float = 60.0

    def __post_init__(self) -> None:
        for name, (low, high) in BOUNDS.items():
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
                raise AIError(f"AI quota {name}={value!r} is outside the allowed range {low}..{high}")
            if name != "timeout_s" and not isinstance(value, int):
                raise AIError(f"AI quota {name} must be an integer")

    @property
    def max_output_chars(self) -> int:
        return self.max_output_tokens * CHARS_PER_TOKEN

    def to_dict(self) -> dict:
        return asdict(self)


Message = dict[str, str]


@runtime_checkable
class Provider(Protocol):
    name: str
    calls_used: int

    @property
    def model(self) -> str: ...

    def complete(self, messages: list[Message], *, max_tokens: int, temperature: float = 0) -> str: ...


class QuotaMixin:
    """Call counting and input-size checks shared by providers."""

    quota: AIQuota
    calls_used: int = 0

    def _charge(self) -> None:
        if self.calls_used >= self.quota.max_calls:
            raise AIError(f"AI call quota exhausted ({self.quota.max_calls} call(s))")
        self.calls_used += 1

    def _check_input(self, messages: list[Message], max_tokens: int) -> None:
        if not isinstance(messages, list) or not all(
            isinstance(m, dict) and isinstance(m.get("role"), str) and isinstance(m.get("content"), str) for m in messages
        ):
            raise AIError("messages must be a list of {role, content} strings")
        size = sum(len(m["content"]) for m in messages)
        if size > self.quota.max_input_chars:
            raise AIError(f"prompt of {size} characters exceeds the AI input quota ({self.quota.max_input_chars})")
        if not 1 <= max_tokens <= self.quota.max_output_tokens:
            raise AIError(f"max_tokens {max_tokens} exceeds the AI output quota ({self.quota.max_output_tokens})")

    def _cap_output(self, text: str) -> str:
        return text[: self.quota.max_output_chars]
