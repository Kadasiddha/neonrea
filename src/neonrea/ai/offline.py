"""Deterministic offline provider for tests and CI. It never opens a network connection.

Fixture file (JSON):
    {"model": "fixture", "default": "<text>", "responses": {"<prompt sha256>": "<text>"}}
or simply a JSON string, used as the single canned response. The prompt hash is
`prompt_sha256(messages)`; when no entry matches, "default" is returned (or AIError).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .base import AIError, AIQuota, Message, QuotaMixin

MAX_FIXTURE_BYTES = 1_048_576


def prompt_sha256(messages: list[Message]) -> str:
    canonical = json.dumps(messages, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class OfflineProvider(QuotaMixin):
    name = "offline"

    def __init__(self, fixture: str | Path | dict | None = None, *, quota: AIQuota | None = None):
        self.quota = quota or AIQuota()
        self.calls_used = 0
        self.prompts: list[list[Message]] = []  # what was "sent", for tests
        if isinstance(fixture, dict):
            data = fixture
        elif fixture is None:
            raise AIError("--ai offline needs --ai-fixture FILE")
        else:
            path = Path(fixture)
            try:
                if path.stat().st_size > MAX_FIXTURE_BYTES:
                    raise AIError(f"AI fixture {path} is larger than {MAX_FIXTURE_BYTES} bytes")
                data = json.loads(path.read_text(encoding="utf-8"))
            except OSError as exc:
                raise AIError(f"AI fixture could not be read: {exc.strerror or exc}") from None
            except ValueError:
                raise AIError(f"AI fixture {path} is not valid JSON") from None
        if isinstance(data, str):
            data = {"default": data}
        if not isinstance(data, dict):
            raise AIError("AI fixture must be a JSON object or string")
        responses = data.get("responses", {})
        default = data.get("default")
        if not isinstance(responses, dict) or not all(isinstance(v, str) for v in responses.values()):
            raise AIError("AI fixture 'responses' must map prompt hashes to strings")
        if default is not None and not isinstance(default, str):
            raise AIError("AI fixture 'default' must be a string")
        self._responses = responses
        self._default = default
        model = data.get("model", "fixture")
        self._model = model if isinstance(model, str) and model else "fixture"

    @property
    def model(self) -> str:
        return self._model

    def complete(self, messages: list[Message], *, max_tokens: int, temperature: float = 0) -> str:
        self._check_input(messages, max_tokens)
        self._charge()
        self.prompts.append(messages)
        text = self._responses.get(prompt_sha256(messages), self._default)
        if text is None:
            raise AIError("AI fixture has no response for this prompt and no default")
        return self._cap_output(text)
