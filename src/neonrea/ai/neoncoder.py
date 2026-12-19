"""Preset for a local `neoncoder serve` (OpenAI-compatible API, loopback by default).

NeonCoder (MIT, https://github.com/Kadasiddha/neoncoder) is not bundled or imported; this
preset only speaks its documented HTTP contract. Start it yourself, for example
`neoncoder serve -m MODEL.gguf --port 8080`, then pass `--ai neoncoder`.
"""

from __future__ import annotations

from .base import AIQuota
from .openai_compat import OpenAICompatProvider

DEFAULT_BASE_URL = "http://127.0.0.1:8080/v1"


class NeonCoderProvider(OpenAICompatProvider):
    name = "neoncoder"

    def __init__(self, base_url: str | None = None, *, model: str | None = None, api_key_env: str | None = None, quota: AIQuota | None = None):
        # The model name comes from /v1/models when not given.
        super().__init__(base_url or DEFAULT_BASE_URL, model=model, api_key_env=api_key_env, quota=quota)
