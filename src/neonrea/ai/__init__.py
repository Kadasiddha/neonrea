"""Optional, local-only AI assistance (off by default; standard library only).

Providers: `neoncoder` and `openai-compatible` (a model server you run on loopback) and
`offline` (deterministic fixture responses for tests). No paid or remote service is ever
contacted: non-loopback base URLs are refused before any connection.
"""

from __future__ import annotations

from .base import AIError, AIQuota, Provider

PROVIDERS = ("neoncoder", "openai-compatible", "offline")


def make_provider(
    kind: str,
    *,
    base_url: str | None = None,
    model: str | None = None,
    key_env: str | None = None,
    fixture: str | None = None,
    quota: AIQuota | None = None,
) -> Provider:
    """Build a provider. Validates configuration only; no connection is made here."""
    quota = quota or AIQuota()
    if kind == "offline":
        if base_url or key_env:
            raise AIError("--ai offline takes --ai-fixture only, not a base URL or key")
        from .offline import OfflineProvider

        provider = OfflineProvider(fixture, quota=quota)
        if model:
            provider._model = model
        return provider
    if fixture:
        raise AIError("--ai-fixture applies to --ai offline only")
    if kind == "neoncoder":
        from .neoncoder import NeonCoderProvider

        return NeonCoderProvider(base_url, model=model, api_key_env=key_env, quota=quota)
    if kind == "openai-compatible":
        if not base_url:
            raise AIError("--ai openai-compatible needs --ai-base-url (a loopback URL such as http://127.0.0.1:8080/v1)")
        from .openai_compat import OpenAICompatProvider

        return OpenAICompatProvider(base_url, model=model, api_key_env=key_env, quota=quota)
    raise AIError(f"unknown AI provider {kind!r}")


__all__ = ["AIError", "AIQuota", "PROVIDERS", "Provider", "make_provider"]
