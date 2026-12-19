"""OpenAI-compatible chat-completions client for a model server on loopback only.

Hard rules:
* base_url must be http(s) on a loopback host (127.0.0.0/8, ::1 or `localhost` resolving
  only to loopback). Anything else is refused before any connection is made.
* No URL userinfo, no proxies (environment proxies are ignored), no redirects followed.
* Bounded: call quota, input size, max_tokens, response size cap and a total deadline.
* The optional API key is read from an environment variable whose *name* the user gives;
  it is sent only as `Authorization: Bearer` and never logged or stored.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import __version__
from .base import AIError, AIQuota, Message, QuotaMixin

MAX_RESPONSE_BYTES = 1_048_576
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_THINK_BLOCK = re.compile(r"<think>.*?</think>", re.S | re.I)


def strip_thinking(text: str) -> str:
    """Remove <think>…</think> blocks; an unclosed <think> drops everything after it."""
    text = _THINK_BLOCK.sub("", text)
    cut = text.lower().find("<think>")
    if cut != -1:
        text = text[:cut]
    return text.strip()


def _is_loopback_ip(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_loopback_url(base_url: str) -> urllib.parse.SplitResult:
    """Return the parsed URL if it is http(s) on loopback; raise AIError otherwise. Opens no socket."""
    if not isinstance(base_url, str) or not base_url or len(base_url) > 2048:
        raise AIError("AI base URL is missing or too long")
    if any(c.isspace() or ord(c) < 0x20 or c == "\\" for c in base_url):
        raise AIError("AI base URL contains whitespace, control characters or backslashes")
    try:
        parts = urllib.parse.urlsplit(base_url)
        port = parts.port  # raises ValueError on a bad port
    except ValueError as exc:
        raise AIError(f"AI base URL is malformed: {exc}") from None
    if parts.scheme not in ("http", "https"):
        raise AIError("AI base URL must use http or https")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise AIError("AI base URL must not contain user information")
    if parts.query or parts.fragment:
        raise AIError("AI base URL must not contain a query or fragment")
    host = (parts.hostname or "").rstrip(".") if parts.hostname else ""
    if not host:
        raise AIError("AI base URL has no host")
    if host == "localhost":
        # Name resolution only (no connection): every address must be loopback.
        try:
            infos = socket.getaddrinfo("localhost", port or 80, proto=socket.IPPROTO_TCP)
        except OSError as exc:
            raise AIError(f"could not resolve localhost: {exc}") from None
        addrs = {info[4][0].split("%", 1)[0] for info in infos}
        if not addrs or not all(_is_loopback_ip(a) for a in addrs):
            raise AIError("localhost does not resolve only to loopback addresses; use 127.0.0.1")
    elif not _is_loopback_ip(host):
        raise AIError(f"AI base URL host {host!r} is not loopback: only a model server you run on this machine is allowed")
    return parts


def read_api_key(env_name: str | None) -> str | None:
    """Read the API key from the named environment variable (never from argv or files)."""
    if env_name is None:
        return None
    if not isinstance(env_name, str) or not _ENV_NAME.fullmatch(env_name):
        raise AIError("--ai-key-env must be an environment variable name, not a key")
    value = os.environ.get(env_name)
    if not value:
        raise AIError(f"environment variable {env_name} is not set or empty")
    if any(ord(c) < 0x21 or ord(c) > 0x7E for c in value) or len(value) > 4096:
        raise AIError(f"environment variable {env_name} does not hold a usable API key")
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


class OpenAICompatProvider(QuotaMixin):
    name = "openai-compatible"

    def __init__(self, base_url: str, *, model: str | None = None, api_key_env: str | None = None, quota: AIQuota | None = None):
        parts = check_loopback_url(base_url)
        self.base_url = base_url.rstrip("/")
        self.host = parts.hostname or ""
        self.quota = quota or AIQuota()
        self.calls_used = 0
        self._model = model
        self.__api_key = read_api_key(api_key_env)  # name-mangled; never serialized

    def __repr__(self) -> str:
        return f"{type(self).__name__}(host={self.host!r}, model={self._model!r})"

    # -- HTTP -------------------------------------------------------------------------
    def _request(self, path: str, body: dict | None) -> dict:
        self._charge()
        url = self.base_url + path
        check_loopback_url(url)
        headers = {"User-Agent": f"NeonREA/{__version__}", "Accept": "application/json", "Accept-Encoding": "identity"}
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.__api_key:
            headers["Authorization"] = f"Bearer {self.__api_key}"
        req = urllib.request.Request(url, data=data, headers=headers, method="POST" if body is not None else "GET")
        deadline = time.monotonic() + self.quota.timeout_s
        try:
            with _opener().open(req, timeout=self.quota.timeout_s) as resp:
                raw = self._read_capped(resp, deadline)
        except urllib.error.HTTPError as exc:
            raise AIError(f"model server answered HTTP {exc.code} for {path}") from None
        except (TimeoutError, socket.timeout):
            raise AIError(f"model server did not answer within {self.quota.timeout_s:g} s") from None
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise AIError(f"model server did not answer within {self.quota.timeout_s:g} s") from None
            raise AIError(f"could not reach the model server at {self.host}: {type(reason).__name__}") from None
        except OSError as exc:
            raise AIError(f"model server connection failed: {type(exc).__name__}") from None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise AIError("model server returned a non-JSON response") from None
        if not isinstance(parsed, dict):
            raise AIError("model server returned an unexpected JSON value")
        return parsed

    def _read_capped(self, resp, deadline: float) -> bytes:
        chunks: list[bytes] = []
        total = 0
        reader = getattr(resp, "read1", resp.read)
        while True:
            if time.monotonic() > deadline:
                raise AIError(f"model server did not answer within {self.quota.timeout_s:g} s")
            chunk = reader(65536)
            if not chunk:
                return b"".join(chunks)
            total += len(chunk)
            if total > MAX_RESPONSE_BYTES:
                raise AIError(f"model server response exceeds {MAX_RESPONSE_BYTES} bytes")
            chunks.append(chunk)

    # -- API --------------------------------------------------------------------------
    @property
    def model(self) -> str:
        if self._model is None:
            models = self._request("/models", None)
            data = models.get("data")
            ids = [m.get("id") for m in data if isinstance(m, dict)] if isinstance(data, list) else []
            ids = [i for i in ids if isinstance(i, str) and i and len(i) <= 200]
            if not ids:
                raise AIError("model server lists no models; pass --ai-model")
            self._model = ids[0]
        return self._model

    def complete(self, messages: list[Message], *, max_tokens: int, temperature: float = 0) -> str:
        self._check_input(messages, max_tokens)
        body = {
            "model": self.model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "stream": False,
            "enable_thinking": False,
            "chat_template_kwargs": {"enable_thinking": False},
        }
        reply = self._request("/chat/completions", body)
        try:
            content = reply["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise AIError("model server response has no choices[0].message.content") from None
        if not isinstance(content, str):
            raise AIError("model server returned non-text content")
        return self._cap_output(strip_thinking(content))
