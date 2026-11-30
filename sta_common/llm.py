"""Shared Gemini client: one `call_llm(prompt) -> str` for every method.

Failures raise LLMCallError. Never turn a failed call into "Safe"/False — the
quota errors in results/legacy/ were silently counted as Safe that way.
"""
import os
import time

from . import config


class LLMCallError(RuntimeError):
    """fatal=True (auth/billing/quota): every later call would fail too, so runners stop."""

    def __init__(self, message, fatal=False):
        super().__init__(message)
        self.fatal = fatal


_client = None
_next_request = 0.0


def _read_dotenv(name):
    """Read NAME=value from the git-ignored REPO_ROOT/.env (no extra dependency)."""
    path = config.REPO_ROOT / ".env"
    if not path.is_file():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        k, sep, v = line.strip().partition("=")
        if sep and k.strip() == name:
            return v.strip().strip("\"'") or None
    return None


def _get_client():
    global _client
    if _client is None:
        from google import genai
        from google.genai import types

        key = os.getenv(config.API_KEY_ENV) or _read_dotenv(config.API_KEY_ENV)
        if not key:
            try:  # Colab Secrets
                from google.colab import userdata
                key = userdata.get(config.API_KEY_ENV)
            except Exception:
                key = None
        if not key:
            raise LLMCallError(f"{config.API_KEY_ENV} is not set (env var or Colab Secrets).")
        _client = genai.Client(api_key=key, http_options=types.HttpOptions(
            timeout=90_000, retry_options=types.HttpRetryOptions(attempts=1)))
    return _client


def _status_code(exc):
    return getattr(exc, "code", None) or getattr(getattr(exc, "response", None), "status_code", None)


def call_llm(prompt: str, *, model: str = None, json_mode: bool = False) -> str:
    """Send one prompt to the shared model with free-tier pacing and retries."""
    global _next_request
    client = _get_client()
    cfg = {"temperature": config.TEMPERATURE}
    if json_mode:
        cfg["response_mime_type"] = "application/json"
    delays = config.RETRY_DELAYS_SECONDS
    for attempt in range(len(delays) + 1):
        wait = _next_request - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _next_request = time.monotonic() + config.REQUEST_INTERVAL_SECONDS
        try:
            response = client.models.generate_content(
                model=model or config.MODEL, contents=prompt, config=cfg)
            text = response.text or ""
            if not text.strip():
                raise LLMCallError("empty response")
            return text
        except LLMCallError:
            raise
        except Exception as exc:
            code = _status_code(exc)
            if code == 429:
                raise LLMCallError("HTTP 429 quota exhausted; stop and resume later.", fatal=True) from exc
            if code in {401, 403}:
                detail = str(getattr(exc, "message", "") or "")[:200]
                raise LLMCallError(f"HTTP {code} permission denied (key/billing): {detail}", fatal=True) from exc
            transient = code in {408, 500, 502, 503, 504} or "timeout" in type(exc).__name__.lower()
            if transient and attempt < len(delays):
                _next_request = max(_next_request, time.monotonic() + delays[attempt])
                continue
            raise LLMCallError(f"HTTP {code}" if code else type(exc).__name__) from exc
    raise LLMCallError("unreachable")
