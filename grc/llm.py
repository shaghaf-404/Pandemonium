"""Optional LLM client for an OpenAI-compatible chat completions endpoint.

Configure with environment variables:

    GRC_LLM_BASE_URL   e.g. http://127.0.0.1:11434/v1 (Ollama) or a hosted API base URL
    GRC_LLM_MODEL      model name, e.g. llama3.1:8b
    GRC_LLM_API_KEY    optional bearer key
    GRC_LLM_ALLOW_REMOTE=1  required before any non-loopback endpoint is used

Without configuration every caller falls back to deterministic logic. Remote
endpoints are refused by default so synthetic-only data rules cannot be broken
by accident (handout CNC 419 section 5).
"""

import json
import os
import re
import urllib.error
import urllib.request
from urllib.parse import urlsplit

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class LLMError(Exception):
    pass


def settings():
    base = os.environ.get("GRC_LLM_BASE_URL", "").rstrip("/")
    model = os.environ.get("GRC_LLM_MODEL", "")
    return base, model


def configured():
    base, model = settings()
    return bool(base and model)


def describe():
    base, model = settings()
    if not (base and model):
        return {"mode": "deterministic", "model": None}
    return {"mode": "llm", "model": model, "endpoint_host": urlsplit(base).hostname}


def complete_json(system, user, timeout=60):
    base, model = settings()
    if not (base and model):
        raise LLMError("LLM is not configured")
    host = urlsplit(base).hostname or ""
    if host not in LOOPBACK and os.environ.get("GRC_LLM_ALLOW_REMOTE") != "1":
        raise LLMError("Remote LLM endpoints need GRC_LLM_ALLOW_REMOTE=1 (synthetic data only)")
    body = {
        "model": model,
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
    }
    headers = {"Content-Type": "application/json"}
    if os.environ.get("GRC_LLM_API_KEY"):
        headers["Authorization"] = "Bearer " + os.environ["GRC_LLM_API_KEY"]
    request = urllib.request.Request(base + "/chat/completions", data=json.dumps(body).encode(), headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            reply = json.loads(response.read())
        content = reply["choices"][0]["message"]["content"]
    except (urllib.error.URLError, TimeoutError, OSError, KeyError, IndexError, TypeError, ValueError) as exc:
        raise LLMError(f"LLM call failed: {exc}") from exc
    content = re.sub(r"^```(?:json)?\s*|\s*```$", "", content.strip())
    try:
        value = json.loads(content)
    except ValueError as exc:
        raise LLMError("LLM did not return JSON") from exc
    if not isinstance(value, dict):
        raise LLMError("LLM did not return a JSON object")
    return value
