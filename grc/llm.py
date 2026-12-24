"""Optional LLM client for an OpenAI-compatible chat completions endpoint.

Configure with environment variables, or the same names in ``grc/.env``:

    GRC_LLM_PROVIDER        ollama (its local endpoint is filled in), openai-compatible, or none
    GRC_LLM_BASE_URL        endpoint; needed only when it is not http://127.0.0.1:11434/v1
    GRC_LLM_MODEL           primary model, e.g. qwen2.5:3b
    GRC_LLM_FALLBACK_MODEL  optional second model tried once if the primary fails or times out
    GRC_LLM_API_KEY         optional bearer key (never stored or logged)
    GRC_LLM_ALLOW_REMOTE=1  required before any non-local endpoint is used
    GRC_LLM_TIMEOUT_SEC     request timeout (default 120)
    GRC_LLM_CACHE=0         turn the answer cache off
    GRC_LLM_DOCUMENT_SEC    total AI time for one uploaded document (default 90); later clauses use rules
    GRC_LLM_MONTHLY_TOKEN_BUDGET  tokens per calendar month (0 or unset = no cap)
    GRC_LLM_MONTHLY_COST_LIMIT    estimated cost per calendar month (0 or unset = no cap)
    GRC_LLM_PRICING         path to a pricing JSON (default grc/config/llm_pricing.json)

Without configuration every caller falls back to deterministic logic. Remote
endpoints are refused by default so synthetic-only data rules cannot be broken
by accident (SRS A-01). The LLM never decides risk scores, BIA results or
approvals (SRS A-03).

FinOps: every call is metered through ``DEFAULT_METER`` (set by the server).
Token counts come from the provider's ``usage`` field when present
(``measured``); otherwise they are estimated as characters / 4 and labelled
``estimated``. Costs exist only where pricing is configured, and are always
labelled estimates computed from that pricing, never billing figures.
"""

import hashlib
import json
import os
import re
import time
import unicodedata
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from common import now

OLLAMA_URL = "http://127.0.0.1:11434/v1"
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
# Names that stay on this machine: loopback, and the Docker alias for the host running the container.
LOCAL_HOSTS = LOOPBACK | {"host.docker.internal"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A model endpoint may not bounce the request (and its key) somewhere else."""

    def redirect_request(self, *args, **kwargs):
        return None


def is_local(base):
    return (urlsplit(base).hostname or "") in LOCAL_HOSTS


def opener(base):
    handlers = [NoRedirect()]
    if is_local(base):
        handlers.append(urllib.request.ProxyHandler({}))     # never send local traffic to a proxy
    return urllib.request.build_opener(*handlers)


def provider(base):
    named = os.environ.get("GRC_LLM_PROVIDER", "").strip().casefold()
    return named or ("ollama" if urlsplit(base).port == 11434 else "openai-compatible")


def cost_limit():
    try:
        return max(0.0, float(os.environ.get("GRC_LLM_MONTHLY_COST_LIMIT", "0") or 0))
    except ValueError:
        return 0.0


def probe(timeout=3.0):
    """Ask the endpoint which models it has. Uses no tokens."""
    base, model = settings()
    if not (base and model):
        return {"reachable": None, "detail": "not configured"}
    if not is_local(base) and os.environ.get("GRC_LLM_ALLOW_REMOTE") != "1":
        return {"reachable": None, "detail": "remote endpoint blocked (GRC_LLM_ALLOW_REMOTE is not 1)"}
    headers = {}
    if os.environ.get("GRC_LLM_API_KEY"):
        headers["Authorization"] = "Bearer " + os.environ["GRC_LLM_API_KEY"]
    try:
        with opener(base).open(urllib.request.Request(base + "/models", headers=headers), timeout=timeout) as response:
            listed = [m.get("id") for m in json.loads(response.read()).get("data", [])]
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, AttributeError) as exc:
        return {"reachable": False, "detail": f"{type(exc).__name__}: {exc}"[:200]}
    return {"reachable": True, "models": listed, "model_installed": model in listed,
            "detail": "model available" if model in listed else f"model {model} is not listed by the endpoint"}
PRICING_FILE = Path(__file__).resolve().parent / "config" / "llm_pricing.json"
DEFAULT_METER = None
HEALTH = {"last_ok_at": None, "last_error": None, "last_error_at": None, "consecutive_failures": 0,
          "last_latency_ms": None, "last_model": None}


class LLMError(Exception):
    pass


def settings():
    """The endpoint and model in use; empty strings when AI is off."""
    named = os.environ.get("GRC_LLM_PROVIDER", "").strip().casefold()
    if named == "none":
        return "", ""
    base = os.environ.get("GRC_LLM_BASE_URL", "").rstrip("/") or (OLLAMA_URL if named == "ollama" else "")
    model = os.environ.get("GRC_LLM_MODEL", "")
    return base, model


def configured():
    base, model = settings()
    return bool(base and model)


def budget():
    value = os.environ.get("GRC_LLM_MONTHLY_TOKEN_BUDGET", "0")
    try:
        return max(0, int(value))
    except ValueError:
        return 0


def pricing():
    path = Path(os.environ.get("GRC_LLM_PRICING", PRICING_FILE))
    try:
        return json.loads(path.read_text(encoding="utf-8")).get("models", {})
    except (OSError, ValueError):
        return {}


def estimate_cost(model, input_tokens, output_tokens):
    price = pricing().get(model)
    if not price or price.get("input_per_1k") is None or price.get("output_per_1k") is None:
        return None, "pricing_not_configured"
    cost = input_tokens / 1000 * price.get("input_per_1k", 0) + output_tokens / 1000 * price.get("output_per_1k", 0)
    return round(cost, 6), f"estimate from configured pricing ({price.get('currency', 'USD')})"


def describe():
    base, model = settings()
    if not (base and model):
        return {"mode": "deterministic", "model": None, "status": "not_configured", "health": dict(HEALTH)}
    status = "ok" if HEALTH["consecutive_failures"] == 0 else "degraded" if HEALTH["consecutive_failures"] < 3 else "down"
    if HEALTH["last_ok_at"] is None and HEALTH["last_error_at"] is None:
        status = "configured_untested"
    return {"mode": "llm", "model": model, "fallback_model": os.environ.get("GRC_LLM_FALLBACK_MODEL") or None,
            "endpoint_host": urlsplit(base).hostname, "status": status, "health": dict(HEALTH),
            "timeout_sec": timeout_seconds(), "monthly_token_budget": budget() or None}


def _seconds(name, default):
    try:
        return max(1.0, float(os.environ.get(name) or default))
    except ValueError:
        return default


def timeout_seconds():
    return _seconds("GRC_LLM_TIMEOUT_SEC", 120.0)


def document_seconds():
    return _seconds("GRC_LLM_DOCUMENT_SEC", 90.0)


def safe_record(meter, **fields):
    """Metering must never break the operation it measures."""
    if meter is None:
        return
    try:
        meter.record(**fields)
    except Exception as exc:  # noqa: BLE001 - storage problems are reported, not raised
        HEALTH["metering_error"] = f"{type(exc).__name__}: {exc}"


def call(base, model, system, user, timeout):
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
    with opener(base).open(request, timeout=timeout) as response:
        reply = json.loads(response.read())
    content = reply["choices"][0]["message"]["content"]
    return content, reply.get("usage") or {}


ENGLISH_RULE = (" Write every explanation, summary and recommendation in clear professional English, even when the "
                "source material is in another language. Quote source text only where an exact quote is requested.")
QUOTED_FIELDS = {"evidence_quote", "evidence", "citations", "control_id", "asset_id"}


def non_english(value, key=None):
    if key in QUOTED_FIELDS:
        return False
    if isinstance(value, dict):
        return any(non_english(v, k) for k, v in value.items())
    if isinstance(value, list):
        return any(non_english(v, key) for v in value)
    return isinstance(value, str) and any(
        c.isalpha() and not unicodedata.name(c, "LATIN").startswith(("LATIN", "GREEK", "MICRO")) for c in value)


class Reply(dict):
    """A model's JSON answer. ``run`` says which model wrote it, when, how long it took and whether it was reused."""

    run = None


# Answers of this server run, keyed by everything the model saw. A changed document, prompt, model or
# endpoint gives a different key, so an old answer is never reused for new input.
CACHE, CACHE_SIZE = {}, 200


def cache_key(base, models, system, user):
    return hashlib.sha256(json.dumps([base, models, system, user]).encode()).hexdigest()


def complete_json(system, user, timeout=None, meter=None, operation="unspecified", refs=None):
    system += ENGLISH_RULE
    base, model = settings()
    if not (base and model):
        raise LLMError("LLM is not configured")
    if not is_local(base) and os.environ.get("GRC_LLM_ALLOW_REMOTE") != "1":
        raise LLMError("Remote LLM endpoints need GRC_LLM_ALLOW_REMOTE=1 (synthetic data only)")
    meter = meter or DEFAULT_METER
    cap = budget()
    try:
        used = meter.month_tokens() if (cap and meter is not None) else 0
        spent = meter.month_cost() if (cost_limit() and meter is not None and not is_local(base)) else 0
    except Exception:  # noqa: BLE001
        used, spent = 0, 0
    if cost_limit() and not is_local(base) and spent >= cost_limit():
        safe_record(meter, operation=operation, model=model, refs=refs, input_tokens=0, output_tokens=0,
                    token_source="none", latency_ms=0, status="blocked_budget", cost=None, cost_kind=None)
        raise LLMError(f"Monthly spending limit of {cost_limit()} reached; using deterministic fallback")
    if cap and used >= cap:
        safe_record(meter, operation=operation, model=model, refs=refs, input_tokens=0, output_tokens=0,
                    token_source="none", latency_ms=0, status="blocked_budget", cost=None, cost_kind=None)
        raise LLMError(f"Monthly token budget of {cap} reached; using deterministic fallback")
    timeout = timeout or timeout_seconds()
    models = [model] + [m for m in [os.environ.get("GRC_LLM_FALLBACK_MODEL")] if m and m != model]
    key = cache_key(base, models, system, user) if os.environ.get("GRC_LLM_CACHE") != "0" else None
    if key in CACHE:
        content, run = CACHE[key]
        safe_record(meter, operation=operation, model=run["model"], refs=refs, input_tokens=0, output_tokens=0,
                    token_source="none", latency_ms=0, status="cached", cost=None, cost_kind=None, local=is_local(base))
        value = Reply(json.loads(content))
        value.run = {**run, "cached": True}
        return value
    last_error = None
    for current in models:
        started = time.monotonic()
        try:
            content, usage = call(base, current, system, user, timeout)
            latency = round(1000 * (time.monotonic() - started))
        except (urllib.error.URLError, TimeoutError, OSError, KeyError, IndexError, TypeError, ValueError) as exc:
            latency = round(1000 * (time.monotonic() - started))
            kind = "timeout" if "timed out" in str(exc).casefold() or isinstance(exc, TimeoutError) else "error"
            last_error = f"{current}: {kind}: {exc}"
            HEALTH.update(last_error=last_error, last_error_at=now(),
                          consecutive_failures=HEALTH["consecutive_failures"] + 1)
            safe_record(meter, operation=operation, model=current, refs=refs, input_tokens=0, output_tokens=0,
                        token_source="none", latency_ms=latency, status=kind, cost=None, cost_kind=None)
            continue
        if "prompt_tokens" in usage and "completion_tokens" in usage:
            input_tokens, output_tokens, source = usage["prompt_tokens"], usage["completion_tokens"], "measured"
        else:
            input_tokens, output_tokens, source = (len(system) + len(user)) // 4, len(content) // 4, "estimated"
        cost, cost_kind = estimate_cost(current, input_tokens, output_tokens)
        HEALTH.update(last_ok_at=now(), consecutive_failures=0, last_latency_ms=latency, last_model=current)
        safe_record(meter, operation=operation, model=current, refs=refs, input_tokens=input_tokens,
                    output_tokens=output_tokens, token_source=source, latency_ms=latency,
                    status="ok" if current == model else "ok_fallback_model", cost=cost, cost_kind=cost_kind,
                    local=is_local(base))
        content = re.sub(r"^```(?:json)?\s*|\s*```$", "", content.strip())
        try:
            value = json.loads(content)
        except ValueError as exc:
            raise LLMError("LLM did not return JSON") from exc
        if not isinstance(value, dict):
            raise LLMError("LLM did not return a JSON object")
        if non_english(value):
            raise LLMError("LLM reply was not in English")
        value = Reply(value)
        value.run = {"model": current, "generated_at": now(), "latency_ms": latency, "input_tokens": input_tokens,
                     "output_tokens": output_tokens, "cached": False}
        if key:
            while len(CACHE) >= CACHE_SIZE:
                CACHE.pop(next(iter(CACHE)), None)
            CACHE[key] = (content, value.run)
        return value
    raise LLMError(f"LLM call failed: {last_error}")
