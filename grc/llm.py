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


def infra_cost_per_hour():
    try:
        return max(0.0, float(os.environ.get("GRC_LLM_INFRA_COST_PER_HOUR", "0") or 0))
    except ValueError:
        return 0.0


def retries():
    """Extra attempts for the primary model before the fallback is used (bounded retry queue)."""
    try:
        return min(3, max(0, int(os.environ.get("GRC_LLM_RETRIES", "1") or 1)))
    except ValueError:
        return 1


def budget_snapshot(meter=None):
    """Budget vs actual for the calendar month, from metered calls.

    Three operator controls act together: the token budget, the cost limit, and
    the infrastructure rate that turns local inference hours into money. Local
    inference is never counted as free when a rate is supplied.
    """
    tokens = api_cost = local_hours = unpriced = 0
    if meter is not None:
        try:
            tokens = meter.month_tokens()
            api_cost = meter.month_external_cost()
            local_hours = meter.month_local_hours()
            unpriced = meter.month_unpriced_calls()
        except Exception:  # noqa: BLE001 - a broken meter must not stop a call
            tokens = api_cost = local_hours = unpriced = 0
    rate = infra_cost_per_hour() or None
    infra = round(rate * local_hours, 6) if rate is not None else None
    estimated = round(api_cost + (infra or 0.0), 6)
    cap, limit = budget(), cost_limit()
    token_exhausted = bool(cap) and tokens >= cap
    cost_exhausted = bool(limit) and estimated >= limit
    blocking = "monthly_token_budget" if token_exhausted else "monthly_cost_limit" if cost_exhausted else None
    warning = None
    if token_exhausted:
        warning = "budget exhausted: LLM calls are blocked"
    elif cap and tokens >= 0.8 * cap:
        warning = "over 80% of the monthly token budget"
    elif cost_exhausted:
        warning = "cost limit exhausted: LLM calls are blocked"
    elif limit and estimated >= 0.8 * limit:
        warning = "over 80% of the monthly cost limit"
    messages = {"monthly_token_budget": f"Monthly token budget of {cap} reached; using deterministic fallback",
                "monthly_cost_limit": f"Monthly spending limit of {limit} reached; using deterministic fallback",
                None: None}
    return {
        "monthly_token_budget": cap or None, "tokens_used_this_month": tokens,
        "tokens_remaining": max(0, cap - tokens) if cap else None,
        "monthly_cost_limit": limit or None, "external_api_estimated_cost": round(api_cost, 6),
        "external_unpriced_calls": unpriced, "local_inference_hours": round(local_hours, 6),
        "infra_cost_per_hour": rate, "infrastructure_estimate": infra,
        "estimated_spend_this_month": estimated,
        "remaining_cost": round(max(0.0, limit - estimated), 6) if limit else None,
        "allowed": blocking is None, "blocking_reason": blocking, "warning": warning, "message": messages[blocking],
    }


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
        return {"mode": "deterministic", "model": None, "status": "not_configured", "health": dict(HEALTH),
                "monthly_token_budget": budget() or None, "monthly_cost_limit": cost_limit() or None,
                "retry_attempts": retries()}
    status = "ok" if HEALTH["consecutive_failures"] == 0 else "degraded" if HEALTH["consecutive_failures"] < 3 else "down"
    if HEALTH["last_ok_at"] is None and HEALTH["last_error_at"] is None:
        status = "configured_untested"
    return {"mode": "llm", "model": model, "fallback_model": os.environ.get("GRC_LLM_FALLBACK_MODEL") or None,
            "endpoint_host": urlsplit(base).hostname, "status": status, "health": dict(HEALTH),
            "timeout_sec": timeout_seconds(), "monthly_token_budget": budget() or None,
            "monthly_cost_limit": cost_limit() or None, "retry_attempts": retries()}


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


def safe_record_degradation(meter, operation, primary_model, fallback_model, reason, outcome, refs=None):
    """Record that a call left the primary path: fallback model, bounded retries, or rules."""
    if meter is None:
        return
    try:
        meter.record_degradation(operation=operation, primary_model=primary_model, fallback_model=fallback_model,
                                 reason=reason, outcome=outcome, refs=refs)
    except Exception as exc:  # noqa: BLE001 - degradation recording must not break the fallback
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
    snapshot = budget_snapshot(meter)
    if not snapshot["allowed"]:
        safe_record(meter, operation=operation, model=model, refs=refs, input_tokens=0, output_tokens=0,
                    token_source="none", latency_ms=0, status="blocked_budget", cost=None, cost_kind=None)
        raise LLMError(snapshot["message"])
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
    fallback_model = next(iter(models[1:]), None)
    for current in models:
        started = time.monotonic()
        attempts_used, failure, kind, content, usage = 0, None, None, None, {}
        for _ in range(1 + retries() if current == model else 1):
            attempts_used += 1
            try:
                content, usage = call(base, current, system, user, timeout)
                failure = None
                break
            except (urllib.error.URLError, TimeoutError, OSError, KeyError, IndexError, TypeError, ValueError) as exc:
                failure = exc
                kind = "timeout" if "timed out" in str(exc).casefold() or isinstance(exc, TimeoutError) else "error"
        latency = round(1000 * (time.monotonic() - started))
        if failure is not None:
            last_error = f"{current}: {kind}: {failure}"
            HEALTH.update(last_error=last_error, last_error_at=now(),
                          consecutive_failures=HEALTH["consecutive_failures"] + 1)
            safe_record(meter, operation=operation, model=current, refs=refs, input_tokens=0, output_tokens=0,
                        token_source="none", latency_ms=latency, status=kind, cost=None, cost_kind=None)
            safe_record_degradation(meter, operation, model, fallback_model, last_error[:300],
                                    "fallback_model" if current != models[-1] else "deterministic_rules", refs)
            continue
        if attempts_used > 1 and current == model:
            safe_record_degradation(meter, operation, model, fallback_model,
                                    f"{current}: retry succeeded after {attempts_used} attempts", "recovered_after_retry", refs)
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
