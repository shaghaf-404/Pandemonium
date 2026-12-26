"""Optional LLM client for an OpenAI-compatible chat completions endpoint.

Configure with environment variables, or the same names in ``grc/.env``:

    GRC_LLM_PROVIDER        ollama (its local endpoint is filled in), openai-compatible, or none
    GRC_LLM_BASE_URL        endpoint; needed only when it is not http://127.0.0.1:11434/v1
    GRC_LLM_MODEL           primary model, e.g. qwen2.5:3b
    GRC_LLM_FALLBACK_MODEL  optional second model tried once if the primary fails or times out
    GRC_LLM_API_KEY         optional bearer key (never stored or logged)
    GRC_LLM_ALLOW_REMOTE=1  required before any non-local endpoint is used
    GRC_LLM_TIMEOUT_SEC     time for one request, including the wait for a busy local model (default 120)
    GRC_LLM_MAX_OUTPUT_TOKENS  longest answer the model may write (default 1024); some features ask for less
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
import threading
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
        value = float(os.environ.get("GRC_LLM_MONTHLY_COST_LIMIT", "0") or 0)
        return value if 0 <= value < float("inf") else 0.0
    except ValueError:
        return 0.0


def infra_cost_per_hour():
    try:
        value = float(os.environ.get("GRC_LLM_INFRA_COST_PER_HOUR", "0") or 0)
        return value if 0 <= value < float("inf") else 0.0
    except ValueError:
        return 0.0


def retries():
    """Extra attempts for the primary model before the fallback is used (bounded retry queue)."""
    try:
        return min(3, max(0, int(os.environ.get("GRC_LLM_RETRIES", "1") or 1)))
    except ValueError:
        return 1


def ignored_limits():
    """Budget settings that cannot be read. They would otherwise switch a limit off without anyone noticing."""
    problems = []
    for name, kind in (("GRC_LLM_MONTHLY_TOKEN_BUDGET", int), ("GRC_LLM_MONTHLY_COST_LIMIT", float),
                       ("GRC_LLM_INFRA_COST_PER_HOUR", float)):
        value = os.environ.get(name, "").strip()
        try:
            valid = not value or 0 <= kind(value) < float("inf")
        except ValueError:
            valid = False
        if not valid:
            problems.append(f"{name} is not a valid number and is ignored")
    return problems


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
    # A cost limit only stops what has a price. Say so instead of showing a limit that can never be reached.
    unknown = [text for text, present in (
        ("local inference has no hourly rate (GRC_LLM_INFRA_COST_PER_HOUR)", local_hours and rate is None),
        ("external calls have no configured price", unpriced)) if present] if limit else []
    if unknown and warning is None:
        warning = "the cost limit does not cover everything: " + "; ".join(unknown)
    problems = ignored_limits()
    if problems:
        warning = "; ".join([*([warning] if warning else []), *problems])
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
        "cost_limit_not_covering": unknown, "configuration_problems": problems,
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
    value = os.environ.get("GRC_LLM_MONTHLY_TOKEN_BUDGET", "0") or 0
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
        value = float(os.environ.get(name) or default)
        return max(1.0, value) if value < float("inf") else default
    except ValueError:
        return default


def timeout_seconds():
    return _seconds("GRC_LLM_TIMEOUT_SEC", 120.0)


def document_seconds():
    return _seconds("GRC_LLM_DOCUMENT_SEC", 90.0)


def max_output_tokens():
    return int(_seconds("GRC_LLM_MAX_OUTPUT_TOKENS", 1024))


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


def record_outcome(operation, outcome, reason=None, refs=None, meter=None, reused=False):
    """What became of a model reply: supported, abstained, rejected or invalid_output (see GRC_FinOps.md).

    A call that ran is not yet an answer that may be used, so the two are counted apart.
    """
    meter = meter or DEFAULT_METER
    if meter is None or not hasattr(meter, "record_outcome"):
        return
    try:
        meter.record_outcome(operation=operation, outcome=outcome, reason=reason, refs=refs, reused=reused)
    except Exception as exc:  # noqa: BLE001 - see safe_record
        HEALTH["metering_error"] = f"{type(exc).__name__}: {exc}"


def call(base, model, system, user, timeout, schema=None, max_tokens=None):
    """One request. Returns the text, the usage block and whether the output limit cut the reply."""
    body = {
        "model": model,
        "temperature": 0,
        "max_tokens": min(max_tokens or max_output_tokens(), max_output_tokens()),
        # Ollama writes only what the schema allows. Other servers may not know schemas, so they get plain JSON mode.
        "response_format": {"type": "json_schema", "json_schema": {"name": "reply", "schema": schema}}
        if schema and provider(base) == "ollama" else {"type": "json_object"},
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
    }
    headers = {"Content-Type": "application/json"}
    if os.environ.get("GRC_LLM_API_KEY"):
        headers["Authorization"] = "Bearer " + os.environ["GRC_LLM_API_KEY"]
    request = urllib.request.Request(base + "/chat/completions", data=json.dumps(body).encode(), headers=headers)
    with opener(base).open(request, timeout=timeout) as response:
        reply = json.loads(response.read())
    choice = reply["choices"][0]
    return choice["message"]["content"], reply.get("usage") or {}, choice.get("finish_reason") == "length"


def worth_retrying(exc):
    """A dropped connection or a server error may pass. A timeout or a refused request would only repeat itself."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code >= 500 or exc.code == 429
    return not is_timeout(exc) and isinstance(exc, (urllib.error.URLError, OSError))


def is_timeout(exc):
    return isinstance(exc, TimeoutError) or "timed out" in str(exc).casefold()


# A small local model answers one request at a time. Requests wait here instead of competing for memory and
# processor time; whoever waits for an answer that has just been written finds it in the cache.
LOCAL_TURN = threading.Lock()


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


def complete_json(system, user, timeout=None, meter=None, operation="unspecified", refs=None, schema=None, max_tokens=None):
    """Ask the model for a JSON object, within the budget and one overall deadline.

    ``timeout`` is a hard limit for the whole call: retries and the fallback model share it. Without it, each model
    gets GRC_LLM_TIMEOUT_SEC. ``schema`` narrows what the model can write where the server supports that.
    """
    system += ENGLISH_RULE
    base, model = settings()
    if not (base and model):
        raise LLMError("LLM is not configured")
    if not is_local(base) and os.environ.get("GRC_LLM_ALLOW_REMOTE") != "1":
        raise LLMError("Remote LLM endpoints need GRC_LLM_ALLOW_REMOTE=1 (synthetic data only)")
    meter = meter or DEFAULT_METER
    models = [model] + [m for m in [os.environ.get("GRC_LLM_FALLBACK_MODEL")] if m and m != model]
    per_request = min(timeout or timeout_seconds(), timeout_seconds())
    deadline = time.monotonic() + (timeout or per_request * len(models))
    ask = Request(base, models, system, user, per_request, deadline, meter, operation, refs, schema, max_tokens)
    if not is_local(base):
        return ask.run()
    reused = ask.cached()
    if reused is not None:
        return reused
    if not LOCAL_TURN.acquire(timeout=per_request):
        ask.failed(model, "busy", "the local model was still answering another request", 0, last=True)
        raise LLMError("LLM call failed: the local model is busy")
    try:
        return ask.run()
    finally:
        LOCAL_TURN.release()


class Request:
    """One question to the model: cache, budget, attempts, and one usage row for each model that was tried."""

    def __init__(self, base, models, system, user, per_request, deadline, meter, operation, refs, schema, max_tokens):
        self.base, self.models, self.system, self.user = base, models, system, user
        self.per_request, self.deadline, self.meter = per_request, deadline, meter
        self.operation, self.refs, self.schema, self.max_tokens = operation, refs, schema, max_tokens
        self.key = cache_key(base, models, system, user) if os.environ.get("GRC_LLM_CACHE") != "0" else None

    def record(self, model, status, latency=0, input_tokens=0, output_tokens=0, source="none", cost=None, cost_kind=None):
        safe_record(self.meter, operation=self.operation, model=model, refs=self.refs, input_tokens=input_tokens,
                    output_tokens=output_tokens, token_source=source, latency_ms=latency, status=status, cost=cost,
                    cost_kind=cost_kind, local=is_local(self.base))

    def failed(self, model, kind, detail, latency, last):
        """Tokens of an unfinished call are unknown and stay 0; its time is real and counts as inference time."""
        error = f"{model}: {kind}: {detail}"
        HEALTH.update(last_error=error, last_error_at=now(), consecutive_failures=HEALTH["consecutive_failures"] + 1)
        self.record(model, kind, latency)
        safe_record_degradation(self.meter, self.operation, self.models[0], next(iter(self.models[1:]), None), error[:300],
                                "deterministic_rules" if last else "fallback_model", self.refs)
        return error

    def cached(self):
        if self.key not in CACHE:
            return None
        content, run = CACHE[self.key]
        self.record(run["model"], "cached")
        value = Reply(json.loads(content))
        value.run = {**run, "cached": True}
        return value

    def run(self):
        reused = self.cached()
        if reused is not None:
            return reused
        snapshot = budget_snapshot(self.meter)
        if not snapshot["allowed"]:
            self.record(self.models[0], "blocked_budget")
            raise LLMError(snapshot["message"])
        last_error = None
        for current in self.models:
            last = current == self.models[-1]
            if last_error and self.deadline - time.monotonic() < 1:
                break
            started = time.monotonic()
            attempts, failure, content, usage, cut = 0, None, None, {}, False
            for _ in range(1 + retries() if current == self.models[0] else 1):
                attempts += 1
                left = max(1.0, min(self.per_request, self.deadline - time.monotonic()))
                try:
                    content, usage, cut = call(self.base, current, self.system, self.user, left, self.schema, self.max_tokens)
                    failure = None
                    break
                except (urllib.error.URLError, TimeoutError, OSError, KeyError, IndexError, TypeError, ValueError) as exc:
                    failure = exc
                    if not worth_retrying(exc) or self.deadline - time.monotonic() < 1:
                        break
            latency = round(1000 * (time.monotonic() - started))
            if failure is not None:
                last_error = self.failed(current, "timeout" if is_timeout(failure) else "error", failure, latency, last)
                continue
            if attempts > 1:
                safe_record_degradation(self.meter, self.operation, self.models[0], next(iter(self.models[1:]), None),
                                        f"{current}: retry succeeded after {attempts} attempts", "recovered_after_retry", self.refs)
            return self.accept(current, content, usage, cut, latency)
        raise LLMError(f"LLM call failed: {last_error}")

    def accept(self, model, content, usage, cut, latency):
        """Meter the finished call once, then check that the reply can be used."""
        if "prompt_tokens" in usage and "completion_tokens" in usage:
            input_tokens, output_tokens, source = usage["prompt_tokens"], usage["completion_tokens"], "measured"
        else:
            input_tokens, output_tokens, source = (len(self.system) + len(self.user)) // 4, len(content) // 4, "estimated"
        cost, cost_kind = estimate_cost(model, input_tokens, output_tokens)
        HEALTH.update(last_ok_at=now(), consecutive_failures=0, last_latency_ms=latency, last_model=model)
        self.record(model, "ok" if model == self.models[0] else "ok_fallback_model", latency, input_tokens, output_tokens,
                    source, cost, cost_kind)
        content = re.sub(r"^```(?:json)?\s*|\s*```$", "", content.strip())
        problem = "LLM reply was cut off at the output limit" if cut else None
        try:
            value = None if cut else json.loads(content)
        except ValueError:
            value, problem = None, "LLM did not return JSON"
        if not problem and not isinstance(value, dict):
            problem = "LLM did not return a JSON object"
        if not problem and non_english(value):
            problem = "LLM reply was not in English"
        if problem:
            record_outcome(self.operation, "invalid_output", problem, self.refs, self.meter)
            raise LLMError(problem)
        value = Reply(value)
        value.run = {"model": model, "generated_at": now(), "latency_ms": latency, "input_tokens": input_tokens,
                     "output_tokens": output_tokens, "cached": False}
        if self.key:
            while CACHE and len(CACHE) >= CACHE_SIZE:
                CACHE.pop(next(iter(CACHE)), None)
            CACHE[self.key] = (content, value.run)
        return value
