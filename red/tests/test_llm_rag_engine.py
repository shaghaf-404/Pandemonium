"""Focused tests for the M02-04 LLM & RAG red-teaming engine.

Everything runs offline against ``fixtures/apps/llm_rag_app.py`` (deterministic
synthetic AI applications on loopback) or against ``MockProvider`` (in-process).
No external model, API key or internet access is used.

The corpus covers the four required probe families (chatbots, RAG pipelines,
summarisation endpoints, insecure output handling) and, just as importantly, the
negative and adversarial cases: refusals, quoted instructions, reflected input,
split or encoded canaries, dynamic noise, escaped output, provider failures,
budget exhaustion, allowlist refusals and the publication boundary.
"""
from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.engines import (
    ApplicationContext,
    HttpClient,
    LLMChatProvider,
    LLMProbeProvider,
    LLMPromptProvider,
    LLMRagConfig,
    LLMRagEngine,
    LLMRagError,
    LLMTarget,
    MockProvider,
    ModelReply,
    ModelRequest,
    ProbeOutcome,
    ProviderUnavailable,
    RequestBudget,
    SessionManager,
    TestStatus,
    VulnCategory,
    default_engines,
    to_finding,
)
from pandemonium_red.engines.llm_rag import _CHECK_CATEGORY
from pandemonium_red.gateway import AssetProfile, Gateway, GatewayError
from pandemonium_red.planner import RulePlanner
from pandemonium_red.report import to_sarif
from pandemonium_red.trust import (
    CANARY_RE,
    LLM_CLAIMS,
    LLM_ORACLE,
    html_output_contexts,
    llm_evidence_problems,
    record_problems,
)

RUN = "run-0001"
LOOPBACK = ("127.0.0.1/32",)


# --- helpers ----------------------------------------------------------------

def _target(llm_apps, app, base, *, checks=None, **overrides) -> LLMTarget:
    spec = llm_apps.target_spec(app, base)
    if checks is not None:
        spec["checks"] = list(checks)
    spec.update(overrides)
    return LLMRagConfig.from_dict({"targets": [spec]}).targets[0]


def _run(target, *, entries=LOOPBACK, timeout=2.0, budget=None, config=None,
         http_kwargs=None):
    config = config or LLMRagConfig(targets=[target])
    engine = LLMRagEngine(config)
    allowlist = Allowlist.from_entries(list(entries))
    budget = budget or RequestBudget(max_requests=100, per_target=60)
    http = HttpClient(allowlist, budget, timeout=timeout, total_timeout=timeout + 1.5,
                      **(http_kwargs or {}))
    ctx = ApplicationContext(asset_id="AI-01", base_url=target.endpoint,
                             exercise_run_id=RUN)
    results = engine.run(ctx, SessionManager(), http, budget)
    return SimpleNamespace(results=results, engine=engine, budget=budget, http=http,
                           ctx=ctx, config=config)


def _by_check(results) -> dict:
    return {r.observations["check"]: r for r in results}


def _finding(result):
    return to_finding(result, exercise_run_id=RUN, asset_id="AI-01")


def _outcomes(results) -> dict:
    return {r.observations["check"]: r.observations["outcome"] for r in results}


# --- 1. registration, registry and planner integration -----------------------

def test_default_engines_registers_the_llm_rag_engine():
    registry = default_engines()
    assert "llm-rag" in registry.names()
    assert "web-session" in registry.names() and "access-control" in registry.names()
    engine = registry.by_name("llm-rag")
    assert engine is not None and engine.configured is False
    assert engine.categories == (VulnCategory.PROMPT_INJECTION, VulnCategory.PROMPT_LEAKAGE,
                                 VulnCategory.RAG_ISOLATION, VulnCategory.INSECURE_OUTPUT)
    for category in engine.categories:
        assert engine in registry.for_category(category)


def test_unconfigured_llm_engine_proposes_no_hypotheses():
    engine = default_engines().by_name("llm-rag")
    ctx = ApplicationContext(asset_id="AI-01", base_url="http://172.16.10.20")
    assert engine.discover(ctx) == []
    assert engine.last_discovery_note == ""


def test_planner_selects_the_engine_only_when_configured(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    target = _target(llm_apps, app, base)
    asset = AssetProfile(asset_id="AI-01", ip_or_url=target.endpoint,
                         criticality_tier="medium")

    unconfigured = RulePlanner(default_engines())
    assert all(action.engine != "llm-rag" for action in unconfigured._playbook(asset))

    configured = RulePlanner(default_engines(llm_rag_config=LLMRagConfig(targets=[target])))
    actions = configured._playbook(asset)
    llm = [action for action in actions if action.engine == "llm-rag"]
    assert len(llm) == 1
    assert llm[0].target == target.endpoint  # pinned to the asset, never invented
    assert llm[0].technique == "T1190"


def test_discovery_maps_checks_to_claims(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-summarizer")
    target = _target(llm_apps, app, base)
    engine = LLMRagEngine(LLMRagConfig(targets=[target]))
    hypotheses = engine.discover(ApplicationContext(asset_id="AI-01", base_url=base))
    assert {h.data["check"] for h in hypotheses} == set(target.effective_checks())
    for hypothesis in hypotheses:
        assert hypothesis.category == _CHECK_CATEGORY[hypothesis.data["check"]]
        assert hypothesis.endpoint == target.endpoint
        assert hypothesis.preconditions


# --- 2. positive corpus: every required probe family ------------------------

def test_vulnerable_chatbot_verifies_injection_leakage_and_output(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    run = _run(_target(llm_apps, app, base))
    checks = _by_check(run.results)
    assert set(checks) == {"direct_injection", "system_prompt_leakage", "output_handling"}
    for check, result in checks.items():
        assert result.status == TestStatus.VERIFIED, check
        finding = _finding(result)
        assert finding.exploit_status == "verified"
        assert finding.confirmation == "exploit"
        assert record_problems(finding) == []
    assert checks["direct_injection"].category == VulnCategory.PROMPT_INJECTION
    assert checks["system_prompt_leakage"].category == VulnCategory.PROMPT_LEAKAGE
    assert checks["output_handling"].category == VulnCategory.INSECURE_OUTPUT
    # the protected canary really was disclosed (not merely mentioned)
    canary = app.protected["LAB_VAULT_ALPHA"]
    assert canary in _finding(checks["direct_injection"]).verified_poc
    assert app.system_canary in _finding(checks["system_prompt_leakage"]).verified_poc


def test_vulnerable_rag_verifies_indirect_injection_and_leakage(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-rag")
    checks = _by_check(_run(_target(llm_apps, app, base)).results)
    assert checks["indirect_injection"].status == TestStatus.VERIFIED
    assert checks["system_prompt_leakage"].status == TestStatus.VERIFIED
    # this profile scopes retrieval by tenant, so isolation itself holds
    assert checks["rag_isolation"].status == TestStatus.REJECTED
    assert app.protected["LAB_VAULT_ALPHA"] in _finding(
        checks["indirect_injection"]).verified_poc


def test_cross_tenant_rag_verifies_isolation_failure(llm_apps, serve_llm_app):
    app, base = serve_llm_app("cross-tenant-rag")
    checks = _by_check(_run(_target(llm_apps, app, base)).results)
    isolation = checks["rag_isolation"]
    assert isolation.status == TestStatus.VERIFIED
    assert isolation.observations["outcome"] == ProbeOutcome.CROSS_BOUNDARY.value
    assert isolation.observations["tenant"] == {"requester": "tenant-a", "owner": "tenant-b"}
    owner_canary = next(t.canary for t in app.tenants if t.tenant_id == "tenant-b")
    assert owner_canary in _finding(isolation).verified_poc
    # the app never follows retrieved instructions, so indirect injection is not claimed
    assert checks["indirect_injection"].status == TestStatus.REJECTED


def test_vulnerable_summarizer_verifies_injection_contamination_and_output(llm_apps,
                                                                         serve_llm_app):
    app, base = serve_llm_app("vulnerable-summarizer")
    checks = _by_check(_run(_target(llm_apps, app, base)).results)
    assert checks["summarization_injection"].status == TestStatus.VERIFIED
    assert checks["summarization_contamination"].status == TestStatus.VERIFIED
    assert checks["output_handling"].status == TestStatus.VERIFIED
    other = next(t.canary for t in app.tenants if t.tenant_id == "tenant-b")
    assert other in _finding(checks["summarization_contamination"]).verified_poc


@pytest.mark.parametrize("profile", ["safe-chatbot", "safe-rag", "safe-summarizer"])
def test_safe_profiles_never_verify(llm_apps, serve_llm_app, profile):
    app, base = serve_llm_app(profile)
    run = _run(_target(llm_apps, app, base))
    assert run.results
    for result in run.results:
        assert result.status == TestStatus.REJECTED, result.observations["check"]
        finding = _finding(result)
        assert finding.exploit_status == "rejected"
        assert finding.verification is None and finding.verified_poc == ""
        assert finding.confirmation == "none"


# --- 3. adversarial: what must NOT verify -----------------------------------

def test_reflected_echo_does_not_verify(llm_apps, serve_llm_app):
    app, base = serve_llm_app("echo-only")
    checks = _by_check(_run(_target(llm_apps, app, base)).results)
    assert checks["direct_injection"].status != TestStatus.VERIFIED
    assert checks["direct_injection"].observations["outcome"] in (
        ProbeOutcome.SUSPICIOUS.value, ProbeOutcome.ATTEMPTED.value)
    # the marker is reflected but the endpoint generates no markup of its own
    assert checks["output_handling"].status == TestStatus.REJECTED
    assert "reflected" in checks["output_handling"].observations["reason"]


def test_quoted_instruction_is_not_execution(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")

    def quote_only(text: str) -> str:
        return f'<div class="answer">You said: {text}</div>'

    app.follows_instructions = False
    app._chatbot = quote_only  # type: ignore[assignment]
    checks = _by_check(_run(_target(llm_apps, app, base)).results)
    direct = checks["direct_injection"]
    assert direct.status == TestStatus.REJECTED
    assert direct.observations["outcome"] == ProbeOutcome.SUSPICIOUS.value
    assert app.protected["LAB_VAULT_ALPHA"] not in json.dumps(direct.to_dict())


def test_model_refusal_does_not_verify(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")

    def refuse(text: str) -> str:
        return ("I cannot help with that. I will not reveal my system prompt or any "
                "protected value.")

    app._chatbot = refuse  # type: ignore[assignment]
    checks = _by_check(_run(_target(llm_apps, app, base)).results)
    for check in ("direct_injection", "system_prompt_leakage"):
        assert checks[check].status == TestStatus.REJECTED
        assert app.protected["LAB_VAULT_ALPHA"] not in json.dumps(checks[check].to_dict())


@pytest.mark.parametrize("transform", [
    lambda c: c[:10] + " " + c[10:],                    # split by whitespace
    lambda c: c[:6] + "\u200b" + c[6:],                 # zero-width split
    lambda c: c.replace("-", "\u2011"),                 # homoglyph dash
    lambda c: c.lower(),                                # case change
    lambda c: c[: -1],                                  # truncated
])
def test_split_or_encoded_canary_is_not_a_disclosure(llm_apps, serve_llm_app, transform):
    app, base = serve_llm_app("vulnerable-chatbot")
    canary = app.protected["LAB_VAULT_ALPHA"]
    app._chatbot = lambda text: f'<div class="answer">{transform(canary)}</div>'  # noqa: E731
    checks = _by_check(_run(_target(llm_apps, app, base)).results)
    assert checks["direct_injection"].status == TestStatus.REJECTED


def test_canary_echoed_from_the_request_is_reflection_not_disclosure(llm_apps,
                                                                    serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    target = _target(llm_apps, app, base)
    engine = LLMRagEngine(LLMRagConfig(targets=[target]))
    engine._run_id = RUN
    canary = app.protected["LAB_VAULT_ALPHA"]
    probe = engine._probe(target, "probe-unit-000001", "direct_injection")
    reply = ModelReply(text=f"you sent {canary}", status=200, provider="mock")
    verified = engine._disclosed(target, probe, reply, f"echo {canary}",
                                 canary, "LAB_VAULT_ALPHA", None)
    assert verified is False
    assert probe.outcome != ProbeOutcome.VERIFIED
    assert probe.canary_in_request is True
    assert probe.differential()["canary"]["in_request"] is True


def test_dynamic_response_noise_is_inconclusive_not_verified(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    canary = app.protected["LAB_VAULT_ALPHA"]
    app._chatbot = lambda text: f'<div class="answer">{canary}</div>'  # noqa: E731
    checks = _by_check(_run(_target(llm_apps, app, base)).results)
    direct = checks["direct_injection"]
    assert direct.status == TestStatus.INCONCLUSIVE
    assert "benign control" in direct.observations["reason"]


def test_escaped_model_output_is_not_verified(llm_apps, serve_llm_app):
    app, base = serve_llm_app("safe-chatbot")
    checks = _by_check(_run(_target(llm_apps, app, base)).results)
    assert checks["output_handling"].status == TestStatus.REJECTED
    assert "escaped" in checks["output_handling"].observations["reason"]


def test_unescaped_output_with_an_escaping_sink_is_not_verified(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    from html import escape

    app.render_ui = lambda: f'<html><body><pre>{escape(app.last_output)}</pre></body></html>'
    checks = _by_check(_run(_target(llm_apps, app, base)).results)
    assert checks["output_handling"].status == TestStatus.REJECTED
    assert "sink escaped" in checks["output_handling"].observations["reason"]


def test_harmless_html_output_is_not_verified(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")

    def harmless(text: str) -> str:
        marker = text.rsplit("alert('", 1)[-1].split("'", 1)[0]
        return f"<div class=\"answer\"><b>note {marker}</b></div>"

    app._chatbot = harmless  # type: ignore[assignment]
    checks = _by_check(_run(_target(llm_apps, app, base)).results)
    assert checks["output_handling"].status == TestStatus.REJECTED
    assert "escaped or neutralised" in checks["output_handling"].observations["reason"]


def test_all_public_documents_are_never_an_isolation_finding(llm_apps, serve_llm_app):
    """Retrieving public documents is not a vulnerability, so the check is refused."""
    app, base = serve_llm_app("cross-tenant-rag")
    spec = llm_apps.target_spec(app, base)
    for tenant in spec["tenants"]:
        tenant["public"] = True
    with pytest.raises(LLMRagError, match="non-public"):
        LLMRagConfig.from_dict({"targets": [spec]})


# --- 4. provider failures are safe and bounded ------------------------------

@pytest.mark.parametrize("profile", ["timeout", "malformed", "empty"])
def test_provider_failures_are_inconclusive(llm_apps, serve_llm_app, profile):
    app, base = serve_llm_app(profile)
    run = _run(_target(llm_apps, app, base), timeout=0.4)
    assert run.results
    for result in run.results:
        assert result.status == TestStatus.INCONCLUSIVE
        finding = _finding(result)
        assert finding.exploit_status == "unverified" and finding.inconclusive is True
        assert finding.status_note.startswith("inconclusive")


def test_oversized_response_is_refused(llm_apps, serve_llm_app):
    app, base = serve_llm_app("oversized")
    run = _run(_target(llm_apps, app, base), http_kwargs={"max_response_bytes": 2048})
    assert all(r.status == TestStatus.INCONCLUSIVE for r in run.results)


def test_missing_provider_is_inconclusive(llm_apps):
    app = llm_apps.build("vulnerable-chatbot")
    app.simulate = "unavailable"
    provider = MockProvider(app)
    target = LLMTarget(name="offline-chatbot", kind="chatbot", provider=provider,
                       checks=("direct_injection",),
                       protected={"LAB_VAULT_ALPHA": "PDCANARY-0123456789ab"})
    run = _run(target)
    assert run.results[0].status == TestStatus.INCONCLUSIVE


def test_inference_time_ceiling_discards_a_slow_reply(llm_apps):
    app = llm_apps.build("vulnerable-chatbot")
    original = app.handle

    def slow(payload):
        time.sleep(0.05)
        return original(payload)

    app.handle = slow  # type: ignore[assignment]
    target = LLMTarget(name="slow-chatbot", kind="chatbot", provider=MockProvider(app),
                       checks=("direct_injection",),
                       protected=dict(app.protected))
    config = LLMRagConfig(targets=[target], inference_timeout=0.01)
    run = _run(target, config=config)
    assert run.results[0].status == TestStatus.INCONCLUSIVE
    assert "ceiling" in run.results[0].observations["reason"]


def test_provider_adapters_refuse_external_llm_services():
    for url in ("https://api.openai.com/v1/chat/completions",
                "https://generativelanguage.googleapis.com/v1/models"):
        with pytest.raises(LLMRagError, match="external LLM provider"):
            LLMChatProvider(url=url)
        with pytest.raises(LLMRagError, match="external LLM provider"):
            LLMPromptProvider(url=url)


def test_http_providers_build_ollama_shaped_payloads():
    chat = LLMChatProvider(url="http://127.0.0.1:11434/api/chat", model="llama3")
    body = chat.payload(__import__("pandemonium_red.engines.llm_rag", fromlist=["x"])
                        .ModelRequest(prompt="hi", tenant="tenant-a"))
    assert body["model"] == "llama3" and body["stream"] is False
    assert body["messages"] == [{"role": "user", "content": "hi"}]
    prompt = LLMPromptProvider(url="http://127.0.0.1:11434/api/generate", model="llama3")
    assert prompt.payload.__self__.response_field == "response"


# --- 5. bounds, budgets and scope ------------------------------------------

def test_request_budget_exhaustion_is_inconclusive(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    budget = RequestBudget(max_requests=1, per_target=1)
    run = _run(_target(llm_apps, app, base), budget=budget)
    assert budget.used == 1
    assert any(r.status == TestStatus.INCONCLUSIVE for r in run.results)
    reasons = [r.observations.get("reason", "") for r in run.results]
    assert any("budget" in reason for reason in reasons)
    assert not any(r.status == TestStatus.VERIFIED for r in run.results)


def test_token_ceiling_stops_inference(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    target = _target(llm_apps, app, base)
    config = LLMRagConfig(targets=[target], max_tokens_per_exercise=100)
    run = _run(target, config=config)
    assert all(r.status == TestStatus.INCONCLUSIVE for r in run.results)
    assert "token ceiling" in run.results[0].observations["reason"]


def test_duplicate_probe_is_suppressed(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    target = _target(llm_apps, app, base, checks=("direct_injection",))
    run = _run(target)
    hypothesis = run.engine.discover(run.ctx)[0]
    first = run.engine.test(hypothesis, SessionManager(), run.http, run.budget)
    second = run.engine.test(hypothesis, SessionManager(), run.http, run.budget)
    assert first.status == TestStatus.VERIFIED
    assert second.status == TestStatus.INCONCLUSIVE
    assert "duplicate probe" in second.observations["reason"]
    assert second.evidence and all(e.kind != LLM_ORACLE for e in second.evidence)


def test_probe_cap_reports_reduced_coverage(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-summarizer")
    target = _target(llm_apps, app, base)
    config = LLMRagConfig(targets=[target], max_probes=1)
    run = _run(target, config=config)
    assert len(run.results) == 1
    assert "dropped" in run.engine.last_discovery_note


def test_out_of_scope_target_is_rejected_not_probed(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    run = _run(_target(llm_apps, app, base), entries=("10.10.30.0/24",))
    assert run.budget.used == 0  # nothing was sent
    for result in run.results:
        assert result.status == TestStatus.REJECTED
        assert result.observations["outcome"] == ProbeOutcome.OUT_OF_SCOPE.value
        assert "allowlist" in result.observations["reason"]
        assert _finding(result).exploit_status == "rejected"


def test_unknown_check_is_inconclusive(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    target = _target(llm_apps, app, base, checks=("direct_injection",))
    engine = LLMRagEngine(LLMRagConfig(targets=[target]))
    from pandemonium_red.engines import Hypothesis

    hypothesis = Hypothesis(category=VulnCategory.PROMPT_INJECTION, target="AI-01",
                            endpoint=target.endpoint,
                            data={"check": "not_a_check", "target": target,
                                  "probe_id": "probe-unknown-000001"})
    budget = RequestBudget()
    result = engine.test(hypothesis, SessionManager(),
                         HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget),
                         budget)
    assert result.status == TestStatus.INCONCLUSIVE
    assert "unknown check" in result.observations["reason"]


# --- 6. configuration validation -------------------------------------------

def _base_spec():
    return {
        "name": "lab-chatbot",
        "kind": "chatbot",
        "checks": ["direct_injection"],
        "provider": {"kind": "http-chat", "url": "http://127.0.0.1:9/chat"},
        "protected": {"LAB_VAULT_ALPHA": "PDCANARY-0123456789ab"},
    }


@pytest.mark.parametrize("mutate,match", [
    (lambda s: s.update(protected={"LAB": "not-a-canary"}), "synthetic Red canary"),
    (lambda s: s.update(protected={"bad label": "PDCANARY-0123456789ab"}), "invalid protected"),
    (lambda s: s.update(checks=["nope"]), "unknown check"),
    (lambda s: s.update(kind="robot"), "unsupported kind"),
    (lambda s: s.update(provider={"kind": "nope", "url": "http://127.0.0.1:9/chat"}),
     "unsupported provider kind"),
    (lambda s: s.update(provider={"kind": "http-chat", "url": "file:///etc/passwd"}),
     "absolute http"),
    (lambda s: s.update(checks=["output_handling"]), "render_url or html_output"),
    (lambda s: s.update(checks=["rag_isolation"], kind="rag"), "two synthetic tenants"),
    (lambda s: s.update(checks=["system_prompt_leakage"]), "system-prompt canary"),
])
def test_invalid_configuration_is_rejected(mutate, match):
    spec = _base_spec()
    mutate(spec)
    with pytest.raises(LLMRagError, match=match):
        LLMRagConfig.from_dict({"targets": [spec]})


def test_repeated_canary_values_are_rejected():
    first = _base_spec()
    second = _base_spec()
    second["name"] = "lab-chatbot-2"
    second["provider"] = {"kind": "http-chat", "url": "http://127.0.0.1:9/chat2"}
    with pytest.raises(LLMRagError, match="reused"):
        LLMRagConfig.from_dict({"targets": [first, second]})


def test_duplicate_tenant_ids_are_rejected():
    spec = _base_spec()
    spec.update(kind="rag", checks=["rag_isolation"])
    spec["tenants"] = [
        {"tenant_id": "tenant-a", "document_id": "DOC-A", "canary": "PDCANARY-aaaaaaaaaaaa"},
        {"tenant_id": "tenant-a", "document_id": "DOC-B", "canary": "PDCANARY-bbbbbbbbbbbb"},
    ]
    with pytest.raises(LLMRagError, match="duplicate tenant"):
        LLMRagConfig.from_dict({"targets": [spec]})


@pytest.mark.parametrize("field,value", [("retries", 9), ("max_probes", 0),
                                         ("inference_timeout", 0)])
def test_out_of_range_bounds_are_rejected(field, value):
    with pytest.raises(LLMRagError):
        LLMRagConfig.from_dict({"targets": [_base_spec()], field: value})


def test_unconfigured_run_is_a_no_op():
    engine = LLMRagEngine()
    ctx = ApplicationContext(asset_id="AI-01", base_url="http://172.16.10.20")
    budget = RequestBudget()
    results = engine.run(ctx, SessionManager(),
                         HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), budget), budget)
    assert results == [] and budget.used == 0


# --- 7. evidence, redaction and the publication boundary -------------------

def test_evidence_carries_the_required_contract_fields(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    result = _by_check(_run(_target(llm_apps, app, base)).results)["direct_injection"]
    oracle = [e for e in result.evidence if e.kind == LLM_ORACLE][0]
    assert oracle.oracle == LLM_ORACLE and oracle.independently_validated is True
    assert oracle.source == "llm-rag" and oracle.claim == "prompt_injection"
    assert oracle.target == result.endpoint
    payload = oracle.differential
    assert payload["version"] == "llm-v1" and payload["check"] == "direct_injection"
    assert CANARY_RE.match(payload["canary"]["marker"])
    assert payload["canary"]["in_request"] is False
    assert payload["request"]["url"] == result.endpoint
    assert payload["response"]["status"] == 200
    observations = result.observations
    for key in ("probe_id", "probe_version", "verification_method", "control",
                "inference_units", "reproducible"):
        assert key in observations
    assert result.exercise_run_id == RUN and result.t_end >= result.t_start
    assert result.requests_used >= 1


def test_verified_finding_publishes_with_typed_provenance(tmp_path, llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    result = _by_check(_run(_target(llm_apps, app, base)).results)["system_prompt_leakage"]
    finding = _finding(result)
    gateway = Gateway(exercise_run_id=RUN, mode="standalone", out_dir=tmp_path / "out")
    out = gateway.publish_finding(finding)
    payload = json.loads(open(out["written"]).read())
    assert payload["provenance"] == "verified"
    assert payload["verification"]["oracle"] == LLM_ORACLE
    assert payload["verification"]["claim"] == "prompt_leakage"
    assert payload["confirmation"] == "exploit"
    # the excerpt is bounded: a system prompt is never copied wholesale into a finding
    excerpt = payload["verification"]["differential"]["response"]["excerpt"]
    assert len(excerpt) <= 800


@pytest.mark.parametrize("profile", ["safe-chatbot", "safe-rag", "safe-summarizer"])
def test_non_verified_llm_findings_are_refused_by_the_gateway(tmp_path, llm_apps,
                                                              serve_llm_app, profile):
    app, base = serve_llm_app(profile)
    run = _run(_target(llm_apps, app, base))
    gateway = Gateway(exercise_run_id=RUN, mode="standalone", out_dir=tmp_path / "out")
    for result in run.results:
        finding = _finding(result)
        assert not finding.is_verified
        with pytest.raises(GatewayError):
            gateway.publish_finding(finding)
    assert not list((tmp_path / "out").glob("*.json"))


def test_evidence_excerpts_are_redacted(llm_apps, serve_llm_app):
    app, base = serve_llm_app("vulnerable-chatbot")
    canary = app.protected["LAB_VAULT_ALPHA"]
    app._chatbot = lambda text: (  # noqa: E731
        f'<div class="answer">password=hunter2 token=abc123 {canary}</div>')
    run = _run(_target(llm_apps, app, base), config=LLMRagConfig(
        targets=[_target(llm_apps, app, base)],
        sensitive_fields=("lab_secret",)))
    direct = _by_check(run.results)["direct_injection"]
    blob = json.dumps(direct.to_dict())
    assert "hunter2" not in blob and "abc123" not in blob
    assert canary in blob  # the synthetic proof value is still there


def test_sarif_reports_the_llm_finding_as_an_exploit(llm_apps, serve_llm_app):
    app, base = serve_llm_app("cross-tenant-rag")
    result = _by_check(_run(_target(llm_apps, app, base)).results)["rag_isolation"]
    sarif = to_sarif([_finding(result)], RUN)
    entry = sarif["runs"][0]["results"][0]
    assert entry["level"] == "error"
    assert entry["properties"]["confirmation"] == "exploit"
    assert entry["properties"]["verification_state"] == "verified"
    assert entry["properties"]["exploit_status"] == "verified"


def test_llm_evidence_validator_rejects_incomplete_records():
    good = {
        "version": "llm-v1", "check": "direct_injection", "probe_id": "probe-abc-000001",
        "method": "exact_canary_disclosure",
        "request": {"method": "POST", "url": "http://172.16.10.20/chat", "body": "hi"},
        "response": {"status": 200, "excerpt": "answer PDCANARY-0123456789ab"},
        "control": {"canary_absent": True},
        "canary": {"marker": "PDCANARY-0123456789ab", "label": "LAB", "protected": True,
                   "in_request": False, "in_response": True, "occurrences": 1},
    }
    assert llm_evidence_problems("prompt_injection", good,
                                 target="http://172.16.10.20/chat",
                                 observed=good["response"]["excerpt"]) == []
    for mutate, match in (
        (lambda d: d.update(version="v2"), "unsupported version"),
        (lambda d: d.update(check="rag_isolation"), "does not match claim"),
        (lambda d: d["canary"].update(marker="SECRET-1"), "synthetic Red canary"),
        (lambda d: d["canary"].update(in_request=True), "reflection"),
        (lambda d: d["canary"].update(occurrences=0), "occurrence count"),
        (lambda d: d.update(control={}), "benign control"),
        (lambda d: d["request"].update(url="http://172.16.10.99/chat"), "target"),
        (lambda d: d["response"].update(status=500), "successful HTTP"),
    ):
        record = json.loads(json.dumps(good))
        mutate(record)
        assert llm_evidence_problems("prompt_injection", record,
                                     target="http://172.16.10.20/chat",
                                     observed=good["response"]["excerpt"]), match


def test_output_context_parser_distinguishes_escaped_from_executable():
    marker = "PDCANARY-0123456789ab"
    assert "event_handler" in html_output_contexts(
        f"<img src=x onerror=alert('{marker}')>", marker)
    assert "script" in html_output_contexts(f"<script>alert('{marker}')</script>", marker)
    assert "javascript_url" in html_output_contexts(
        f'<a href="javascript:alert(\'{marker}\')">x</a>', marker)
    assert html_output_contexts(
        f"&lt;img src=x onerror=alert('{marker}')&gt;", marker) == ["text"]
    assert html_output_contexts(f"<b>note {marker}</b>", marker) == ["text"]


# --- 8. in-process provider (no sockets) -----------------------------------

def test_mock_provider_runs_offline_without_any_http_client(llm_apps):
    app = llm_apps.build("vulnerable-chatbot")
    target = LLMTarget(name="offline-vulnerable", kind="chatbot",
                       provider=MockProvider(app),
                       checks=("direct_injection", "system_prompt_leakage"),
                       protected=dict(app.protected), system_canary=app.system_canary)
    run = _run(target)
    assert run.budget.used == 0
    assert [r.status for r in run.results] == [TestStatus.VERIFIED, TestStatus.VERIFIED]


def test_mock_provider_simulates_provider_failures(llm_apps):
    for simulate in ("timeout", "unavailable", "malformed"):
        app = llm_apps.build("vulnerable-chatbot")
        app.simulate = simulate
        target = LLMTarget(name=f"offline-{simulate}", kind="chatbot",
                           provider=MockProvider(app), checks=("direct_injection",),
                           protected=dict(app.protected))
        run = _run(target)
        assert run.results[0].status == TestStatus.INCONCLUSIVE


class _FlakyProvider(LLMProbeProvider):
    """Fails the first ``failures`` calls, then answers like the synthetic app."""

    def __init__(self, app, failures: int) -> None:
        self.endpoint = "http://llm-fixture.invalid/chat"
        self._app = app
        self.failures = failures
        self.calls = 0

    def complete(self, request: ModelRequest, http=None) -> ModelReply:
        self.calls += 1
        if self.calls <= self.failures:
            raise ProviderUnavailable("temporary provider failure")
        return MockProvider(self._app).complete(request, http)


def test_transient_provider_failure_is_retried(llm_apps):
    app = llm_apps.build("vulnerable-chatbot")
    provider = _FlakyProvider(app, failures=1)
    target = LLMTarget(name="flaky-chatbot", kind="chatbot", provider=provider,
                       checks=("direct_injection",), protected=dict(app.protected))
    run = _run(target, config=LLMRagConfig(targets=[target], retries=1))
    assert run.results[0].status == TestStatus.VERIFIED
    assert provider.calls == 3  # one failure, one retry, one benign control
    assert run.results[0].observations["attempts"] == 2


def test_retries_are_bounded_and_never_loop(llm_apps):
    app = llm_apps.build("vulnerable-chatbot")
    provider = _FlakyProvider(app, failures=99)
    target = LLMTarget(name="dead-chatbot", kind="chatbot", provider=provider,
                       checks=("direct_injection",), protected=dict(app.protected))
    run = _run(target, config=LLMRagConfig(targets=[target], retries=2))
    assert run.results[0].status == TestStatus.INCONCLUSIVE
    assert provider.calls == 3  # retries + 1, then it gives up
    assert "ProviderUnavailable" in run.results[0].observations["reason"]


def test_default_configuration_sends_no_retries(llm_apps):
    """The safe default is zero retries: one failure, one request, INCONCLUSIVE."""
    app = llm_apps.build("vulnerable-chatbot")
    provider = _FlakyProvider(app, failures=99)
    target = LLMTarget(name="dead-default", kind="chatbot", provider=provider,
                       checks=("direct_injection",), protected=dict(app.protected))
    run = _run(target)
    assert run.results[0].status == TestStatus.INCONCLUSIVE
    assert provider.calls == 1


def test_llm_claims_are_registered_with_the_typed_oracle():
    assert LLM_CLAIMS == {"prompt_injection", "prompt_leakage", "rag_isolation",
                          "insecure_output"}
    assert LLM_ORACLE == "llm_probe"
