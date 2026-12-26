"""The planner — the brain that chooses the next attack (and adapts on failure).

A planner looks at one target and the attempts that already failed against it,
then proposes the next attack to try. It only ever *proposes*: the executor
still enforces the allowlist and the verifier still confirms with a real tool
run, so a planner can never reach an out-of-scope target or get an unconfirmed
finding published. Two safety clamps live here too: the proposed target is
always pinned to the asset the gateway handed us (the brain cannot redirect to a
new host), and an unknown tool falls back to a safe default.

Two implementations:
  * ``RulePlanner``  — a deterministic playbook; no model, used in tests and as
    a safe default so the adaptive loop works with zero dependencies.
  * ``LLMPlanner``   — asks a local Ollama model for the next action as JSON.
    Swapping one for the other changes nothing else in the pipeline.
"""
from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from .backend import BackendClient, BackendError, BackendProtocolError
from .engines import EngineRegistry, VulnCategory
from .findings import ChainStep, Finding
from .gateway import AssetProfile

#: tools the executor can actually run today; the brain is clamped to these.
KNOWN_TOOLS = ("recon", "web_scan")
DEFAULT_TOOL = "recon"


@dataclass
class AttackAction:
    """One proposed attack: which tool/technique to try against a target."""

    asset_id: str
    target: str
    tool: str
    technique: str  # MITRE id, e.g. T1046
    title: str
    stride_category: str = ""
    rationale: str = ""
    #: When set, the orchestrator runs this registered engine instead of an executor
    #: tool. ``tool`` stays empty for engine actions.
    engine: str = ""
    #: The engine-execution strategy the planner prefers for this action. For the
    #: access-control engine this chooses between Traditional Mode and the additive
    #: SDCT strategy ("auto" lets the engine's planner-owned selector decide from
    #: discovered evidence). Empty/"auto" keeps the historical behaviour.
    strategy: str = ""

    @property
    def signature(self) -> tuple[str, str, str]:
        """What makes two attempts 'the same' for adaptation purposes."""
        return (self.tool, self.engine, self.technique)

    def to_finding(self, exercise_run_id: str, attack_stage: str = "recon") -> Finding:
        """Turn this proposal into an (unverified) candidate finding."""
        return Finding(
            target_asset=self.asset_id,
            title=self.title,
            exercise_run_id=exercise_run_id,
            mitre_technique_id=self.technique,
            stride_category=self.stride_category or None,
            chain=[
                ChainStep(
                    order=1,
                    target=self.target,
                    technique=self.technique,
                    description=self.rationale or f"{self.tool} ({attack_stage})",
                )
            ],
        )


class Planner(ABC):
    """Chooses the next attack for a target given what already failed."""

    @abstractmethod
    def propose(
        self, asset: AssetProfile, history: list[AttackAction]
    ) -> AttackAction | None:
        """Next action to try, or None when out of ideas for this target."""
        raise NotImplementedError


class RulePlanner(Planner):
    """A fixed playbook: try a likely exploit first, fall back to recon.

    Deterministic and dependency-free, so the adaptive loop (try -> fail ->
    try something else) can be proven without any model. The order encodes the
    'chess' idea: a bolder move first, a reliable confirmation move second.
    """

    def __init__(self, engines: EngineRegistry | None = None) -> None:
        # The registry is optional so the deterministic playbook keeps working
        # unchanged when no engine is wired in (tests, offline demo).
        self.engines = engines

    def _engine_actions(self, asset: AssetProfile) -> list[AttackAction]:
        """Engine capabilities the planner may select from the shared registry."""
        if self.engines is None:
            return []
        target = asset.ip_or_url
        if not isinstance(target, str) or not target.lower().startswith(("http://", "https://")):
            return []  # engines speak HTTP; a bare host is handled by executor tools
        actions: list[AttackAction] = []
        access = self.engines.by_name("access-control")
        if access is not None and getattr(access, "strategy_eligible", getattr(access, "configured", False)):
            actions.append(AttackAction(
                asset_id=asset.asset_id,
                target=target,
                tool="",
                engine="access-control",
                technique="T1190",
                title=f"Business logic and access-control probing on {asset.asset_id}",
                stride_category="Elevation of Privilege",
                rationale="configured multi-user authorization and workflow checks "
                          "(Traditional + Scenario-Driven Counterfactual Testing)",
                strategy=_access_strategy_preference(access),
            ))
        if self.engines.for_category(VulnCategory.XSS):
            actions.append(AttackAction(
                asset_id=asset.asset_id,
                target=target,
                tool="",
                engine="web-session",
                technique="T1190",
                title=f"Web application and session security testing on {asset.asset_id}",
                stride_category="Tampering",
                rationale="native web/session checks with deterministic oracles",
            ))
        llm = self.engines.by_name("llm-rag")
        if llm is not None and getattr(llm, "configured", False):
            actions.append(AttackAction(
                asset_id=asset.asset_id,
                target=target,
                tool="",
                engine="llm-rag",
                technique="T1190",
                title=f"LLM, RAG and model-output red teaming on {asset.asset_id}",
                stride_category="Tampering",
                rationale=("configured chatbot/RAG/summarisation probes verified by "
                           "synthetic canary disclosure"),
            ))
        api = self.engines.by_name("api")
        if api is not None and getattr(api, "configured", False):
            actions.append(AttackAction(
                asset_id=asset.asset_id,
                target=target,
                tool="",
                engine="api",
                technique="T1190",
                title=f"Mobile backend and API traffic analysis on {asset.asset_id}",
                stride_category="Information Disclosure",
                rationale=("configured OpenAPI/HAR/GraphQL ingestion with BOLA, JWT, "
                           "debug-route and GraphQL checks verified by typed oracles"),
            ))
        return actions

    def _playbook(self, asset: AssetProfile) -> list[AttackAction]:
        aid, target = asset.asset_id, asset.ip_or_url
        return self._engine_actions(asset) + [
            AttackAction(
                asset_id=aid,
                target=target,
                tool="web_scan",
                technique="T1190",
                title=f"Exploit public-facing application on {aid}",
                stride_category="Tampering",
                rationale="web-facing asset; scan for a real web vulnerability first",
            ),
            AttackAction(
                asset_id=aid,
                target=target,
                tool="recon",
                technique="T1046",
                title=f"Exposed service on {aid}",
                stride_category="Information Disclosure",
                rationale="fall back to confirming an exposed network service",
            ),
        ]

    def propose(
        self, asset: AssetProfile, history: list[AttackAction]
    ) -> AttackAction | None:
        tried = {a.signature for a in history}
        for action in self._playbook(asset):
            if action.signature not in tried:
                return action
        return None


#: a model reply is small; refuse anything larger instead of buffering it.
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class LLMPlanner(Planner):
    """Ask a local Ollama model for the next action as structured JSON.

    The model only picks ``tool``/``technique``/``title``/``rationale``. The
    target is pinned to the asset (never taken from the model) and the tool is
    clamped to :data:`KNOWN_TOOLS`, so a hallucinated host or tool cannot leak
    through. On any failure (model down, bad JSON) it returns None — the round
    simply gets no proposal, never a wrong one.
    """

    def __init__(
        self,
        model: str = "llama3",
        base_url: str = "http://127.0.0.1:11434",
        tools: tuple[str, ...] = KNOWN_TOOLS,
        timeout: int = 60,
    ) -> None:
        self.model = model
        # Backend-service policy; validated eagerly. The model call is bounded in time and size.
        self._client = BackendClient(
            "Ollama", base_url, connect_timeout=5.0, read_timeout=timeout, total_timeout=timeout,
            max_response_bytes=_MAX_RESPONSE_BYTES)
        self.base_url = self._client.base_url
        self.tools = tools
        self.timeout = timeout

    def available(self) -> bool:
        """True if the Ollama server answers and the model is pulled.

        The CLI uses this to decide whether to run the LLM brain live or fall
        back to the rule-based one, so a demo never hard-fails on a cold model.
        """
        probe = BackendClient("Ollama", self.base_url, connect_timeout=5.0, total_timeout=5.0,
                              max_response_bytes=_MAX_RESPONSE_BYTES)
        try:
            tags = probe.request_json("GET", "/api/tags", allow_empty=False)
            models = tags["models"]
            names = [str(m.get("name", "")) for m in models]
        except (BackendError, ValueError, KeyError, TypeError, AttributeError):
            return False
        want = self.model.split(":")[0]
        return any(n.split(":")[0] == want for n in names)

    def propose(
        self, asset: AssetProfile, history: list[AttackAction]
    ) -> AttackAction | None:
        prompt = self._build_prompt(asset, history)
        try:
            raw = self._ask(prompt)
            return self._parse(raw, asset)
        except (BackendError, ValueError, KeyError, TypeError, AttributeError):
            return None

    def _build_prompt(self, asset: AssetProfile, history: list[AttackAction]) -> str:
        tried = ", ".join(f"{a.technique}/{a.tool}" for a in history) or "none yet"
        return (
            "You are the offensive planner for a sandboxed cyber lab exercise. "
            "Pick the SINGLE next attack to try against this target. Reply with "
            "ONLY a JSON object with keys: tool, technique, title, "
            "stride_category, rationale.\n"
            f"Target asset: {asset.asset_id} ({asset.ip_or_url}), "
            f"criticality: {asset.criticality_tier}.\n"
            f"Allowed tools: {', '.join(self.tools)}.\n"
            f"Already tried (failed): {tried}.\n"
            "technique must be a MITRE ATT&CK id (e.g. T1190, T1046). "
            "Do not repeat a failed technique."
        )

    def _parse(self, raw: str, asset: AssetProfile) -> AttackAction:
        data = json.loads(raw)
        tool = str(data.get("tool", DEFAULT_TOOL)).lower()
        if tool not in self.tools:  # clamp hallucinated tools
            tool = DEFAULT_TOOL
        technique = str(data["technique"]).upper()
        return AttackAction(
            asset_id=asset.asset_id,
            target=asset.ip_or_url,  # pinned to the asset, never from the model
            tool=tool,
            technique=technique,
            title=str(data.get("title") or f"{technique} on {asset.asset_id}"),
            stride_category=str(data.get("stride_category", "")),
            rationale=str(data.get("rationale", "")),
        )

    def _ask(self, prompt: str) -> str:
        payload = self._client.request_json(
            "POST", "/api/generate",
            {"model": self.model, "prompt": prompt, "stream": False, "format": "json"},
            allow_empty=False)
        response = payload.get("response") if isinstance(payload, dict) else None
        if not isinstance(response, str):
            raise BackendProtocolError("Ollama", "Ollama returned a malformed response "
                                                 "(no 'response' string)", url=self.base_url)
        return response


class FallbackPlanner(Planner):
    """Use ``primary`` (the LLM), and fall back to ``backup`` (rules) per move.

    Graceful degradation: if the model is unreachable or returns nothing for a
    given step, the rule playbook fills in, so a round always makes progress
    instead of stalling on a cold or flaky model.
    """

    def __init__(self, primary: Planner, backup: Planner) -> None:
        self.primary = primary
        self.backup = backup

    def propose(
        self, asset: AssetProfile, history: list[AttackAction]
    ) -> AttackAction | None:
        action = self.primary.propose(asset, history)
        if action is None:
            return self.backup.propose(asset, history)
        return action


def build_planner(
    kind: str = "rule",
    *,
    model: str = "llama3",
    ollama_url: str = "http://127.0.0.1:11434",
    engines: EngineRegistry | None = None,
) -> Planner:
    """Pick a planner by name.

    ``"rule"`` → deterministic playbook (offline default).
    ``"llm"``  → LLM brain backed by the rule playbook (:class:`FallbackPlanner`).

    ``engines`` lets the rule playbook select registered engine capabilities; the
    LLM planner is still clamped to ``KNOWN_TOOLS`` and never invents an engine.
    """
    if (kind or "rule").lower() == "llm":
        return FallbackPlanner(
            LLMPlanner(model=model, base_url=ollama_url), RulePlanner(engines)
        )
    return RulePlanner(engines)


# ======================================================================
# Access-control execution strategy selection (planner-owned).
#
# The planner decides *when* the access-control engine runs its additive
# Scenario-Driven Counterfactual Testing (SDCT) strategy versus Traditional
# Mode. The selection policy lives here, in the planner, not in the engine:
# the engine delegates to :func:`select_access_strategy` with the evidence it
# gathered (the strategy-pattern separation of policy from mechanism), so there
# is no duplicated planner logic inside the engine.
# ======================================================================

#: Cheap signals that a target carries a business workflow / state-dependent
#: rules worth SDCT, drawn from the discovered endpoint inventory.
_WORKFLOW_SIGNALS = (
    "workflow", "booking", "checkout", "reserve", "reservation", "pay", "payment",
    "confirm", "order", "cart", "approve", "state", "status", "openapi", "transition",
)

#: Nominal per-counterfactual request budget the engine's SDCT executor enforces;
#: kept in sync with ``engines.sdct._PER_CF_BUDGET`` for the recorded rationale.
_SDCT_CF_BUDGET = 16


@dataclass
class StrategyEvidence:
    """The evidence the planner weighs to choose an access-control strategy."""

    configured_traditional: bool = False
    has_scenarios: bool = False
    has_openapi: bool = False
    stateful_endpoints: tuple = ()
    methods: tuple = ()
    endpoint_count: int = 0

    @classmethod
    def from_context(cls, ctx, config) -> "StrategyEvidence":
        endpoints = list(getattr(ctx, "endpoints", []) or [])
        urls = [str(getattr(e, "url", "")).lower() for e in endpoints]
        methods = tuple(sorted({str(getattr(e, "method", "GET")).upper() for e in endpoints}))
        stateful = tuple(u for u in urls if any(sig in u for sig in _WORKFLOW_SIGNALS))
        has_openapi = (getattr(ctx, "openapi", None) is not None
                       or any("openapi" in u for u in urls))
        return cls(
            configured_traditional=bool(getattr(config, "configured", False)),
            has_scenarios=bool(getattr(config, "scenarios", None)),
            has_openapi=has_openapi,
            stateful_endpoints=stateful,
            methods=methods,
            endpoint_count=len(endpoints),
        )

    @property
    def workflow_signal(self) -> bool:
        return bool(self.has_scenarios or self.has_openapi or self.stateful_endpoints)


@dataclass
class StrategyDecision:
    """Which strategies run, plus the recorded rationale (indicators/confidence)."""

    mode: str                    # traditional | sdct | both | none
    runs_traditional: bool
    runs_sdct: bool
    allow_heuristic: bool
    rationale: dict = field(default_factory=dict)


def select_access_strategy(evidence: StrategyEvidence,
                           preference: str = "auto") -> StrategyDecision:
    """Choose Traditional / SDCT / both for the access-control engine.

    ``preference`` is the planner's coarse choice (from config / the CLI
    ``--strategy`` flag); ``auto`` lets this selector decide from ``evidence``.
    SDCT is chosen for multi-step / stateful / ownership rules; Traditional when
    conventional authorization suffices; both when justified. SDCT is never
    chosen merely because an endpoint exists — it needs a workflow signal, and
    when evidence is insufficient the decision says so (the engine then reports
    the limitation instead of inventing a workflow).
    """
    pref = (preference or "auto").strip().lower()
    indicators: list[str] = []
    if evidence.has_scenarios:
        indicators.append("operator-supplied scenario")
    if evidence.has_openapi:
        indicators.append("OpenAPI / spec surface")
    if evidence.stateful_endpoints:
        indicators.append(f"{len(evidence.stateful_endpoints)} state-dependent endpoint(s)")
    if "POST" in evidence.methods:
        indicators.append("state-changing methods present")

    if pref == "traditional":
        mode, run_t, run_s, heur = "traditional", True, False, False
        reason = "operator selected Traditional Mode only"
    elif pref == "sdct":
        mode, run_t, run_s, heur = "sdct", False, True, True
        reason = "operator selected SDCT only"
    elif pref == "both":
        mode, run_t, run_s, heur = "both", evidence.configured_traditional, True, True
        reason = "operator selected Traditional + SDCT"
    else:  # auto
        run_t = evidence.configured_traditional
        run_s = evidence.workflow_signal
        heur = False
        mode = ("both" if run_t and run_s else
                "sdct" if run_s else
                "traditional" if run_t else "none")
        if run_s and run_t:
            reason = "auto: workflow/state evidence present and traditional probes configured"
        elif run_s:
            reason = "auto: workflow/state evidence present; no traditional probes configured"
        elif run_t:
            reason = ("auto: conventional authorization probes suffice; "
                      "no business-workflow evidence for SDCT")
        else:
            reason = "auto: no traditional probes and no workflow evidence"

    confidence = ("high" if (evidence.has_scenarios or evidence.has_openapi)
                  else "medium" if evidence.stateful_endpoints else "low")
    uncertainty = ("" if evidence.workflow_signal else
                   "no business-workflow evidence observed; SDCT would have nothing to discover")
    rationale = {
        "preference": pref,
        "indicators": indicators,
        "endpoints": list(evidence.stateful_endpoints[:10]),
        "methods": list(evidence.methods),
        "confidence": confidence,
        "uncertainty": uncertainty,
        "reason": reason,
        "allocated_budget": f"up to {_SDCT_CF_BUDGET} requests per counterfactual" if run_s else "",
    }
    return StrategyDecision(mode, run_t, run_s, heur, rationale)


def _access_strategy_preference(engine) -> str:
    """The coarse SDCT preference the planner records on the access-control action.

    The fine decision is made later by :func:`select_access_strategy` with the
    discovered evidence; here the planner only expresses a preference from what
    the configuration already declares.
    """
    config = getattr(engine, "config", None)
    # An explicit ``sdct: true`` or a configured ``scenarios`` list is a
    # deliberate opt-in to counterfactual testing; a bare traditional config
    # stays "auto" so the engine's evidence-driven selector decides whether a
    # workflow signal warrants SDCT at all.
    sdct_requested = bool(getattr(engine, "sdct_enabled",
                                  getattr(config, "sdct_enabled", False)))
    configured = bool(getattr(config, "configured", False))
    if sdct_requested and configured:
        return "both"
    if sdct_requested:
        return "sdct"
    return "auto"
