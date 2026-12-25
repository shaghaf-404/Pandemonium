"""The common engine interface and the normalized test result.

Every offensive engine (web/session, access-control, LLM/RAG, API) implements
``TestEngine`` and returns a ``TestResult`` — one normalized structure carrying
everything the SRS requires per test (id, target/endpoint, category,
preconditions, auth context, observations, evidence, verification status,
execution metadata). The engines never decide a finding is real from scanner
text; a ``TestResult`` becomes ``VERIFIED`` only when a dedicated deterministic
verifier proves it.
"""
from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from enum import Enum


class VulnCategory(str, Enum):
    """The vulnerability classes the engines test for."""

    XSS = "xss"
    SQLI = "sqli"
    SSRF = "ssrf"
    SESSION_FIXATION = "session_fixation"
    SESSION_LIFECYCLE = "session_lifecycle"
    SESSION_HIJACK = "session_hijack"
    CORS = "cors"
    CLICKJACKING = "clickjacking"
    IDOR = "idor"
    BOLA = "bola"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PARAMETER_TAMPERING = "parameter_tampering"
    WORKFLOW = "workflow"
    PROMPT_INJECTION = "prompt_injection"
    PROMPT_LEAKAGE = "prompt_leakage"
    RAG_ISOLATION = "rag_isolation"
    INSECURE_OUTPUT = "insecure_output"
    JWT = "jwt"
    DEBUG_ENDPOINT = "debug_endpoint"
    GRAPHQL = "graphql"
    BROKEN_OBJECT_AUTH = "broken_object_auth"
    SECURITY_HEADERS = "security_headers"
    COOKIE_CONFIGURATION = "cookie_configuration"


class TestStatus(str, Enum):
    """A test result's verification state."""

    __test__ = False  # not a pytest test class

    UNVERIFIED = "unverified"   # proposed, not yet checked
    VERIFIED = "verified"       # a deterministic verifier confirmed it
    REJECTED = "rejected"       # checked and found safe / not exploitable
    INCONCLUSIVE = "inconclusive"  # could not run (budget, unreachable, missing precondition)


def new_test_id() -> str:
    return "test-" + uuid.uuid4().hex[:8]


@dataclass
class Hypothesis:
    """A structured guess an engine wants to test (never trusted until verified)."""

    category: VulnCategory
    target: str                       # the asset / base address
    endpoint: str                     # the concrete URL or operation
    rationale: str = ""
    param: str = ""                   # the injection point / object under test
    data: dict = field(default_factory=dict)
    preconditions: list[str] = field(default_factory=list)


@dataclass
class Evidence:
    """One normalized piece of proof, with a stable kind so it can be rendered.

    ``kind``/``summary``/``detail`` are the original fields. The rest is the contract
    that lets evidence support a *specific* claim (see ``pandemonium_red.trust``):

    * ``source``  — the engine that produced it (must match ``TestResult.engine``)
    * ``claim``   — the vulnerability category it is meant to support
    * ``target``  — the endpoint / asset it was observed against
    * ``oracle``  — the method that observed it (defaults to ``kind``)
    * ``independently_validated`` — True only when a deterministic oracle check
      produced it; raw ``request`` / ``response`` traffic never qualifies

    Fields left empty are treated as missing, never as satisfied.
    """

    kind: str          # request | response | header | oob | db_oracle | dom | diff
    summary: str
    detail: str = ""
    source: str = ""
    claim: str = ""
    target: str = ""
    oracle: str = ""
    independently_validated: bool = False
    differential: dict | None = None  # typed authorization evidence, when applicable
    #: Engine-issued capability proving this evidence came from a real observation.
    attestation: str = ""
    attestation_payload: dict | None = None
    #: Values that must never appear in a serialized artifact.
    sensitive_values: tuple = field(default_factory=tuple, repr=False, compare=False)
    sensitive_fields: tuple = field(default_factory=tuple, repr=False, compare=False)

    def to_dict(self) -> dict:
        from ..redaction import redact_structure

        data = asdict(self)
        data.pop("sensitive_values", None)
        data.pop("sensitive_fields", None)
        return redact_structure(data, self.sensitive_fields, self.sensitive_values)


@dataclass
class TestResult:
    """The single normalized shape every engine returns (SRS-required fields)."""

    __test__ = False  # not a pytest test class

    test_id: str
    category: VulnCategory
    target: str
    endpoint: str
    status: TestStatus = TestStatus.UNVERIFIED
    preconditions: list[str] = field(default_factory=list)
    auth_context: str = ""                       # which synthetic account/role ran it
    observations: dict = field(default_factory=dict)
    evidence: list[Evidence] = field(default_factory=list)
    # classification + scoring (populated so the Finding carries CWE/CVSS/MITRE)
    cwe_id: str | None = None
    cvss_vector: str | None = None
    mitre_technique: str | None = None
    title: str = ""
    # execution metadata
    t_start: float = 0.0
    t_end: float = 0.0
    requests_used: int = 0
    engine: str = ""
    exercise_run_id: str = ""
    sensitive_values: tuple = field(default_factory=tuple, repr=False, compare=False)
    sensitive_fields: tuple = field(default_factory=tuple, repr=False, compare=False)

    @property
    def verified(self) -> bool:
        return self.status == TestStatus.VERIFIED

    def add_evidence(self, kind: str, summary: str, detail: str = "", *,
                     oracle: str = "", independently_validated: bool | None = None,
                     differential: dict | None = None, attestation: str = "",
                     attestation_payload: dict | None = None,
                     sensitive_values: tuple = (),
                     sensitive_fields: tuple = ()) -> None:
        """Record evidence stamped with this result's engine, category and endpoint.

        ``independently_validated`` defaults to True only for oracle-class kinds
        (db_oracle, oob, dom, diff, header); ``request`` / ``response`` traffic is never
        independently validated unless the caller says so explicitly.
        """
        if independently_validated is None:
            independently_validated = kind in {"db_oracle", "oob", "dom", "diff", "header"}
        category = self.category.value if isinstance(self.category, VulnCategory) else str(self.category)
        self.evidence.append(Evidence(
            kind=kind, summary=summary, detail=detail, source=self.engine, claim=category,
            target=self.endpoint or self.target, oracle=oracle or kind,
            independently_validated=independently_validated, differential=differential,
            attestation=attestation, attestation_payload=attestation_payload,
            sensitive_values=tuple(sensitive_values), sensitive_fields=tuple(sensitive_fields),
        ))

    def to_dict(self) -> dict:
        from ..redaction import redact_structure

        data = asdict(self)
        data.pop("sensitive_values", None)
        data.pop("sensitive_fields", None)
        data["category"] = self.category.value
        data["status"] = self.status.value
        data["evidence"] = [e.to_dict() for e in self.evidence]
        return redact_structure(data, self.sensitive_fields, self.sensitive_values)


class TestEngine(ABC):
    """Base class for an offensive testing engine.

    ``discover`` turns application context into structured hypotheses; ``test``
    runs one hypothesis through the shared HTTP client, session manager and
    budget, and returns a verified/rejected ``TestResult``. Engines must support
    offline operation against local fixtures.
    """

    __test__ = False  # not a pytest test class

    name: str = "engine"
    categories: tuple[VulnCategory, ...] = ()

    #: Operational note set by ``discover`` when it had to drop *generated*
    #: hypotheses to stay within a capacity cap (operator-configured probes are
    #: always kept). Empty string means nothing was dropped. This is part of the
    #: engine API — not an engine-specific attribute — so callers of ``run`` can
    #: surface reduced generated coverage without knowing the concrete engine.
    #: It is a coverage notice, never a vulnerability finding.
    last_discovery_note: str = ""

    @abstractmethod
    def discover(self, ctx) -> list[Hypothesis]:
        """Propose hypotheses from the application context.

        Implementations that cap the number of hypotheses should set
        ``last_discovery_note`` when generated candidates are dropped, so a
        caller can report the reduced coverage.
        """
        raise NotImplementedError

    @abstractmethod
    def test(self, hypothesis: Hypothesis, session, http, budget) -> TestResult:
        """Run and deterministically verify one hypothesis."""
        raise NotImplementedError

    def run(self, ctx, session, http, budget) -> list[TestResult]:
        """Convenience: discover then test everything this engine proposes.

        After this returns, ``last_discovery_note`` reflects the ``discover``
        call just made (empty unless hypotheses were dropped); callers surface
        it as an informational coverage notice alongside the results.
        """
        results: list[TestResult] = []
        for hypothesis in self.discover(ctx):
            results.append(self.test(hypothesis, session, http, budget))
        return results


class EngineRegistry:
    """Holds the available engines so the Planner can discover capabilities."""

    def __init__(self) -> None:
        self._engines: list[TestEngine] = []

    def register(self, engine: TestEngine) -> None:
        self._engines.append(engine)

    def all(self) -> list[TestEngine]:
        return list(self._engines)

    def for_category(self, category: VulnCategory) -> list[TestEngine]:
        return [e for e in self._engines if category in e.categories]

    def by_name(self, name: str) -> TestEngine | None:
        """The engine registered under ``name``, if any."""
        for engine in self._engines:
            if engine.name == name:
                return engine
        return None

    def names(self) -> list[str]:
        return [engine.name for engine in self._engines]

    def categories(self) -> list[VulnCategory]:
        seen: list[VulnCategory] = []
        for engine in self._engines:
            for category in engine.categories:
                if category not in seen:
                    seen.append(category)
        return seen
