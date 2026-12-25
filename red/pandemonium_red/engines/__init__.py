"""Pandemonium Red offensive engines — shared foundation.

This package holds the engine interface and the shared services the four
offensive engines (web/session, access-control, LLM/RAG, API) plug into:
application context, session/identity management, request budgets, an
allowlist- and budget-enforced HTTP client, an out-of-band interaction server,
and the TestResult -> Finding evidence adapter.
"""
from .base import (
    EngineRegistry,
    Evidence,
    Hypothesis,
    TestEngine,
    TestResult,
    TestStatus,
    VulnCategory,
    new_test_id,
)
from .access_control import (
    AccessControlConfig,
    AccessControlEngine,
    AccessControlError,
    ObjectProbe,
    ParameterProbe,
    RequestStep,
    VerticalProbe,
    WorkflowProbe,
)
from .budget import BudgetExceeded, RequestBudget
from .context import ApplicationContext, Endpoint, Form
from .evidence import CATEGORY_META, meta_for, to_finding
from .http import Headers, HttpClient, Response, ResponseParser
from .oob import Interaction, OOBServer
from .session import AuthContext, SessionManager, SyntheticAccount
from .web_session import SessionProbe, StoredXSSSink, WebSessionEngine


def default_engines(
    stored_xss_sinks: list[StoredXSSSink] | None = None,
    session_probes: list[SessionProbe] | None = None,
    access_control_config: AccessControlConfig | None = None,
) -> EngineRegistry:
    """Build the registry with every implemented engine — the real orchestration hook.

    The planner and orchestrator consume this registry; it is the same
    ``EngineRegistry`` the foundation defined, not a second one. The
    access-control engine is always registered; the planner only selects it when
    it has at least one configured probe.
    """
    registry = EngineRegistry()
    registry.register(WebSessionEngine(stored_xss_sinks=stored_xss_sinks,
                                       session_probes=session_probes))
    registry.register(AccessControlEngine(access_control_config))
    return registry

__all__ = [
    "TestEngine",
    "TestResult",
    "TestStatus",
    "VulnCategory",
    "Hypothesis",
    "Evidence",
    "EngineRegistry",
    "new_test_id",
    "Headers",
    "WebSessionEngine",
    "SessionProbe",
    "StoredXSSSink",
    "AccessControlConfig",
    "AccessControlEngine",
    "AccessControlError",
    "ObjectProbe",
    "ParameterProbe",
    "RequestStep",
    "VerticalProbe",
    "WorkflowProbe",
    "default_engines",
    "RequestBudget",
    "BudgetExceeded",
    "ApplicationContext",
    "Endpoint",
    "Form",
    "HttpClient",
    "Response",
    "ResponseParser",
    "OOBServer",
    "Interaction",
    "SessionManager",
    "SyntheticAccount",
    "AuthContext",
    "to_finding",
    "meta_for",
    "CATEGORY_META",
]
