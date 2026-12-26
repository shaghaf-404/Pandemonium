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
from ..browser import BrowserOracle
from .evidence import CATEGORY_META, meta_for, to_finding
from .http import Headers, HttpClient, Response, ResponseParser
from .mobile_api import (
    ApiEngineError,
    ApiEndpoint,
    ApiInputError,
    ApiObjectProbe,
    ApiRoleProbe,
    CapturedRequest,
    DebugProbe,
    JWTProbe,
    MobileApiConfig,
    MobileApiEngine,
    OpenAPIOperation,
    OpenAPISpec,
    build_inventory,
    load_openapi_file,
    load_traffic_file,
    parse_openapi,
    parse_traffic,
)
from .llm_rag import (
    LLMChatProvider,
    LLMPromptProvider,
    LLMProbeProvider,
    LLMRagConfig,
    LLMRagEngine,
    LLMRagError,
    LLMTarget,
    LLMTenant,
    MockProvider,
    ModelReply,
    ModelRequest,
    ProbeOutcome,
    ProbeResult,
    ProviderMalformedResponse,
    ProviderResponseTooLarge,
    ProviderTimeout,
    ProviderUnavailable,
    fixture_app,
    fixture_module,
    fixture_target,
)
from .oob import Interaction, OOBServer
from .sdct import (
    BaselineResult,
    Counterfactual,
    SdctPlan,
    SdctRunner,
    Scenario,
    Workflow,
    WorkflowDiscovery,
)
from .session import AuthContext, SessionManager, SyntheticAccount
from .web_session import (
    CORSProbe,
    ClickjackingProbe,
    SessionHijackProbe,
    SessionProbe,
    SQLiProbe,
    SSRFProbe,
    StoredXSSSink,
    WebSessionEngine,
)


def default_engines(
    stored_xss_sinks: list[StoredXSSSink] | None = None,
    session_probes: list[SessionProbe] | None = None,
    access_control_config: AccessControlConfig | None = None,
    llm_rag_config: LLMRagConfig | None = None,
    mobile_api_config: MobileApiConfig | None = None,
    *,
    ssrf_probes: list[SSRFProbe] | None = None,
    cors_probes: list[CORSProbe] | None = None,
    clickjacking_probes: list[ClickjackingProbe] | None = None,
    sqli_probes: list[SQLiProbe] | None = None,
    session_hijack_probes: list[SessionHijackProbe] | None = None,
    oob_server: OOBServer | None = None,
    browser: BrowserOracle | None = None,
) -> EngineRegistry:
    """Build the registry with every implemented engine — the real orchestration hook.

    The planner and orchestrator consume this registry; it is the same
    ``EngineRegistry`` the foundation defined, not a second one. The
    access-control and LLM/RAG engines are always registered; the planner only
    selects them when they have at least one configured probe.
    """
    registry = EngineRegistry()
    registry.register(WebSessionEngine(
        stored_xss_sinks=stored_xss_sinks,
        session_probes=session_probes,
        ssrf_probes=ssrf_probes,
        cors_probes=cors_probes,
        clickjacking_probes=clickjacking_probes,
        sqli_probes=sqli_probes,
        session_hijack_probes=session_hijack_probes,
        oob_server=oob_server,
        browser=browser,
    ))
    registry.register(AccessControlEngine(access_control_config))
    registry.register(LLMRagEngine(llm_rag_config))
    registry.register(MobileApiEngine(mobile_api_config))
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
    "SessionHijackProbe",
    "StoredXSSSink",
    "SSRFProbe",
    "CORSProbe",
    "ClickjackingProbe",
    "SQLiProbe",
    "AccessControlConfig",
    "AccessControlEngine",
    "AccessControlError",
    "ObjectProbe",
    "ParameterProbe",
    "RequestStep",
    "VerticalProbe",
    "WorkflowProbe",
    "SdctRunner",
    "SdctPlan",
    "WorkflowDiscovery",
    "Workflow",
    "Scenario",
    "BaselineResult",
    "Counterfactual",
    "MobileApiConfig",
    "MobileApiEngine",
    "ApiEndpoint",
    "ApiEngineError",
    "ApiInputError",
    "ApiObjectProbe",
    "ApiRoleProbe",
    "CapturedRequest",
    "DebugProbe",
    "JWTProbe",
    "OpenAPIOperation",
    "OpenAPISpec",
    "build_inventory",
    "load_openapi_file",
    "load_traffic_file",
    "parse_openapi",
    "parse_traffic",
    "LLMRagConfig",
    "LLMRagEngine",
    "LLMRagError",
    "LLMTarget",
    "LLMTenant",
    "LLMProbeProvider",
    "LLMPromptProvider",
    "LLMChatProvider",
    "MockProvider",
    "ModelRequest",
    "ModelReply",
    "ProbeOutcome",
    "ProbeResult",
    "ProviderTimeout",
    "ProviderUnavailable",
    "ProviderMalformedResponse",
    "ProviderResponseTooLarge",
    "fixture_app",
    "fixture_module",
    "fixture_target",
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
