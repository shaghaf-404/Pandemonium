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
from .budget import BudgetExceeded, RequestBudget
from .context import ApplicationContext, Endpoint, Form
from .evidence import CATEGORY_META, meta_for, to_finding
from .http import HttpClient, Response, ResponseParser
from .oob import Interaction, OOBServer
from .session import AuthContext, SessionManager, SyntheticAccount

__all__ = [
    "TestEngine",
    "TestResult",
    "TestStatus",
    "VulnCategory",
    "Hypothesis",
    "Evidence",
    "EngineRegistry",
    "new_test_id",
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
