"""Pandemonium Red — the AI-driven offensive agent (CNC 418).

Public surface kept small on purpose; the allowlist is the one thing every
other part depends on.
"""
from __future__ import annotations

from importlib.metadata import version as _v, PackageNotFoundError

from .allowlist import Allowlist
from .exceptions import PandemoniumRedError, TargetNotAllowedError
from .executor import DryRunExecutor, Executor, ExecutorError, HexStrikeExecutor, ToolResult
from .findings import ChainStep, Finding, new_id
from .gateway import AssetProfile, Gateway, GatewayError
from .orchestrator import Campaign, RoundResult
from .planner import (
    AttackAction,
    FallbackPlanner,
    LLMPlanner,
    Planner,
    RulePlanner,
    build_planner,
)
from .verify import OpenServiceVerifier, Verifier, VerifierRegistry, default_registry

__all__ = [
    "Allowlist",
    "PandemoniumRedError",
    "TargetNotAllowedError",
    "Executor",
    "DryRunExecutor",
    "HexStrikeExecutor",
    "ExecutorError",
    "ToolResult",
    "Finding",
    "ChainStep",
    "new_id",
    "Gateway",
    "AssetProfile",
    "GatewayError",
    "Campaign",
    "RoundResult",
    "Planner",
    "RulePlanner",
    "LLMPlanner",
    "FallbackPlanner",
    "build_planner",
    "AttackAction",
    "Verifier",
    "VerifierRegistry",
    "OpenServiceVerifier",
    "default_registry",
]

try:
    __version__ = _v("pandemonium-red")
except PackageNotFoundError:
    __version__ = "0.0.0+dev"
