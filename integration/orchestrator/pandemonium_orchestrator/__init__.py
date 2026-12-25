"""E08 closed-loop exercise orchestrator.

The package deliberately contains no Red, Blue or GRC implementation code. It
drives those systems through the contracts in ``contracts/schemas`` and GRC's
documented REST API, and keeps an append-only audit ledger of every step.
"""

from .client import CircuitOpen, PeerRejected, PeerUnavailable, ResilientClient
from .orchestrator import Orchestrator, OrchestratorResult

__all__ = [
    "CircuitOpen",
    "Orchestrator",
    "OrchestratorResult",
    "PeerRejected",
    "PeerUnavailable",
    "ResilientClient",
]
__version__ = "0.1.0"
