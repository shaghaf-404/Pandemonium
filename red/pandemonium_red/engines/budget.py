"""Request budgets and throttling (M03-04).

A single place that caps how much traffic Red may generate in a run, overall
and per target, and optionally throttles the rate. Every request through the
shared HTTP client spends from the budget, so a run can never loop unbounded
or hammer a lab host.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..exceptions import PandemoniumRedError


class BudgetExceeded(PandemoniumRedError):
    """Raised when a run would exceed its request budget."""

    def __init__(self, scope: str, limit: int) -> None:
        super().__init__(f"request budget exceeded for {scope} (limit {limit})")
        self.scope = scope
        self.limit = limit


@dataclass
class RequestBudget:
    """Caps total and per-target requests, with optional throttling."""

    max_requests: int = 500
    per_target: int = 200
    min_interval: float = 0.0  # seconds to wait between requests (0 = no throttle)

    used: int = 0
    _per_target_used: dict = field(default_factory=dict)
    _last_request_at: float | None = None

    def spend(self, target: str, cost: int = 1, _sleep=time.sleep, _now=time.monotonic) -> None:
        """Account for ``cost`` requests against ``target``; raise if over budget."""
        if self.used + cost > self.max_requests:
            raise BudgetExceeded("run", self.max_requests)
        current = self._per_target_used.get(target, 0)
        if current + cost > self.per_target:
            raise BudgetExceeded(target, self.per_target)

        if self.min_interval > 0 and self._last_request_at is not None:
            wait = self.min_interval - (_now() - self._last_request_at)
            if wait > 0:
                _sleep(wait)

        self.used += cost
        self._per_target_used[target] = current + cost
        self._last_request_at = _now()

    def remaining(self) -> int:
        return max(0, self.max_requests - self.used)

    def remaining_for(self, target: str) -> int:
        return max(0, self.per_target - self._per_target_used.get(target, 0))
