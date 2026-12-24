"""AI FinOps: token, cost and latency records for every LLM call (SRS E05-01)."""

import os
import sqlite3
from contextlib import closing

import llm
from common import now


class UsageMeter:
    """Records every LLM call for FinOps (SRS E05-01) in the GRC database."""

    def __init__(self, database):
        self.database = database

    def record(self, operation, model, refs, input_tokens, output_tokens, token_source, latency_ms, status, cost,
               cost_kind, local=False):
        refs = refs or {}
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute(
                "INSERT INTO ai_usage (at, month, operation, model, document, incident, input_tokens, output_tokens, "
                "token_source, latency_ms, status, cost, cost_kind, local) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (now(), now()[:7], operation, model, refs.get("document"), refs.get("incident"), input_tokens,
                 output_tokens, token_source, latency_ms, status, cost, cost_kind, int(local)))

    def month_tokens(self, month=None):
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM ai_usage WHERE month = ?",
                             (month or now()[:7],)).fetchone()
        return row[0]

    def month_cost(self):
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT COALESCE(SUM(cost), 0) FROM ai_usage WHERE month = ?", (now()[:7],)).fetchone()
        return row[0]

    def spending(self, calls):
        """Where money could go, keeping estimates, local use and unknowns apart."""
        answered = [c for c in calls if c["status"].startswith("ok")]
        local = [c for c in answered if c["local"]]
        external = [c for c in answered if not c["local"]]
        hours = sum(c["latency_ms"] for c in local) / 3_600_000
        try:
            rate = float(os.environ.get("GRC_LLM_INFRA_COST_PER_HOUR") or "")
        except ValueError:
            rate = None
        limit = llm.cost_limit()
        spent = self.month_cost()
        return {
            "provider_reported_cost": None,
            "external_api_estimated_cost": round(sum(c["cost"] or 0 for c in external), 6),
            "external_unpriced_calls": sum(1 for c in external if c["cost"] is None),
            "local_inference_calls": len(local), "local_inference_hours": round(hours, 6),
            "infrastructure_estimate": None if rate is None else round(rate * hours, 6),
            "infrastructure_basis": ("unknown: set GRC_LLM_INFRA_COST_PER_HOUR to estimate it; local inference is not free"
                                     if rate is None else f"{rate} per inference hour (operator-supplied rate)"),
            "monthly_cost_limit": limit or None, "estimated_spend_this_month": spent,
            "limit_percent_used": round(100 * spent / limit, 1) if limit else None,
        }

    def report(self):
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute("SELECT at, month, operation, model, document, incident, input_tokens, output_tokens, "
                              "token_source, latency_ms, status, cost, cost_kind, local FROM ai_usage ORDER BY seq").fetchall()
        keys = ("at", "month", "operation", "model", "document", "incident", "input_tokens", "output_tokens",
                "token_source", "latency_ms", "status", "cost", "cost_kind", "local")
        calls = [dict(zip(keys, row)) for row in rows]

        def group(field):
            out = {}
            for call in calls:
                key = call[field]
                if key is None:
                    continue
                item = out.setdefault(key, {"calls": 0, "input_tokens": 0, "output_tokens": 0, "estimated_cost": 0.0,
                                            "cost_unpriced_calls": 0, "measured_token_calls": 0})
                item["calls"] += 1
                item["input_tokens"] += call["input_tokens"]
                item["output_tokens"] += call["output_tokens"]
                item["measured_token_calls"] += call["token_source"] == "measured"
                if call["cost"] is None:
                    item["cost_unpriced_calls"] += 1
                else:
                    item["estimated_cost"] = round(item["estimated_cost"] + call["cost"], 6)
            return out

        latencies = sorted(c["latency_ms"] for c in calls if c["status"].startswith("ok"))

        def pct(p):
            return latencies[min(len(latencies) - 1, int(round(p * (len(latencies) - 1))))] if latencies else None

        month_tokens = self.month_tokens()
        cap = llm.budget()
        return {
            "calls": len(calls), "successful_calls": sum(1 for c in calls if c["status"].startswith("ok")),
            "failed_calls": sum(1 for c in calls if c["status"] in ("error", "timeout")),
            "cached_calls": sum(1 for c in calls if c["status"] == "cached"),
            "blocked_calls": sum(1 for c in calls if c["status"] == "blocked_budget"),
            "input_tokens": sum(c["input_tokens"] for c in calls), "output_tokens": sum(c["output_tokens"] for c in calls),
            "total_tokens": sum(c["input_tokens"] + c["output_tokens"] for c in calls),
            "spending": self.spending(calls),
            "by_operation": group("operation"), "by_document": group("document"), "by_incident": group("incident"),
            "by_month": group("month"), "by_model": group("model"),
            "latency_ms": {"p50": pct(0.5), "p95": pct(0.95), "max": latencies[-1] if latencies else None,
                           "samples": len(latencies)},
            "budget": {"monthly_token_budget": cap or None, "used_this_month": month_tokens,
                       "percent_used": round(100 * month_tokens / cap, 1) if cap else None,
                       "warning": (None if not cap else "budget exhausted: LLM calls are blocked" if month_tokens >= cap
                                   else "over 80% of the monthly token budget" if month_tokens >= 0.8 * cap else None)},
            "history": calls[-100:],
            "notes": "Tokens are 'measured' when the provider returned usage, otherwise 'estimated' (chars/4). "
                     "Costs are estimates from config/llm_pricing.json; unpriced models report no cost.",
        }
