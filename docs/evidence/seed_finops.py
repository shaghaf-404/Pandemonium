#!/usr/bin/env python3
"""Create deterministic synthetic E05 FinOps rows and exercise one blocked call.

This helper is documentation support for docs/evidence/verification-and-finops.md.
It imports the real GRC modules, writes only to a throwaway SQLite database, and
uses no network, credentials, or real billing data.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

GRC = Path(__file__).resolve().parents[2] / "grc"
sys.path.insert(0, str(GRC))

import finops  # noqa: E402
import llm  # noqa: E402
from storage import init_db  # noqa: E402

ROWS = (
    # run_id, operation, input, output, latency_ms, cost, local
    ("run-0041", "compliance_ask", 400, 200, 180, 0.030, False),
    ("run-0041", "after_action_summary", 150, 100, 240, 0.012, False),
    ("run-0042", "compliance_ask", 100, 50, 210, 0.006, False),
    ("run-0042", "summarize_document", 200, 100, 1_800_000, None, True),
)


def seed(database: Path) -> None:
    init_db(database)
    meter = finops.UsageMeter(database)
    for run_id, operation, input_tokens, output_tokens, latency_ms, cost, local in ROWS:
        meter.record(
            operation=operation,
            model="synthetic-model",
            refs={"exercise_run_id": run_id},
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            token_source="measured",
            latency_ms=latency_ms,
            status="ok",
            cost=cost,
            cost_kind="synthetic-estimate",
            local=local,
        )


def blocked(database: Path) -> None:
    """Exercise the pre-call gate; the meter records blocked_budget."""
    os.environ.update({
        "GRC_LLM_MONTHLY_TOKEN_BUDGET": "100",
        "GRC_LLM_MONTHLY_COST_LIMIT": "10",
        "GRC_LLM_INFRA_COST_PER_HOUR": "10",
        "GRC_LLM_BASE_URL": "http://127.0.0.1:9/v1",
        "GRC_LLM_MODEL": "synthetic-model",
        "GRC_LLM_CACHE": "0",
    })
    llm.DEFAULT_METER = finops.UsageMeter(database)
    try:
        llm.complete_json(
            "Synthetic FinOps evidence.", "Return JSON.",
            meter=llm.DEFAULT_METER, operation="compliance_ask",
            refs={"exercise_run_id": "run-0043"},
        )
    except llm.LLMError as exc:
        print(f"blocked as expected: {exc}")
    else:
        raise SystemExit("expected the synthetic token budget to block the call")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--blocked", action="store_true",
                        help="only trigger and meter one blocked call")
    args = parser.parse_args()
    if args.blocked:
        blocked(args.db)
    else:
        seed(args.db)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
