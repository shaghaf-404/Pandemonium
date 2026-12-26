"""E05-01: per-run metering, unit economics and budget enforcement (FinOps)."""

import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

GRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(GRC))

import finops  # noqa: E402
import llm  # noqa: E402
from storage import init_db  # noqa: E402
from test_ingest_rag import FakeLLM  # noqa: E402
from test_server import GrcFixture, example  # noqa: E402


class MeteringTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.database = Path(self.tmp.name) / "grc.sqlite3"
        init_db(self.database)
        self.meter = finops.UsageMeter(self.database)

    def tearDown(self):
        self.tmp.cleanup()

    def record(self, run=None, operation="compliance_ask", **values):
        fields = {"operation": operation, "model": "m", "refs": {"exercise_run_id": run},
                  "input_tokens": 100, "output_tokens": 50, "token_source": "measured", "latency_ms": 200,
                  "status": "ok", "cost": 0.001, "cost_kind": "estimate", "local": False}
        fields.update(values)
        self.meter.record(**fields)

    def test_unit_economics_per_module_and_run(self):
        self.record("run-1")
        self.record("run-1", operation="after_action_summary", latency_ms=400, cost=0.002)
        self.record("run-2", latency_ms=300)
        report = self.meter.report()
        self.assertEqual(report["runs"], ["run-1", "run-2"])
        self.assertEqual(report["by_run"]["run-1"]["calls"], 2)
        self.assertEqual(report["by_run"]["run-1"]["input_tokens"] + report["by_run"]["run-1"]["output_tokens"], 300)
        units = {(item["run_id"], item["module"]): item for item in report["unit_economics"]}
        ask = units[("run-1", "compliance_ask")]
        self.assertEqual((ask["calls"], ask["total_tokens"], ask["estimated_cost"]), (1, 150, 0.001))
        self.assertEqual((ask["latency_ms"]["p50"], ask["latency_ms"]["avg"], ask["latency_ms"]["max"]), (200, 200.0, 200))
        summary = units[("run-1", "after_action_summary")]
        self.assertEqual(summary["latency_ms"]["avg"], 400.0)
        self.assertEqual(units[("run-2", "compliance_ask")]["calls"], 1)

    def test_unmetered_calls_stay_visible_without_a_run(self):
        self.record(None)
        report = self.meter.report()
        self.assertEqual(report["runs"], [])
        self.assertEqual([(item["run_id"], item["module"]) for item in report["unit_economics"]],
                         [(None, "compliance_ask")])

    def test_token_budget_blocks_calls(self):
        self.record("run-1")                       # 150 tokens
        with mock.patch.dict(os.environ, {"GRC_LLM_MONTHLY_TOKEN_BUDGET": "100"}):
            snapshot = llm.budget_snapshot(self.meter)
            report = self.meter.report()
        self.assertFalse(snapshot["allowed"])
        self.assertEqual(snapshot["blocking_reason"], "monthly_token_budget")
        self.assertEqual((snapshot["tokens_used_this_month"], snapshot["tokens_remaining"]), (150, 0))
        self.assertIn("Monthly token budget of 100", snapshot["message"])
        self.assertEqual(report["budget"]["warning"], "budget exhausted: LLM calls are blocked")
        self.assertEqual(report["budget"]["percent_used"], 150.0)

    def test_cost_limit_counts_external_api_estimates(self):
        self.record("run-1", cost=0.02)
        with mock.patch.dict(os.environ, {"GRC_LLM_MONTHLY_COST_LIMIT": "0.01"}):
            snapshot = llm.budget_snapshot(self.meter)
        self.assertFalse(snapshot["allowed"])
        self.assertEqual(snapshot["blocking_reason"], "monthly_cost_limit")
        self.assertEqual(snapshot["estimated_spend_this_month"], 0.02)
        self.assertEqual(snapshot["remaining_cost"], 0)

    def test_infrastructure_rate_prices_local_inference_hours(self):
        self.record("run-1", local=True, latency_ms=1_800_000, cost=None)
        with mock.patch.dict(os.environ, {"GRC_LLM_INFRA_COST_PER_HOUR": "10",
                                          "GRC_LLM_MONTHLY_COST_LIMIT": "4"}):
            snapshot = llm.budget_snapshot(self.meter)
        self.assertEqual((snapshot["local_inference_hours"], snapshot["infrastructure_estimate"]), (0.5, 5.0))
        self.assertEqual(snapshot["estimated_spend_this_month"], 5.0)
        self.assertEqual(snapshot["blocking_reason"], "monthly_cost_limit")
        with mock.patch.dict(os.environ, {"GRC_LLM_INFRA_COST_PER_HOUR": "", "GRC_LLM_MONTHLY_COST_LIMIT": ""}):
            unpriced = llm.budget_snapshot(self.meter)
        self.assertIsNone(unpriced["infrastructure_estimate"])
        self.assertTrue(unpriced["allowed"])

    def test_within_budget_is_allowed_after_warning_threshold(self):
        self.record("run-1")                       # 150 of 160 tokens
        with mock.patch.dict(os.environ, {"GRC_LLM_MONTHLY_TOKEN_BUDGET": "160"}):
            snapshot = llm.budget_snapshot(self.meter)
        self.assertTrue(snapshot["allowed"])
        self.assertEqual(snapshot["warning"], "over 80% of the monthly token budget")
        self.assertEqual(snapshot["tokens_remaining"], 10)

    def test_degradations_are_recorded_and_reported(self):
        self.meter.record_degradation(operation="compliance_ask", primary_model="primary", fallback_model="backup",
                                      reason="primary: timeout", outcome="fallback_model", refs={"exercise_run_id": "run-9"})
        report = self.meter.report()
        self.assertEqual(report["degradations"]["total"], 1)
        entry = report["degradations"]["recent"][0]
        self.assertEqual((entry["outcome"], entry["run_id"], entry["fallback_model"]),
                         ("fallback_model", "run-9", "backup"))

    def test_finops_page_renders_budget_and_unit_economics(self):
        self.record("run-1")
        self.record("run-1", operation="<script>alert(1)</script>")
        page = finops.render_page(self.meter.report())
        for text in ("AI FinOps", "Budget vs actual", "Unit economics per module and run", "run-1", "compliance_ask",
                     "Provider degradation log (E06-01)"):
            self.assertIn(text, page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)

    def test_local_calls_are_never_shown_as_free(self):
        self.record("run-1", local=True, cost=None, cost_kind=None, latency_ms=3_600_000)
        self.record("run-1", local=True, cost=None, cost_kind=None, status="cached", latency_ms=0)
        report = self.meter.report()
        self.assertFalse(report["spending"]["estimate_complete"])
        self.assertIn("local inference has no hourly rate", report["spending"]["cost_not_included"])
        self.assertEqual(report["unit_economics"][0]["unpriced_calls"], 1, "a reused answer is not an unpriced call")
        page = finops.render_page(report)
        self.assertIn("1 unpriced + local cost not included", page)
        self.record("run-3", local=True, cost=0.0, latency_ms=0)     # the shipped price list has price 0 for local models
        unit = next(u for u in self.meter.report()["unit_economics"] if u["run_id"] == "run-3")
        self.assertEqual((unit["estimated_cost"], unit["local_calls"]), (0.0, 1))
        self.assertIn('class="mono">local cost not included</td>', finops.render_page(self.meter.report()))
        self.assertIn("not included: local inference has no hourly rate", page)
        with mock.patch.dict(os.environ, {"GRC_LLM_INFRA_COST_PER_HOUR": "2"}):
            priced = self.meter.report()["spending"]
        self.assertTrue(priced["estimate_complete"])
        self.assertEqual(priced["estimated_spend_this_month"], 2.0)

    def test_the_budget_row_counts_this_month_only(self):
        self.record("run-1")
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("UPDATE ai_usage SET month = '2020-01'")
        self.record("run-2", input_tokens=7, output_tokens=3)
        page = finops.render_page(self.meter.report())
        row = page[page.index("Monthly token budget"):]
        self.assertIn('class="mono">10</td>', row[:200])


class NarrationMeteringTest(GrcFixture):
    """The after-action narrator is the one module that knows its exercise run; meter it per run."""

    def setUp(self):
        super().setUp()
        self.llm = ThreadingHTTPServer(("127.0.0.1", 0), FakeLLM)
        threading.Thread(target=self.llm.serve_forever, daemon=True).start()
        FakeLLM.behaviors = {"primary": "ok", "primary:reply": lambda facts: {"summary": "The incident was contained."},
                             "backup": "ok", "backup:reply": lambda facts: {"summary": "The incident was contained."},
                             "primary:usage": {"prompt_tokens": 120, "completion_tokens": 30}}
        FakeLLM.seen = []
        self.env = mock.patch.dict(os.environ, {"GRC_LLM_BASE_URL": f"http://127.0.0.1:{self.llm.server_port}/v1",
                                                "GRC_LLM_MODEL": "primary", "GRC_LLM_CACHE": "0",
                                                "GRC_LLM_FALLBACK_MODEL": ""})
        self.env.start()
        llm.HEALTH.update(consecutive_failures=0, last_error=None, last_ok_at=None, last_error_at=None)
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"))[0], 201)
        self.assertEqual(self.call("/api/v1/incidents", example("incident.json"))[0], 201)

    def tearDown(self):
        self.env.stop()
        self.llm.shutdown()
        self.llm.server_close()
        super().tearDown()

    def narrate(self):
        status, review = self.call("/api/v1/after-action?asset_id=WEB-01&exercise_run_id=run-0042&narrate=1")
        self.assertEqual(status, 200)
        return review

    def test_narration_is_metered_against_its_exercise_run(self):
        self.assertEqual(self.narrate()["narrative_status"], "ok")
        report = self.call("/api/v1/finops")[1]
        self.assertEqual(report["runs"], ["run-0042"])
        self.assertEqual(report["by_run"]["run-0042"]["calls"], 1)
        unit = next(item for item in report["unit_economics"]
                    if item["run_id"] == "run-0042" and item["module"] == "after_action_summary")
        self.assertEqual((unit["total_tokens"], unit["calls"]), (150, 1))
        history = [entry for entry in report["history"] if entry["run_id"] == "run-0042"]
        self.assertEqual((history[-1]["input_tokens"], history[-1]["output_tokens"]), (120, 30))
        self.assertIsNotNone(unit["latency_ms"]["p50"])

    def test_budget_blocks_narration_but_the_review_still_answers(self):
        with mock.patch.dict(os.environ, {"GRC_LLM_MONTHLY_TOKEN_BUDGET": "100"}):
            self.narrate()                                  # 150 tokens: over budget afterwards
            review = self.narrate()                         # blocked, deterministic
            report = self.call("/api/v1/finops")[1]
        self.assertTrue(review["narrative_status"].startswith("unavailable"))
        self.assertIn("budget", review["narrative_status"])
        self.assertEqual(report["history"][-1]["status"], "blocked_budget")
        self.assertEqual(report["by_run"]["run-0042"]["calls"], 2)

    def test_provider_error_uses_the_fallback_model_and_records_the_degradation(self):
        FakeLLM.behaviors["primary"] = "error"
        with mock.patch.dict(os.environ, {"GRC_LLM_FALLBACK_MODEL": "backup"}):
            review = self.narrate()
        self.assertEqual(review["narrative_status"], "ok")
        self.assertEqual(review["narrative"]["inference"]["model"], "backup")
        report = self.call("/api/v1/finops")[1]
        self.assertEqual(report["degradations"]["total"], 1)
        self.assertEqual(report["degradations"]["recent"][0]["outcome"], "fallback_model")
        self.assertEqual(report["degradations"]["recent"][0]["run_id"], "run-0042")

    def test_total_failure_degrades_to_rules_without_an_error(self):
        FakeLLM.behaviors["primary"] = "error"
        review = self.narrate()
        self.assertTrue(review["narrative_status"].startswith("unavailable"))
        report = self.call("/api/v1/finops")[1]
        self.assertEqual(report["degradations"]["recent"][0]["outcome"], "deterministic_rules")
        self.assertEqual(report["failed_calls"], 1)      # retries are aggregated into one metered failure

    def test_primary_retry_success_is_recorded_as_recovered(self):
        FakeLLM.behaviors["primary"] = "error"
        review = self.narrate()
        self.assertTrue(review["narrative_status"].startswith("unavailable"))
        calls = [body for body in FakeLLM.seen if body["model"] == "primary"]
        self.assertEqual(len(calls), 1 + llm.retries())  # the bounded retry queue tried again

    def test_finops_admin_page_is_served(self):
        self.narrate()
        with __import__("urllib.request", fromlist=["request"]).urlopen(self.base + "/finops") as response:
            page = response.read().decode()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers["Content-Type"], "text/html; charset=utf-8")
        self.assertIn("AI FinOps: metering, unit economics and budgets (E05-01)", page)
        self.assertIn("run-0042", page)
        self.assertIn("Budget vs actual", page)


if __name__ == "__main__":
    unittest.main()
