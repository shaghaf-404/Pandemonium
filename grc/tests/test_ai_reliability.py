"""The local model under pressure: deadlines, retries, limits, metering and what the pages show (E05-01, E06-01, M08-02).

No model is used. ``llm.call`` is replaced where only its result matters; the measurements with a real local model are
in docs/GRC_AI_Retrieval_and_FinOps_Review.md.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

GRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(GRC))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import finops  # noqa: E402
import llm  # noqa: E402
import quality  # noqa: E402
import standards_engine  # noqa: E402
from storage import init_db  # noqa: E402
from test_server import GrcFixture, example  # noqa: E402

GOOD = ('{"claims": []}', {"prompt_tokens": 100, "completion_tokens": 20}, False)
CLEAN = {"GRC_LLM_PROVIDER": "ollama", "GRC_LLM_BASE_URL": "http://127.0.0.1:9/v1", "GRC_LLM_MODEL": "small", "GRC_LLM_CACHE": "0",
         "GRC_LLM_FALLBACK_MODEL": "", "GRC_LLM_MONTHLY_TOKEN_BUDGET": "", "GRC_LLM_MONTHLY_COST_LIMIT": "",
         "GRC_LLM_INFRA_COST_PER_HOUR": "", "GRC_LLM_TIMEOUT_SEC": "", "GRC_LLM_RETRIES": "", "GRC_LLM_MAX_OUTPUT_TOKENS": "",
         "GRC_LLM_ALLOW_REMOTE": "", "GRC_LLM_API_KEY": ""}


def http_error(code):
    return urllib.error.HTTPError("http://127.0.0.1", code, "error", {}, None)


class Metered(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = Path(self.tmp.name) / "grc.sqlite3"
        init_db(self.database)
        self.meter = finops.UsageMeter(self.database)
        environment = mock.patch.dict(os.environ, CLEAN)
        environment.start()
        self.addCleanup(environment.stop)

    def ask(self, *results, **options):
        """One question to a model that gives these results in turn. Returns the reply or the error, and the calls made."""
        with mock.patch.object(llm, "call", side_effect=list(results)) as call:
            try:
                return llm.complete_json("system", "user", meter=self.meter, operation="compliance_ask", **options), call
            except llm.LLMError as exc:
                return exc, call

    def statuses(self):
        return [h["status"] for h in self.meter.report()["history"]]


class RequestTest(Metered):
    def test_a_timeout_is_not_repeated(self):
        """A retry after a timeout asks the same slow model the same question; it only doubled the wait."""
        error, call = self.ask(TimeoutError("timed out"), GOOD)
        self.assertIsInstance(error, llm.LLMError)
        self.assertEqual((call.call_count, self.statuses()), (1, ["timeout"]))

    def test_a_refused_request_is_not_repeated_but_a_server_error_is(self):
        self.assertEqual(self.ask(http_error(404), GOOD)[1].call_count, 1)
        reply, call = self.ask(http_error(503), GOOD)
        self.assertEqual((reply, call.call_count), ({"claims": []}, 2))
        self.assertEqual(self.statuses(), ["error", "ok"])           # one row for each question, not for each attempt

    def test_retries_and_fallback_share_one_deadline(self):
        def slow_error(*args, **kwargs):
            time.sleep(0.3)
            raise http_error(500)
        with mock.patch.dict(os.environ, {"GRC_LLM_FALLBACK_MODEL": "backup", "GRC_LLM_RETRIES": "3"}), \
                mock.patch.object(llm, "call", side_effect=slow_error) as call:
            started = time.monotonic()
            with self.assertRaises(llm.LLMError):
                llm.complete_json("s", "u", timeout=1.2, meter=self.meter)
        self.assertLess(time.monotonic() - started, 2)
        self.assertLess(call.call_count, 4)
        self.assertTrue(all(c.args[4] <= 1.2 for c in call.call_args_list))

    def test_output_is_limited_and_the_schema_goes_to_ollama_only(self):
        sent = []

        class Answer:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return json.dumps({"choices": [{"message": {"content": "{}"}, "finish_reason": "length"}]}).encode()

        client = SimpleNamespace(open=lambda request, timeout: sent.append(json.loads(request.data)) or Answer())
        with mock.patch.object(llm, "opener", lambda base: client):
            cut = llm.call("http://127.0.0.1:11434/v1", "m", "s", "u", 5, {"type": "object"}, 320)[2]
            with mock.patch.dict(os.environ, {"GRC_LLM_PROVIDER": "openai-compatible", "GRC_LLM_MAX_OUTPUT_TOKENS": "200"}):
                llm.call("http://127.0.0.1:11434/v1", "m", "s", "u", 5, {"type": "object"}, 320)
        self.assertTrue(cut)
        self.assertEqual([(b["max_tokens"], b["response_format"]["type"]) for b in sent], [(320, "json_schema"), (200, "json_object")])

    def test_a_cut_off_answer_is_metered_but_never_used(self):
        error, _ = self.ask(('{"claims": [', {"prompt_tokens": 100, "completion_tokens": 320}, True))
        self.assertIn("cut off", str(error))
        report = self.meter.report()
        self.assertEqual((report["output_tokens"], report["outcomes"]["invalid_output"]), (320, 1))

    def test_the_same_question_asked_twice_at_once_runs_once(self):
        def answer(*args, **kwargs):
            time.sleep(0.3)
            return GOOD
        with mock.patch.dict(os.environ, {"GRC_LLM_CACHE": "1"}), mock.patch.dict(llm.CACHE, clear=True), \
                mock.patch.object(llm, "call", side_effect=answer) as call:
            threads = [threading.Thread(target=llm.complete_json, args=("s", "u"), kwargs={"meter": self.meter}) for _ in range(3)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual(call.call_count, 1)
        report = self.meter.report()
        self.assertEqual((report["successful_calls"], report["cached_calls"], report["input_tokens"]), (1, 2, 100))

    def test_a_busy_model_is_reported_and_costs_nothing(self):
        with mock.patch.dict(os.environ, {"GRC_LLM_TIMEOUT_SEC": "1"}), llm.LOCAL_TURN:
            error, call = self.ask(GOOD)
        self.assertIn("busy", str(error))
        self.assertEqual((call.call_count, self.statuses()), (0, ["busy"]))
        self.assertEqual(self.meter.report()["failed_calls"], 1)
        self.assertEqual(self.meter.month_local_hours(), 0)


class MappingTest(Metered):
    CLAUSES = [{"clause_id": f"c{i}", "text": f"Audit logs must be retained for a minimum of {i + 2} years."} for i in range(4)]

    def map(self, answer, limit="90"):
        clock = SimpleNamespace(now=0.0)
        calls = []

        def complete(system, user, **options):
            calls.append({"user": json.loads(user), **options})
            seconds, value = answer
            allowed = options["timeout"]
            clock.now += min(seconds, allowed)
            if seconds > allowed:
                raise llm.LLMError("LLM call failed: small: timeout: timed out")
            reply = llm.Reply(value)
            reply.run = {"cached": False, "model": "small"}
            return reply
        with mock.patch.object(standards_engine, "time", SimpleNamespace(monotonic=lambda: clock.now)), \
                mock.patch.object(llm, "complete_json", complete), mock.patch.dict(os.environ, {"GRC_LLM_DOCUMENT_SEC": limit}):
            report = standards_engine.map_document(standards_engine.Corpus(), self.CLAUSES, "doc", ["PCIDSS", "ISO27001"], use_llm=True)
        return report, calls

    def test_a_clause_that_cannot_finish_is_not_started(self):
        report, calls = self.map((40, {"mappings": []}))
        self.assertEqual(len(calls), 2)             # 80 of 90 seconds are used; a third call could only time out
        self.assertEqual((report["engine"]["ai_clauses"], report["engine"]["ai_skipped_by_time_limit"]), (2, 2))
        self.assertEqual(report["engine"]["llm_errors"], [])

    def test_after_a_timeout_the_rules_map_the_rest(self):
        report, calls = self.map((500, {"mappings": []}))
        self.assertEqual((len(calls), len(report["engine"]["llm_errors"])), (1, 1))
        self.assertTrue(all(r["mappings"] and r["mappings"][0]["method"] == "retrieval_heuristic" for r in report["requirements"]))

    def test_only_related_controls_are_sent_and_the_reply_is_bounded(self):
        _, calls = self.map((1, {"mappings": []}))
        candidates = calls[0]["user"]["candidates"]
        allowed = calls[0]["schema"]["properties"]["mappings"]["items"]["properties"]["control_id"]["enum"]
        self.assertEqual([c["control_id"] for c in candidates], allowed)
        self.assertIn("PCIDSS:10.5.1", allowed)
        corpus = standards_engine.Corpus()
        wanted = set(standards_engine.concepts_in(self.CLAUSES[0]["text"]))
        self.assertTrue(all(wanted & set(corpus.controls[c]["concepts"]) for c in allowed))
        self.assertEqual(calls[0]["max_tokens"], standards_engine.MAPPING_OUTPUT_TOKENS)

    def test_rules_judge_the_controls_a_full_list_had_no_room_for(self):
        quote = "Audit logs must be retained"
        full = {"mappings": [{"control_id": c, "relationship": "overlapping", "rationale": "Both keep audit logs.", "evidence_quote": quote}
                             for c in ("PCIDSS:10.5.1", "PCIDSS:NONE")]}
        report, _ = self.map((1, full))
        methods = {m["method"] for m in report["requirements"][0]["mappings"]}
        controls = [m["control_id"] for m in report["requirements"][0]["mappings"]]
        self.assertIn("retrieval_heuristic", methods)
        self.assertGreater(len(methods), 1)
        self.assertEqual(len(controls), len(set(controls)))


class AccountingTest(Metered):
    def record(self, status="ok", local=True, cost=None, incident=None, latency=3_600_000):
        self.meter.record(operation="after_action_summary", model="m", refs={"incident": incident}, input_tokens=100, output_tokens=50,
                          token_source="measured", latency_ms=latency, status=status, cost=cost, cost_kind=None, local=local)

    def test_a_timeout_used_the_computer(self):
        self.record()
        self.record("timeout")
        self.record("cached", latency=0)
        self.assertEqual(self.meter.month_local_hours(), 2)
        with mock.patch.dict(os.environ, {"GRC_LLM_INFRA_COST_PER_HOUR": "0.05"}):
            self.assertEqual(llm.budget_snapshot(self.meter)["infrastructure_estimate"], 0.1)

    def test_unknown_cost_stays_unknown(self):
        self.record()
        for rate in ("", "0", "abc", "-1", "inf"):
            with self.subTest(rate), mock.patch.dict(os.environ, {"GRC_LLM_INFRA_COST_PER_HOUR": rate, "GRC_LLM_MONTHLY_COST_LIMIT": "5"}):
                snapshot, spending = llm.budget_snapshot(self.meter), self.meter.report()["spending"]
                self.assertIsNone(snapshot["infrastructure_estimate"])
                self.assertIn("does not cover everything", snapshot["warning"])
                self.assertFalse(spending["estimate_complete"])
        self.assertEqual(self.meter.month_unpriced_calls(), 0)      # a local call has no API price to be missing
        self.record(local=False)
        self.assertEqual(self.meter.month_unpriced_calls(), 1)

    def test_a_limit_that_cannot_be_read_is_reported(self):
        for name in ("GRC_LLM_MONTHLY_TOKEN_BUDGET", "GRC_LLM_MONTHLY_COST_LIMIT", "GRC_LLM_INFRA_COST_PER_HOUR"):
            with self.subTest(name), mock.patch.dict(os.environ, {name: "50k"}):
                snapshot = llm.budget_snapshot(self.meter)
                self.assertIn(name, snapshot["warning"])
                self.assertTrue(snapshot["allowed"])

    def test_the_cost_limit_blocks_local_inference_that_has_a_rate(self):
        self.record()
        with mock.patch.dict(os.environ, {"GRC_LLM_INFRA_COST_PER_HOUR": "2", "GRC_LLM_MONTHLY_COST_LIMIT": "1"}):
            error, call = self.ask(GOOD)
        self.assertIn("spending limit", str(error))
        self.assertEqual((call.call_count, self.statuses()[-1]), (0, "blocked_budget"))

    def test_a_call_about_two_incidents_is_listed_under_each(self):
        self.record(incident="inc-1,inc-2")
        report = self.meter.report()
        self.assertEqual({k: (v["calls"], v["shared_calls"]) for k, v in report["by_incident"].items()}, {"inc-1": (1, 1), "inc-2": (1, 1)})
        self.assertEqual(report["calls"], 1)

    def test_a_call_that_ran_is_not_yet_a_supported_answer(self):
        self.record()
        self.record()
        self.meter.record_outcome("compliance_ask", "supported")
        self.meter.record_outcome("compliance_ask", "abstained", "model_abstained")
        report = self.meter.report()
        self.assertEqual(report["successful_calls"], 2)
        self.assertEqual((report["outcomes"]["supported"], report["outcomes"]["replies"], report["outcomes"]["supported_rate"]), (1, 2, 0.5))
        self.assertIsNone(finops.UsageMeter(self.empty()).outcomes()["supported_rate"])

    def empty(self):
        database = Path(self.tmp.name) / "empty.sqlite3"
        init_db(database)
        return database


class UsageReferenceTest(GrcFixture):
    """A question may be metered against a run or an incident, but only one that GRC has recorded."""

    def setUp(self):
        super().setUp()
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"))[0], 201)
        self.assertEqual(self.call("/api/v1/incidents", example("incident.json"))[0], 201)

    def ask(self, **refs):
        return self.call("/api/v1/compliance/ask", {"question": "How long must audit logs be retained?", **refs})

    def test_recorded_ids_reach_the_metering(self):
        environment = {**CLEAN, "GRC_LLM_MONTHLY_TOKEN_BUDGET": ""}
        with mock.patch.dict(os.environ, environment), mock.patch.object(llm, "call", return_value=GOOD):
            self.assertEqual(self.ask(incident_id="inc-0042")[0], 200)
        report = self.call("/api/v1/finops")[1]
        self.assertEqual((list(report["by_run"]), list(report["by_incident"])), (["run-0042"], ["inc-0042"]))
        self.assertEqual((report["successful_calls"], report["outcomes"]["abstained"]), (1, 1))

    def test_unknown_ids_are_refused(self):
        for refs in ({"exercise_run_id": "run-9999"}, {"incident_id": "inc-9999"},
                     {"incident_id": "inc-0042", "exercise_run_id": "run-9999"}):
            with self.subTest(refs):
                self.assertEqual(self.ask(**refs)[0], 422)

    def test_the_old_request_still_works(self):
        self.assertEqual(self.ask()[0], 200)


class PageTest(unittest.TestCase):
    page = (GRC / "dashboard.html").read_text(encoding="utf-8")

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_the_dashboard_script_is_valid(self):
        """One missing bracket leaves the whole page empty while every API test still passes."""
        for script in re.findall(r"<script>(.*?)</script>", self.page, re.S):
            result = subprocess.run(["node", "--check", "-"], input=script, capture_output=True, text=True, encoding='utf-8', timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_finops_tables_fit_their_card(self):
        start = self.page.index("Unit economics per module and run")
        block = self.page[self.page.rindex("tiles([[f.calls", 0, start):self.page.index("\n", self.page.index('wideCard("History"'))]
        self.assertEqual(len(re.findall(r"(?<!fit\()\btable\(", block)), 0, "a FinOps table is not wrapped in fit()")
        self.assertIn("container-type: inline-size", self.page)

    def test_the_gate_table_says_what_exercises_each_gate(self):
        self.assertEqual({g["gate"] for g in quality.config()}, set(quality.EXERCISED_BY))
        self.assertIn("Blue", quality.EXERCISED_BY["xai_completeness"])


class DeploymentTest(unittest.TestCase):
    def read(self, name):
        return (GRC / name).read_text(encoding="utf-8")

    def test_limits_are_documented_but_switched_off(self):
        text = self.read(".env.example")
        for name in ("GRC_LLM_MONTHLY_TOKEN_BUDGET", "GRC_LLM_MONTHLY_COST_LIMIT", "GRC_LLM_INFRA_COST_PER_HOUR"):
            with self.subTest(name):
                self.assertIn(name, text)
                self.assertEqual(re.findall(rf"^{name}=\S+", text, re.M), [])      # an example value must not act by itself
                self.assertIn(name, self.read("docker-compose.yml"))

    def test_the_model_stays_loaded_between_questions(self):
        for name in ("compose.ai.yml", "compose.platform.yml"):
            self.assertIn("OLLAMA_KEEP_ALIVE", self.read(name))

    def test_the_verification_procedure_runs(self):
        result = subprocess.run([sys.executable, str(GRC / "tools" / "verify_ai_controls.py")], capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("FAILED", result.stdout)


if __name__ == "__main__":
    unittest.main()
