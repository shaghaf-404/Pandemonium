"""AI status, local-only endpoint rules, FinOps separation and dependency diagnostics."""

import json
import os
import re
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import diagnostics  # noqa: E402
import llm  # noqa: E402
from test_server import GrcFixture  # noqa: E402

NO_LLM = {"GRC_LLM_BASE_URL": "", "GRC_LLM_MODEL": ""}


class FakeModels(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/v1/models":
            body = json.dumps({"data": [{"id": "synthetic-model"}]}).encode()
            self.send_response(200)
        else:
            body = b"{}"
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()

    def log_message(self, *args):
        pass


class OperationsTest(GrcFixture):
    get = GrcFixture.call

    def setUp(self):
        super().setUp()
        self.fake = ThreadingHTTPServer(("127.0.0.1", 0), FakeModels)
        threading.Thread(target=self.fake.serve_forever, daemon=True).start()
        self.addCleanup(self.fake.server_close)
        self.addCleanup(self.fake.shutdown)
        self.model_url = f"http://127.0.0.1:{self.fake.server_port}/v1"

    def env(self, **values):
        return mock.patch.dict(os.environ, values)

    def test_status_without_a_model_is_offline_and_says_fallback(self):
        with self.env(**NO_LLM):
            status = self.get("/api/v1/ai/status?probe=1")[1]
        self.assertEqual((status["state"], status["fallback_active"], status["active_model"]), ("offline", True, None))
        self.assertIn("not from a language model", status["fallback_note"])

    def test_probe_distinguishes_installed_and_missing_models(self):
        for model, state in (("synthetic-model", "online"), ("missing-model", "offline")):
            with self.env(GRC_LLM_BASE_URL=self.model_url, GRC_LLM_MODEL=model):
                status = self.get("/api/v1/ai/status?probe=1")[1]
            self.assertEqual((status["state"], status["deployment"]), (state, "local"))

    def test_only_this_machine_counts_as_local(self):
        self.assertTrue(llm.is_local("http://host.docker.internal:11434/v1"))
        self.assertFalse(llm.is_local("http://host.docker.internal.evil.test/v1"))
        with self.env(GRC_LLM_BASE_URL="https://api.example.test/v1", GRC_LLM_MODEL="m", GRC_LLM_ALLOW_REMOTE="0"):
            with self.assertRaisesRegex(llm.LLMError, "ALLOW_REMOTE"):
                llm.complete_json("s", "u")

    def test_redirects_are_not_followed(self):
        self.get("/api/v1/health")      # the server's meter now records into this test's database
        with self.env(GRC_LLM_BASE_URL=self.model_url, GRC_LLM_MODEL="synthetic-model", GRC_LLM_FALLBACK_MODEL=""):
            with self.assertRaisesRegex(llm.LLMError, "302"):
                llm.complete_json("s", "u")
        usage = self.get("/api/v1/finops")[1]
        self.assertEqual((usage["failed_calls"], usage["total_tokens"]), (1, 0))

    def test_spending_never_calls_unknown_infrastructure_free(self):
        with self.env(GRC_LLM_INFRA_COST_PER_HOUR=""):
            spending = self.get("/api/v1/finops")[1]["spending"]
        self.assertIsNone(spending["infrastructure_estimate"])
        self.assertIsNone(spending["provider_reported_cost"])
        self.assertIn("not free", spending["infrastructure_basis"])

    def test_diagnostics_report_missing_ocr_with_an_action(self):
        status, report = self.get("/api/v1/diagnostics")
        self.assertEqual(status, 200)
        self.assertIn("ocr_languages_installed", report)
        with mock.patch.object(diagnostics, "languages", return_value=["osd"]):
            missing = diagnostics.report()
        self.assertFalse(missing["ocr_available"])
        self.assertEqual(missing["ocr_languages_missing"], ["eng"])
        self.assertTrue(any("eng" in action for action in missing["actions"]))

    def test_english_is_the_only_ocr_language_needed(self):
        with mock.patch.object(diagnostics, "languages", return_value=["eng"]):
            report = diagnostics.report()
        self.assertTrue(report["ocr_available"])
        self.assertEqual(report["ocr_languages_missing"], [])
        self.assertEqual(diagnostics.ingest.LIMITS["ocr_langs"], "eng")


class ConfigurationTests(unittest.TestCase):
    def test_code_compose_and_example_file_share_defaults(self):
        """One value per setting: the example file, Docker Compose and the code must not disagree."""
        root = Path(__file__).resolve().parents[1]
        example = dict(line.split("=", 1) for line in (root / ".env.example").read_text(encoding="utf-8").splitlines()
                       if line.startswith("GRC_"))
        compose = dict(re.findall(r"^\s+(GRC_\w+): \$\{\1:-(.*)\}$",
                                  (root / "docker-compose.yml").read_text(encoding="utf-8"), re.M))
        self.assertEqual(set(example), set(compose))
        for name, value in compose.items():
            if name != "GRC_LLM_BASE_URL":  # inside a container the host has another name
                self.assertEqual(example[name], value, name)
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(llm.timeout_seconds(), float(example["GRC_LLM_TIMEOUT_SEC"]))
            self.assertEqual(llm.document_seconds(), float(example["GRC_LLM_DOCUMENT_SEC"]))


if __name__ == "__main__":
    unittest.main()
