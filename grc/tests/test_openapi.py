"""The OpenAPI document covers every route the server handles (SRS DEP-01, M01)."""

import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import openapi  # noqa: E402
import policies  # noqa: E402
import server  # noqa: E402
from test_server import GrcFixture  # noqa: E402

GRC = Path(__file__).resolve().parent.parent


def routes():
    handler = server.Handler
    return set(handler.GET_ROUTES), handler.CALCULATIONS.keys() | handler.WRITES.keys()


class OpenApiTest(unittest.TestCase):
    def test_every_route_is_documented(self):
        spec = openapi.build()
        gets, posts = routes()
        documented_get = {p for p, ops in spec["paths"].items() if "get" in ops}
        documented_post = {p for p, ops in spec["paths"].items() if "post" in ops}
        self.assertEqual(gets - documented_get, set())
        self.assertEqual(posts - documented_post, set())
        self.assertEqual(spec["openapi"], "3.0.3")

    def test_contract_schemas_are_embedded_without_draft07_keywords(self):
        spec = openapi.build()
        refs, problems = [], []

        def walk(node):
            if isinstance(node, dict):
                for key in ("$schema", "$id", "const", "definitions"):
                    if key in node:
                        problems.append(key)
                if isinstance(node.get("type"), list):
                    problems.append(f"type list {node['type']}")
                if "$ref" in node:
                    refs.append(node["$ref"])
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)
        walk(spec)
        self.assertEqual(problems, [])
        self.assertTrue(all(ref.startswith("#/components/schemas/") for ref in refs))
        self.assertTrue(set(r.rsplit("/", 1)[-1] for r in refs) <= set(spec["components"]["schemas"]))
        for name in ("AssetProfile", "Finding", "Incident", "Treatment", "SarifLog", "Error"):
            self.assertIn(name, spec["components"]["schemas"])

    def test_committed_yaml_matches_the_generator(self):
        committed = yaml.safe_load((GRC / "docs/openapi.yaml").read_text())
        self.assertEqual(committed, openapi.build(), "run: python grc/openapi.py > grc/docs/openapi.yaml")


class DashboardContractTest(unittest.TestCase):
    """The dashboard offers its pages in eight groups and calls only documented endpoints."""

    PAGES = ("overview", "assets", "register", "assessment", "threats", "frameworks", "upload", "mapping",
             "gaps", "conflicts", "policies", "optimizer", "approvals", "bia", "recovery", "sla", "incidents", "timeline", "breach",
             "aar", "ai", "finops", "audit")

    def setUp(self):
        self.page = (GRC / "dashboard.html").read_text(encoding="utf-8")

    def test_all_pages_are_defined_in_eight_groups(self):
        block = self.page[self.page.index("const PAGES = {"):self.page.index("let clockData")]
        defined = re.findall(r"^  ([a-z]+): \{ title:", block, flags=re.M)
        self.assertEqual(tuple(defined), self.PAGES)
        groups = dict.fromkeys(re.findall(r'^  [a-z]+: \{ title: "[^"]+", group: "([^"]+)"', block, flags=re.M))
        self.assertEqual(list(groups), [
            "Executive Overview", "Assets and Risk Management", "Compliance and Regulatory Intelligence",
            "Risk Treatment and Approvals", "Business Impact and Resilience", "Incidents and After-Action Reviews",
            "AI Governance and FinOps", "Administration and Audit Logs"])

    def test_policy_topics_match_the_generator(self):
        listed = json.loads(re.search(r"const POLICY_TOPICS = (\[.*?\]);", self.page)[1])
        self.assertEqual(listed, sorted(policies.TOPICS))

    @unittest.skipUnless(shutil.which("node"), "Node.js is needed to check the script")
    def test_dashboard_script_has_valid_syntax(self):
        # One missing bracket in the timeline page stopped the whole dashboard, and every API test still passed.
        script = "\n".join(re.findall(r"<script[^>]*>(.*?)</script>", self.page, flags=re.S))
        self.assertTrue(script)
        result = subprocess.run(["node", "--check", "-"], input=script, capture_output=True, encoding="utf-8", timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr[:600])

    def test_timeline_page_closes_its_list(self):
        # The same mistake, checked without Node.js.
        page = self.page[self.page.index('timeline: { title: "Incident timeline"'):]
        body = page[page.index("return [executive, ...t.items.map("):]
        self.assertRegex(body[:body.index(";\n")], r"\)\)\)\]$")

    def test_newest_optimizer_run_is_shown(self):
        # /optimizer-runs answers newest first; the overview once showed the oldest run.
        self.assertIn("const budget = runs[0];", self.page)

    def test_every_endpoint_the_dashboard_calls_is_in_the_spec(self):
        documented = set(openapi.build()["paths"])
        called = {m.split("?")[0].split("$")[0] for m in re.findall(r'"(/api/v1/[a-z0-9/_-]+)', self.page)}
        called |= {m for m in re.findall(r"`(/api/v1/[a-z0-9/_-]+)", self.page)}
        self.assertTrue(called)
        self.assertEqual(sorted(called - documented), [])

    def test_no_hardcoded_figures_in_kpis(self):
        # KPI tiles are built from API responses, never from literal numbers.
        tiles = re.findall(r"tiles\(\[(.*?)\]\)", self.page, flags=re.S)
        self.assertTrue(tiles)
        for block in tiles:
            self.assertIsNone(re.search(r"\[\s*\d+(\.\d+)?\s*,", block), block[:80])


class ServedSpecTest(GrcFixture):
    def test_spec_is_served(self):
        status, spec = self.call("/api/v1/openapi.json")
        self.assertEqual((status, spec["info"]["title"]), (200, "Pandemonium GRC API (CNC 419)"))
