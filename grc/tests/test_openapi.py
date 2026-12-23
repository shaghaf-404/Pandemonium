"""The OpenAPI document covers every route the server handles (SRS DEP-01, M01)."""

import re
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import openapi  # noqa: E402
from test_server import GrcFixture  # noqa: E402

GRC = Path(__file__).resolve().parent.parent


def routes():
    source = (GRC / "server.py").read_text()
    get_part = source[source.index("def handle_get"):source.index("def handle_post")]
    post_part = source[source.index("def handle_post"):]
    post_part = post_part[:post_part.index("except ValidationError")]
    found = re.compile(r'"(/api/v1/[a-z0-9/_.-]+)"')
    return set(found.findall(get_part)), set(found.findall(post_part))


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
    """The dashboard offers the 21 functions and calls only documented endpoints."""

    PAGES = ("overview", "assets", "register", "assessment", "threats", "frameworks", "upload", "mapping",
             "gaps", "conflicts", "optimizer", "approvals", "bia", "recovery", "sla", "timeline", "breach",
             "aar", "ai", "finops", "audit")

    def setUp(self):
        self.page = (GRC / "dashboard.html").read_text(encoding="utf-8")

    def test_all_21_sections_are_defined(self):
        block = self.page[self.page.index("const PAGES = {"):self.page.index("let clockData")]
        defined = re.findall(r"^  ([a-z]+): \{ title:", block, flags=re.M)
        self.assertEqual(tuple(defined), self.PAGES)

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
