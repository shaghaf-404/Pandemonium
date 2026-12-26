"""Offline checks for the proposed team inventory. No production database access."""
import json
import sys
import unittest
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource

GRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(GRC))
import assets  # noqa: E402


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


class TeamRegistryTest(unittest.TestCase):
    def setUp(self):
        self.rows = read(GRC / "examples/assets.team-draft.json")

    def test_expected_coverage(self):
        self.assertCountEqual([r["asset_id"] for r in self.rows],
                              ["WEB-01", "AI-01", "WS-01", "WS-02", "DC-01", "APP-01", "JUMP-01"])

    def test_unique_hosts_and_addresses(self):
        for field in ("hostname", "ip_or_url"):
            values = [r[field].strip().casefold() for r in self.rows]
            self.assertEqual(len(values), len(set(values)), field)

    def test_shared_contract(self):
        schema = read(GRC.parent / "contracts/schemas/asset_profile.schema.json")
        registry = Registry().with_resource(assets.COMMON["$id"], Resource.from_contents(assets.COMMON))
        validator = Draft7Validator(schema, registry=registry)
        for row in self.rows:
            with self.subTest(asset=row["asset_id"]):
                validator.validate(row)

    def test_strict_grc_and_recovery(self):
        for row in self.rows:
            with self.subTest(asset=row["asset_id"]):
                self.assertEqual(assets.violations(row), [])
                self.assertLessEqual(row["rto_minutes"] + row["wrt_minutes"], row["mtd_minutes"])
                self.assertGreaterEqual(row["rpo_minutes"], 0)

    def test_blue_snapshot_alignment(self):
        source = GRC.parent / "blue/configs/assets/lab-assets.json"
        if not source.is_file():
            self.skipTest("Blue configuration absent. Run from the full checkout.")
        blue = read(source)["assets"]
        self.assertCountEqual([(a["asset_id"], a["hostname"], a["zone"], a["ip"]) for a in blue],
                              [(a["asset_id"], a["hostname"], a["zone"], assets.host_address(a["ip_or_url"])) for a in self.rows])

    def test_web_targets_have_the_url_red_attacks(self):
        """Red's planner starts its engines only for an http(s) URL. A bare address makes an automatic round test nothing."""
        source = GRC.parent / "red/fixtures/assets.sample.json"
        if not source.is_file():
            self.skipTest("Red fixtures absent. Run from the full checkout.")
        data = read(source)
        red = {a["asset_id"]: a["ip_or_url"] for a in (data["assets"] if isinstance(data, dict) else data)}
        mine = {r["asset_id"]: r["ip_or_url"] for r in self.rows}
        for name in ("WEB-01", "APP-01", "AI-01"):
            with self.subTest(asset=name):
                self.assertEqual(mine[name], red[name].rstrip("/"))


if __name__ == "__main__":
    unittest.main()
