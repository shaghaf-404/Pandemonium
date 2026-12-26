"""Selectable demo and team inventories (SRS M01-01, M01-02)."""

import contextlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from contextlib import closing
from pathlib import Path
from unittest import mock

GRC = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(GRC), str(GRC / "tools")]

import assets  # noqa: E402
import check_inventory  # noqa: E402
from storage import claim_inventory, init_db, load_assets  # noqa: E402


def rows(name):
    return json.loads(assets.INVENTORIES[name].read_text(encoding="utf-8"))


class RealStart:
    """A real server process with a clean environment."""

    def __init__(self, database, *arguments, **environment):
        clean = {k: v for k, v in os.environ.items() if not k.startswith("GRC_")}
        self.process = subprocess.Popen(
            [sys.executable, str(GRC / "server.py"), "--db", str(database), "--port", "0", *arguments],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env={**clean, **environment})
        self.shown, self.base = "", None
        for line in self.process.stdout:
            self.shown += line
            if line.startswith("GRC listening"):
                self.base = "http://" + line.split()[3]
                break

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.terminate()
        self.process.wait()
        self.process.stdout.close()

    def get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=5) as response:
            return json.load(response)


class SelectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = Path(self.tmp.name) / "g.sqlite3"

    def test_each_inventory_is_served_with_its_own_database(self):
        for name, count, only in (("demo", 6, "CHAT-01"), ("team", 7, "JUMP-01")):
            with self.subTest(name=name), RealStart(self.database.with_name(name), GRC_ASSET_INVENTORY=name) as grc:
                published = {a["asset_id"]: a for a in grc.get("/api/v1/assets/profile")}
                self.assertEqual(len(published), count)
                self.assertIn(only, published)
                health = grc.get("/api/v1/health")["asset_inventory"]
                self.assertEqual((health["name"], health["assets"]), (name, count))
                self.assertEqual(len(health["unconfirmed"]), 7 if name == "team" else 0)
                if name == "team":
                    self.assertEqual({a["confirmation"] for a in published.values()}, {"proposed"})
                    self.assertIn("not confirmed", grc.shown)

    def test_a_database_never_changes_inventory(self):
        with RealStart(self.database) as grc:
            self.assertIn("inventory=demo", grc.shown)
        before = self.database.read_bytes()
        with RealStart(self.database, "--inventory", "team") as grc:
            self.assertIsNone(grc.base)
            self.assertIn("holds records of the 'demo' asset inventory", grc.shown)
        self.assertEqual(self.database.read_bytes(), before)

    def test_a_database_from_before_this_check_is_treated_as_demo(self):
        init_db(self.database)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO evidence VALUES ('finding', 'r', 'f', 'WEB-01', '{}')")
        self.assertIn("'demo'", claim_inventory(self.database, "team"))
        self.assertIsNone(claim_inventory(self.database, "demo"))
        self.assertIsNone(claim_inventory(self.database, "demo"))

    def test_unknown_inventory_stops_the_start(self):
        with RealStart(self.database, GRC_ASSET_INVENTORY="production") as grc:
            self.assertIsNone(grc.base)
            self.assertIn("must be one of demo, team", grc.shown)


class ValidationTest(unittest.TestCase):
    def test_a_repeated_address_is_refused(self):
        records = rows("team")
        records[1]["ip_or_url"] = records[0]["ip_or_url"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "assets.json"
            path.write_text(json.dumps(records))
            with self.assertRaisesRegex(ValueError, "already belongs to asset WEB-01"):
                load_assets(path)

    def test_an_address_that_a_stored_asset_has_is_kept_and_flagged(self):
        """Blue may import its list into a demo database: APP-01 has the address of LNX-01. Neither is merged or refused."""
        with tempfile.TemporaryDirectory() as tmp, RealStart(Path(tmp) / "g.sqlite3", GRC_INGEST_AUTH="open") as grc:
            app = next(r for r in rows("team") if r["asset_id"] == "APP-01")
            request = urllib.request.Request(grc.base + "/api/v1/assets/import", json.dumps({"assets": [app]}).encode(),
                                             {"Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=10) as reply:
                body = json.load(reply)
            self.assertIn("APP-01 and LNX-01 have the same address 10.10.30.20", body["warnings"][0])
            self.assertTrue({"APP-01", "LNX-01"} <= {a["asset_id"] for a in grc.get("/api/v1/assets/profile")})
            self.assertEqual([s["assets"] for s in grc.get("/api/v1/health")["asset_inventory"]["shared_addresses"]],
                             [["APP-01", "LNX-01"]])

    def test_two_services_on_one_computer_may_have_two_urls(self):
        first = {**rows("demo")[0], "ip_or_url": "http://10.0.0.5:80/"}
        second = {**rows("demo")[1], "ip_or_url": "http://10.0.0.5:8080/"}
        self.assertEqual(assets.duplicate_violations(second, {first["asset_id"]: first}), [])
        both = {r["asset_id"]: r for r in (first, second)}
        self.assertEqual(assets.shared_addresses(both), [])
        second["ip_or_url"] = "10.0.0.5"             # a bare address may be the same computer: a person decides
        self.assertEqual(assets.shared_addresses(both)[0]["assets"], sorted(both))
        second["ip_or_url"] = "HTTP://10.0.0.5:80"
        self.assertEqual(len(assets.duplicate_violations(second, {first["asset_id"]: first})), 1)


class DryRunTest(unittest.TestCase):
    def report(self, *arguments):
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["check_inventory.py", *arguments]), contextlib.redirect_stdout(out):
            code = check_inventory.main()
        return code, out.getvalue()

    def test_the_team_draft_is_valid_and_open_identities_are_listed(self):
        code, shown = self.report()
        self.assertEqual(code, 0, shown)
        self.assertRegex(shown, r"APP-01 and LNX-01 .*same address 10\.10\.30\.20")
        self.assertRegex(shown, r"AI-01 and CHAT-01 .*both AI applications")
        self.assertEqual(shown.count("are proposed, not confirmed"), 7)

    def test_problems_give_a_failing_exit_code(self):
        records = rows("team")
        records[0]["ip_or_url"] = "10.10.30.99"      # a servers address on a DMZ asset
        records[1]["mtd_minutes"] = 1
        records.append(dict(records[2]))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "assets.json"
            path.write_text(json.dumps(records))
            code, shown = self.report("--assets", str(path))
        self.assertEqual(code, 1)
        for expected in ("outside the dmz zone 172.16.10.0/24", "PROBLEM AI-01", "asset_id appears twice"):
            self.assertIn(expected, shown)


class ComposeFilesTest(unittest.TestCase):
    """Text checks only; docs/GRC_Test_Report.md lists the runs with a real Docker Engine."""

    def read(self, name):
        return (GRC / name).read_text(encoding="utf-8")

    def test_team_records_have_their_own_volume(self):
        self.assertIn("- grc-team-data:/data", self.read("compose.team.yml"))
        self.assertIn("GRC_ASSET_INVENTORY: team", self.read("compose.team.yml"))

    def test_sign_in_overlay_requires_service_tokens(self):
        overlay = self.read("compose.rbac.yml")
        self.assertIn("GRC_INGEST_AUTH: required", overlay)
        self.assertIn('"--services", "/data/services.json"', overlay)

    def test_integrated_model_does_not_take_blues_service_name(self):
        import yaml
        services = yaml.safe_load(self.read("compose.platform.yml"))["services"]
        self.assertEqual(set(services), {"grc", "grc-ollama"})
        self.assertEqual(services["grc"]["environment"]["GRC_INGEST_AUTH"], "required")
        self.assertIn("/data/services.json", services["grc"]["command"])

    def test_setup_never_removes_data(self):
        script = self.read("setup-demo.sh")
        for forbidden in ("down -v", "volume rm", "prune", "--force-recreate", "rm -rf"):
            self.assertNotIn(forbidden, script)


if __name__ == "__main__":
    unittest.main()
