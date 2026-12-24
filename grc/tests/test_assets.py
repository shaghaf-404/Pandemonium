"""Regression tests for mandatory asset profile fields (SRS M01-01, M01-02).

Bug: a profile without hostname, ip_or_url or owner was accepted with HTTP 200.
"""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

GRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(GRC))

import assets  # noqa: E402
import server  # noqa: E402
import standards_engine  # noqa: E402
from test_server import GrcFixture  # noqa: E402


class AssetValidationTest(GrcFixture):
    get = GrcFixture.call

    def stored(self):
        return self.get("/api/v1/assets/profile?asset_id=WEB-01")[1]

    def profile(self, **changes):
        base = {k: v for k, v in self.stored().items() if k not in assets.SERVER_KEYS}
        return {**base, **changes}

    def rows(self):
        with closing(sqlite3.connect(self.database)) as db:
            return db.execute("SELECT COUNT(*) FROM asset_versions").fetchone()[0]

    def rejected(self, profile, field):
        before, rows = self.stored(), self.rows()
        for path, body in (("/api/v1/assets/profile", profile), ("/api/v1/assets/import", {"assets": [profile]})):
            status, answer = self.call(path, body)
            self.assertEqual(status, 422, (path, field, answer))
            violations = answer["violations"] if "violations" in answer else answer["invalid"][0]["violations"]
            self.assertIn(field, {v["field"] for v in violations}, answer)
        self.assertEqual(self.stored(), before)     # a rejected update leaves the valid record alone
        self.assertEqual(self.rows(), rows)

    def test_every_mandatory_field(self):
        self.assertEqual(len(assets.REQUIRED), 10)
        for field in assets.REQUIRED:
            with self.subTest(field=field, case="missing"):
                profile = self.profile()
                del profile[field]
                self.rejected(profile, field)
            for case, value in (("null", None), ("empty", ""), ("blank", "   "), ("wrong type", {"a": 1})):
                with self.subTest(field=field, case=case):
                    self.rejected(self.profile(**{field: value}), field)

    def test_invalid_values(self):
        for field, value in (
            ("ip_or_url", "10.0.0.999"), ("ip_or_url", "web server"), ("ip_or_url", "http://"),
            ("ip_or_url", "http://host:99999"), ("ip_or_url", "javascript://x"), ("hostname", "bad host"),
            ("hostname", "-x.lab"), ("hostname", "300.1.1.1"), ("owner", 7), ("criticality_tier", "urgent"),
            ("rto_minutes", -1), ("wrt_minutes", True), ("mtd_minutes", "60"), ("rpo_minutes", -5),
            ("applicable_standards", []), ("applicable_standards", ["  "]), ("asset_id", "not an id"),
        ):
            with self.subTest(field=field, value=value):
                self.rejected(self.profile(**{field: value}), field)

    def test_valid_addresses(self):
        for value in ("10.10.20.11", "2001:db8::1", "https://web-01.example.test/app", "http://127.0.0.1:8081/chat"):
            self.assertTrue(assets.valid_address(value), value)

    def test_recovery_constraint(self):
        self.rejected(self.profile(rto_minutes=90, wrt_minutes=30, mtd_minutes=60), "mtd_minutes")

    def test_duplicate_hostname_and_duplicate_in_import(self):
        other = self.profile(asset_id="NEW-01", hostname=self.stored()["hostname"].upper())
        self.assertEqual(self.call("/api/v1/assets/profile", other)[0], 422)
        new = self.profile(asset_id="NEW-01", hostname="new-01.lab.test")
        status, answer = self.call("/api/v1/assets/import", {"assets": [new, new]})
        self.assertEqual(status, 422)
        self.assertEqual(self.get("/api/v1/assets/profile?asset_id=NEW-01")[0], 404)

    def test_all_violations_are_reported_together(self):
        profile = self.profile()
        for field in ("hostname", "ip_or_url", "owner"):
            del profile[field]
        answer = self.call("/api/v1/assets/profile", profile)[1]
        self.assertEqual({v["field"] for v in answer["violations"]}, {"hostname", "ip_or_url", "owner"})


class AssetLoadingTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.good = json.loads((GRC / "examples/assets.json").read_text())[0]

    def test_startup_file_must_be_complete(self):
        for field in ("hostname", "ip_or_url", "owner"):
            path = self.folder / "assets.json"
            path.write_text(json.dumps([{k: v for k, v in self.good.items() if k != field}]))
            with self.assertRaises(assets.AssetValidationError):
                server.load_assets(path)
            run = subprocess.run([sys.executable, str(GRC / "server.py"), "--assets", str(path),
                                  "--db", str(self.folder / "db.sqlite3"), "--port", "0"],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 2)
            self.assertIn(field, run.stderr)

    def test_legacy_ip_field_is_mapped_but_nothing_is_invented(self):
        legacy = {**self.good, "ip": "10.1.1.1"}
        del legacy["ip_or_url"]
        path = self.folder / "assets.json"
        path.write_text(json.dumps([legacy]))
        self.assertEqual(server.load_assets(path)["WEB-01"]["ip_or_url"], "10.1.1.1")

    def test_incomplete_stored_asset_is_quarantined_not_deleted(self):
        database = self.folder / "db.sqlite3"
        server.init_db(database)
        legacy = {**self.good, "asset_id": "OLD-01", "hostname": "old-01.lab.test", "profile_version": 1}
        del legacy["owner"]
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("INSERT INTO asset_versions VALUES (?, ?, ?)", ("OLD-01", 1, json.dumps(legacy)))
        loaded = {}
        quarantine = server.restore_state(database, loaded, standards_engine.Corpus())
        self.assertNotIn("OLD-01", loaded)
        self.assertEqual([v["field"] for v in quarantine["OLD-01"]["violations"]], ["owner"])
        completed = self.folder / "complete.json"
        completed.write_text(json.dumps({"OLD-01": {"owner": "Synthetic Legacy Owner"}}))
        run = subprocess.run([sys.executable, str(GRC / "tools/migrate_assets.py"), "--db", str(database),
                              "--values", str(completed), "--apply"], capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        loaded = {}
        self.assertEqual(server.restore_state(database, loaded, standards_engine.Corpus()), {})
        self.assertEqual(loaded["OLD-01"]["profile_version"], 2)

    def test_published_profiles_satisfy_the_shared_contract(self):
        for profile in server.load_assets(GRC / "examples/assets.json").values():
            server.validator(server.SCHEMAS / "asset_profile.schema.json", server.REGISTRY).validate(profile)


if __name__ == "__main__":
    unittest.main()
