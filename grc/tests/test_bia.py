"""Regression tests for the BIA hard invariant (SRS M12-01).

Bug: an asset profile with RTO 90 + WRT 30 = 120 > MTD 60 was accepted with
HTTP 200 and only later reported downtime_within_mtd = false. Every proposed
recovery configuration must now be rejected with HTTP 422 and a structured
violation, while observed (historical) violations stay recordable as evidence.
"""

import json
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import recovery  # noqa: E402
import server  # noqa: E402
import standards_engine  # noqa: E402
from test_server import GrcFixture  # noqa: E402

GRC = Path(__file__).resolve().parent.parent


class BiaInvariantTest(GrcFixture):
    get = GrcFixture.call

    def profile(self, **changes):
        base = self.get("/api/v1/assets/profile?asset_id=WEB-01")[1]
        base.pop("criticality_level", None)
        return {**base, **changes}

    def update(self, **changes):
        return self.call("/api/v1/assets/profile", self.profile(**changes))

    # 1. RTO + WRT < MTD
    def test_below_mtd_is_accepted(self):
        status, body = self.update(rto_minutes=20, wrt_minutes=10, mtd_minutes=60, rpo_minutes=10)
        self.assertEqual(status, 200)
        report = self.call("/api/v1/bia", {"asset_id": "WEB-01"})[1]
        self.assertTrue(report["downtime_within_mtd"])
        self.assertEqual(report["mtd_headroom_minutes"], 30)

    # 2. RTO + WRT = MTD (boundary is allowed: <=)
    def test_equal_to_mtd_is_accepted(self):
        status, _ = self.update(rto_minutes=30, wrt_minutes=30, mtd_minutes=60, rpo_minutes=10)
        self.assertEqual(status, 200)
        self.assertEqual(self.call("/api/v1/bia", {"asset_id": "WEB-01"})[1]["mtd_headroom_minutes"], 0)

    # 3. RTO + WRT > MTD: the exact profile from the independent test
    def test_exceeding_mtd_is_rejected_and_not_saved(self):
        before = self.profile()
        status, body = self.update(rto_minutes=90, wrt_minutes=30, mtd_minutes=60, rpo_minutes=10)
        self.assertEqual(status, 422)
        violation = body["violations"][0]
        self.assertEqual(violation["constraint"], "RTO + WRT <= MTD")
        self.assertEqual((violation["planned_downtime_minutes"], violation["excess_minutes"]), (120, 60))
        after = self.profile()
        self.assertEqual((after["rto_minutes"], after["profile_version"]), (before["rto_minutes"], before["profile_version"]))
        # The same values proposed to the BIA endpoint are rejected too.
        status, body = self.call("/api/v1/bia", {"asset_id": "WEB-01", "rto_minutes": 90, "wrt_minutes": 30,
                                                 "mtd_minutes": 60, "rpo_minutes": 10})
        self.assertEqual((status, body["violations"][0]["constraint"]), (422, "RTO + WRT <= MTD"))

    # 4. Negative values
    def test_negative_values_are_rejected(self):
        status, body = self.update(rto_minutes=-5)
        self.assertEqual(status, 422)  # the shared schema already rejects it (minimum 0)
        with self.assertRaises(recovery.RecoveryValidationError) as caught:
            recovery.validate_objectives({"asset_id": "X", "rto_minutes": -5, "wrt_minutes": 1,
                                          "mtd_minutes": 5, "rpo_minutes": 1})
        self.assertEqual(caught.exception.violations[0]["constraint"], "nonnegative")
        status, body = self.call("/api/v1/recovery-plans", {"asset_id": "WEB-01", "plan_id": "p", "strategy": "hot",
                                                            "recovery_minutes": -1, "data_loss_minutes": 1})
        self.assertEqual((status, body["violations"][0]["constraint"]), (422, "nonnegative"))

    # 5. Missing required values
    def test_missing_values_are_rejected(self):
        profile = self.profile()
        del profile["wrt_minutes"]
        self.assertEqual(self.call("/api/v1/assets/profile", profile)[0], 422)
        with self.assertRaises(recovery.RecoveryValidationError) as caught:
            recovery.validate_objectives({"asset_id": "X", "rto_minutes": 1, "mtd_minutes": 5, "rpo_minutes": 1})
        self.assertEqual(caught.exception.violations[0]["constraint"], "required")

    # 6. Invalid numeric values
    def test_invalid_numbers_are_rejected(self):
        for value in ("90", True, None, [5]):
            status, _ = self.update(rto_minutes=value)
            self.assertEqual(status, 422, value)
        with self.assertRaises(recovery.RecoveryValidationError):
            recovery.validate_objectives({"asset_id": "X", "rto_minutes": float("inf"), "wrt_minutes": 1,
                                          "mtd_minutes": 5, "rpo_minutes": 1})

    # 7. Independent RPO success
    def test_plan_within_rpo_is_accepted(self):
        status, plan = self.call("/api/v1/recovery-plans", {
            "asset_id": "WEB-01", "plan_id": "plan-web-warm", "strategy": "warm",
            "recovery_minutes": 25, "backup_interval_minutes": 10, "cost": 100})
        self.assertEqual((status, plan["status"]), (201, "valid"))

    # 8. Independent RPO violation
    def test_plan_exceeding_rpo_is_rejected_on_rpo_alone(self):
        rpo = self.profile()["rpo_minutes"]
        status, body = self.call("/api/v1/recovery-plans", {
            "asset_id": "WEB-01", "plan_id": "plan-web-cold", "strategy": "cold",
            "recovery_minutes": 25, "backup_interval_minutes": rpo + 20})
        self.assertEqual(status, 422)
        self.assertEqual([v["constraint"] for v in body["violations"]], ["data loss <= RPO"])
        self.assertEqual(self.get("/api/v1/recovery-plans?asset_id=WEB-01")[1], [])

    # 9. Valid RTO with failed RPO: a plan is rejected; historical evidence is recorded
    def test_valid_timeline_with_failed_rpo(self):
        profile = self.profile()
        with self.assertRaises(recovery.RecoveryValidationError) as caught:
            recovery.validate_plan(profile, {"recovery_minutes": profile["rto_minutes"],
                                             "data_loss_minutes": profile["rpo_minutes"] + 1})
        self.assertEqual([v["constraint"] for v in caught.exception.violations], ["data loss <= RPO"])
        status, report = self.call("/api/v1/bia", {"asset_id": "WEB-01",
                                                   "observed_data_loss_minutes": profile["rpo_minutes"] + 1,
                                                   "observed_downtime_minutes": profile["mtd_minutes"] + 30})
        self.assertEqual(status, 200)
        self.assertTrue(report["downtime_within_mtd"])
        self.assertFalse(report["data_loss_within_rpo"])
        self.assertFalse(report["observed_downtime_within_mtd"])
        self.assertEqual(len(report["evidence_violations"]), 2)

    # 10. Invalid imported configurations
    def test_import_is_all_or_nothing(self):
        good = {**self.profile(), "asset_id": "NEW-01", "hostname": "new01.lab.pandemonium.local"}
        bad = {**self.profile(), "asset_id": "NEW-02", "rto_minutes": 90, "wrt_minutes": 30, "mtd_minutes": 60}
        for item in (good, bad):
            item.pop("profile_version", None)
            item.pop("updated_at", None)
        status, body = self.call("/api/v1/assets/import", {"assets": [good, bad]})
        self.assertEqual(status, 422)
        self.assertEqual(body["invalid"][0]["subject"], "NEW-02")
        self.assertEqual(self.get("/api/v1/assets/profile?asset_id=NEW-01")[0], 404)
        self.assertEqual(self.call("/api/v1/assets/import", {"assets": [good]})[0], 200)

    def test_invalid_initial_configuration_stops_startup(self):
        assets = json.loads((GRC / "examples/assets.json").read_text())
        assets[0].update(rto_minutes=90, wrt_minutes=30, mtd_minutes=60)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "assets.json"
            path.write_text(json.dumps(assets))
            with self.assertRaises(recovery.RecoveryValidationError):
                server.load_assets(path)
            result = subprocess.run([sys.executable, str(GRC / "server.py"), "--assets", str(path),
                                     "--db", str(Path(folder) / "x.db")], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertIn("RTO 90 + WRT 30 = 120 minutes exceeds MTD 60", result.stderr)

    def test_asset_change_invalidates_stored_plans(self):
        self.call("/api/v1/recovery-plans", {"asset_id": "WEB-01", "plan_id": "plan-web-warm", "strategy": "warm",
                                             "recovery_minutes": 25, "backup_interval_minutes": 10})
        status, body = self.update(rto_minutes=10, wrt_minutes=10, mtd_minutes=30, rpo_minutes=10)
        self.assertEqual(status, 200)
        self.assertEqual(body["recovery_plans_invalidated"][0]["plan_id"], "plan-web-warm")
        plan = self.get("/api/v1/recovery-plans?asset_id=WEB-01")[1][0]
        self.assertEqual(plan["status"], "invalid_after_asset_change")

    def test_invalid_stored_version_is_not_restored(self):
        profile = {**self.profile(), "rto_minutes": 90, "wrt_minutes": 30, "mtd_minutes": 60, "profile_version": 9}
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO asset_versions VALUES (?, ?, ?)", ("WEB-01", 9, json.dumps(profile)))
        assets = server.load_assets(GRC / "examples/assets.json")
        server.restore_state(self.database, assets, standards_engine.Corpus())
        self.assertNotEqual(assets["WEB-01"].get("profile_version"), 9)
