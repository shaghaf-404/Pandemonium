"""E04-01: the audit log is append-only and any broken link is reported."""

import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

GRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(GRC))

import audit_chain  # noqa: E402
import server  # noqa: E402
from test_server import GrcFixture, example  # noqa: E402


class ChainUnitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.database = Path(self.tmp.name) / "grc.sqlite3"
        server.init_db(self.database)

    def tearDown(self):
        self.tmp.cleanup()

    def append(self, *entries):
        with closing(sqlite3.connect(self.database)) as db, db:
            for entry in entries:
                audit_chain.append(db, entry)

    def rows(self):
        with closing(sqlite3.connect(self.database)) as db:
            return db.execute("SELECT seq, entry, prev_hash, hash FROM audit_log ORDER BY seq").fetchall()

    def test_each_record_links_to_the_previous_hash(self):
        self.append({"action": "one"}, {"action": "two"}, {"action": "three"})
        rows = self.rows()
        self.assertEqual(rows[0][2], audit_chain.GENESIS_HASH)
        for previous, current in zip(rows, rows[1:]):
            self.assertEqual(current[2], previous[3])
        for seq, entry, prev_hash, digest in rows:
            self.assertEqual(digest, audit_chain.link(prev_hash, entry))
        report = audit_chain.report(rows)
        self.assertEqual((report["status"], report["chain_valid"], report["entries_checked"]), ("OK", True, 3))
        self.assertEqual(report["head"], rows[-1][3])
        self.assertIsNone(report["first_broken"])

    def test_modified_entry_is_reported_at_the_first_broken_link(self):
        self.append({"action": "one"}, {"action": "two"}, {"action": "three"})
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DROP TRIGGER audit_log_no_update")
            db.execute("UPDATE audit_log SET entry = replace(entry, 'two', 'TWO') WHERE seq = 2")
        report = audit_chain.report(self.rows())
        self.assertEqual((report["status"], report["chain_valid"]), ("BROKEN", False))
        self.assertEqual(report["first_broken"]["seq"], 2)
        self.assertEqual(report["first_broken"]["reason"], "hash_mismatch")

    def test_deleted_entry_breaks_the_next_link(self):
        self.append({"action": "one"}, {"action": "two"}, {"action": "three"})
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DROP TRIGGER audit_log_no_delete")
            db.execute("DELETE FROM audit_log WHERE seq = 2")
        report = audit_chain.report(self.rows())
        self.assertFalse(report["chain_valid"])
        self.assertEqual((report["first_broken"]["seq"], report["first_broken"]["reason"]), (3, "prev_hash_mismatch"))

    def test_storage_refuses_update_and_delete(self):
        self.append({"action": "one"})
        with closing(sqlite3.connect(self.database)) as db, db:
            for statement in ("UPDATE audit_log SET entry = '{}' WHERE seq = 1", "DELETE FROM audit_log WHERE seq = 1"):
                with self.assertRaises(sqlite3.DatabaseError):
                    db.execute(statement)
        self.assertEqual(len(self.rows()), 1)


class AuditVerifyApiTest(GrcFixture):
    def test_verify_reports_ok_then_the_first_broken_link(self):
        self.call("/api/v1/findings", example("finding.json"))
        self.call("/api/v1/incidents", example("incident.json"))
        status, report = self.call("/api/v1/audit-log/verify")
        self.assertEqual(status, 200)
        self.assertEqual((report["status"], report["chain_valid"], report["entries_checked"]), ("OK", True, 2))
        self.assertIsNone(report["first_broken"])
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DROP TRIGGER audit_log_no_update")
            db.execute("UPDATE audit_log SET entry = replace(entry, 'inc-0042', 'inc-9999') WHERE seq = 2")
        status, report = self.call("/api/v1/audit-log/verify")
        self.assertEqual((status, report["status"], report["chain_valid"]), (200, "BROKEN", False))
        self.assertEqual((report["first_broken"]["seq"], report["first_broken"]["reason"]), (2, "hash_mismatch"))
        broken = self.call("/api/v1/audit-log")[1]
        self.assertFalse(broken["chain_valid"])
        self.assertEqual(broken["entries"][1]["intact"], False)


if __name__ == "__main__":
    unittest.main()
