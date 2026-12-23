"""Fresh-install checks (brief section 11: fresh installation, database initialization).

Bug found during verification: on a fresh clone `python grc/server.py --db grc/var/grc.sqlite3`
crashed with "unable to open database file" because grc/var/ did not exist yet.
"""

import json
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from contextlib import closing
from pathlib import Path

GRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(GRC))

import server  # noqa: E402

TABLES = {"evidence", "treatments", "audit_log", "recovery_plans", "ai_usage", "documents", "policies",
          "conflict_reviews", "threat_reviews", "optimizer_runs", "org_controls"}


class FreshInstallTest(unittest.TestCase):
    def test_init_db_creates_missing_parent_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "not" / "yet" / "there" / "grc.sqlite3"
            server.init_db(database)
            with closing(sqlite3.connect(database)) as db:
                names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue(TABLES <= names, TABLES - names)

    def test_init_db_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "grc.sqlite3"
            server.init_db(database)
            server.init_db(database)
            server.seed(database)
            server.seed(database)

    def test_server_starts_from_an_empty_directory(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "var" / "grc.sqlite3"
            process = subprocess.Popen([sys.executable, str(GRC / "server.py"), "--db", str(database), "--port", str(port)],
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            try:
                health = None
                for _ in range(50):
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/health", timeout=1) as response:
                            health = json.load(response)
                        break
                    except OSError:
                        if process.poll() is not None:
                            self.fail(process.stdout.read())
                        time.sleep(0.2)
                self.assertIsNotNone(health, "server did not answer")
                self.assertEqual((health["status"], health["storage"]["status"]), ("ok", "ok"))
                self.assertGreater(health["assets"], 0)
                self.assertGreaterEqual(health["corpus"]["frameworks"], 7)
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2) as response:
                    self.assertIn(b"Pandemonium GRC", response.read())
            finally:
                process.terminate()
                process.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
