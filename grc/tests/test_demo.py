"""The demonstration environment is repeatable, authorized and never touches existing data."""

import json
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from test_server import GRC

sys.path.insert(0, str(GRC / "tools"))
import demo  # noqa: E402

SCRIPT = (GRC / "docs/GRC_Demo_Script.md").read_text(encoding="utf-8")


class DemoTest(unittest.TestCase):
    def test_complete_sequence_on_a_clean_database(self):
        run = subprocess.run([sys.executable, str(GRC / "tools/demo.py"), "check"], capture_output=True, text=True, timeout=120)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertNotIn("FAILED", run.stdout)
        for step in ("Self-approval is refused", "CISO approves", "risk owner refused", "Data is unchanged after a restart"):
            self.assertIn(step, run.stdout)

    def test_existing_users_keep_their_tokens(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "demo"
            users = demo.prepare(folder)
            first = users.read_text(), (folder / "tokens.json").read_text()
            demo.prepare(folder)
            self.assertEqual(first, (users.read_text(), (folder / "tokens.json").read_text()))

    def test_make_users_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "users.json"
            command = [sys.executable, str(GRC / "tools/make_users.py"), str(target)]
            subprocess.run([*command, "ciso-01:ciso"], check=True, capture_output=True)
            before = json.loads(target.read_text())
            again = subprocess.run([*command, "ciso-01:viewer", "auditor-01:auditor"], check=True, capture_output=True, text=True)
            after = json.loads(target.read_text())
            self.assertEqual(after["ciso-01"], before["ciso-01"])
            self.assertEqual(set(after), {"ciso-01", "auditor-01"})
            self.assertIn("not changed: ciso-01", again.stdout)

    def test_recent_incident_keeps_its_durations(self):
        moved = demo.recent_incident(datetime(2027, 1, 1, tzinfo=timezone.utc))
        self.assertEqual((moved["t_detect"], moved["t_recover"]), ("2026-12-31T23:54:30Z", "2027-01-01T00:00:00Z"))

    def test_demo_documents_delete_nothing_and_send_tokens(self):
        for path in [GRC / "README.md", *(GRC / "docs").glob("*.md")]:
            self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?i)remove-item|rm -rf|down -v", path.name)
        calls = re.findall(r"^Invoke-RestMethod .*$", SCRIPT, re.M)
        self.assertTrue(calls)
        for call in calls:
            if re.search(r"compliance/|sla/|treatments|audit-log", call):
                self.assertIn("-Headers", call)


if __name__ == "__main__":
    unittest.main()
