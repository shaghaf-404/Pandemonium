"""The lab connection script, run against stand-ins for ip, netplan, sudo, docker and curl.

No network card, container or system file is touched. A run on the real Docker machine is a separate, manual check.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "docs/eve-ng/join-lab.sh"

IP = r'''#!/usr/bin/env bash
case "$*" in
  "link show dev ens34") [[ -z "$NO_NIC" ]] ;;
  "-o link show") echo "1: lo: <UP>"; echo "2: ens33: <UP>" ;;
  "-4 route show default") echo "default via 192.0.2.1 dev $(cat "$FAKE/default" 2>/dev/null || echo ens33)" ;;
  "-4 -o addr show dev ens34") echo "3: ens34    inet $(cat "$FAKE/address" 2>/dev/null || echo 192.0.2.77)/24 scope global ens34" ;;
  "-4 -o addr show") echo "2: ens33    inet 192.0.2.10/24 scope global ens33"; [[ -z "$SAME_NET" ]] || echo "4: ens35    inet 10.10.98.9/24" ;;
  *) echo "ip $*" ;;
esac
'''
NETPLAN = r'''#!/usr/bin/env bash
echo "netplan $*" >> "$FAKE/log"
if [[ "$1" == apply ]]; then
  if grep -q 10.10.98.20 "$GRC_NETPLAN_DIR/90-grc-lab.yaml" 2>/dev/null; then echo 10.10.98.20 > "$FAKE/address"; else rm -f "$FAKE/address"; fi
  if [[ -n "$BREAK_ROUTE" && ! -e "$FAKE/broken" ]]; then touch "$FAKE/broken"; echo ens99 > "$FAKE/default"; fi
fi
'''
DOCKER = r'''#!/usr/bin/env bash
echo "docker $*" >> "$FAKE/log"
case "$1" in
  inspect) case "$*" in *working_dir*) echo /srv/grc ;; *config_files*) echo "/srv/grc/a.yml,/srv/grc/b.yml" ;; esac ;;
  exec) exit "${SIGN_IN_OFF:-0}" ;;
esac
'''


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "needs bash")
class JoinLabTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in ("bin", "netplan", "home"):
            (self.root / name).mkdir()
        for name, body in {"ip": IP, "netplan": NETPLAN, "docker": DOCKER, "sudo": '#!/usr/bin/env bash\nexec "$@"\n',
                           "curl": "#!/usr/bin/env bash\nexit 0\n", "sleep": "#!/usr/bin/env bash\n"}.items():
            path = self.root / "bin" / name
            path.write_text(body)
            path.chmod(0o755)
        self.target = self.root / "netplan/90-grc-lab.yaml"

    def run_script(self, *arguments, **environment):
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("GRC_", "SSH_"))}
        return subprocess.run(["bash", str(SCRIPT), *arguments], capture_output=True, text=True, timeout=60, env={
            **clean, "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "HOME": str(self.root / "home"),
            "FAKE": str(self.root), "GRC_NETPLAN_DIR": str(self.root / "netplan"), **environment})

    def log(self):
        path = self.root / "log"
        return path.read_text() if path.exists() else ""

    def test_the_default_run_changes_nothing(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CHECK ONLY", result.stdout)
        self.assertFalse(self.target.exists())
        self.assertNotIn("netplan", self.log())
        self.assertNotIn("compose", self.log())
        self.assertEqual(list((self.root / "home").iterdir()), [])

    def test_unsafe_situations_stop_before_any_change(self):
        (self.root / "address").write_text("192.0.2.77")
        cases = [({"NO_NIC": "1"}, "does not exist"), ({"SAME_NET": "1"}, "already on ens35"),
                 ({"SSH_CONNECTION": "192.0.2.5 5000 192.0.2.77 22"}, "SSH session"),
                 ({"SIGN_IN_OFF": "1"}, "does not require sign-in"), ({"GRC_LAB_IP": "8.8.8.8"}, "not a private")]
        for environment, message in cases:
            with self.subTest(message):
                result = self.run_script("--apply", **environment)
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
        (self.root / "default").write_text("ens34")
        self.assertIn("default route", self.run_script("--apply").stderr)
        self.assertFalse(self.target.exists())
        self.assertNotIn("netplan", self.log())

    def test_apply_repeat_and_rollback(self):
        self.target.write_text("# the operator's own file\n")
        result = self.run_script("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("addresses: [10.10.98.20/24]", self.target.read_text())
        self.assertEqual(self.log().count("netplan apply"), 1)
        self.assertEqual(self.run_script("--apply").returncode, 0)
        self.assertEqual(self.log().count("netplan apply"), 1, "a repeat does not touch the network again")
        result = self.run_script("--rollback")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.target.read_text(), "# the operator's own file\n")
        self.assertNotIn("compose.lab.yml", self.log().strip().splitlines()[-3])
        self.assertIn("nothing to roll back", self.run_script("--rollback").stderr)

    def test_a_changed_default_route_is_undone(self):
        result = self.run_script("--apply", BREAK_ROUTE="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("was restored", result.stderr)
        self.assertFalse(self.target.exists())
        self.assertNotIn("compose", self.log(), "GRC is not published after a failed network change")


if __name__ == "__main__":
    unittest.main()
