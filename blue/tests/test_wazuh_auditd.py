"""Does a touch of the canary file reach Blue through a real Wazuh manager, and a rule reload not?

The audit lines are written by hand in auditd's format. Skipped like test_wazuh_windows.
"""
import json
import subprocess

import pytest
from test_wazuh_windows import BLUE, IMAGE, RUN

from pandemonium_blue.detect.ruletest import SIGMA_DIR
from pandemonium_blue.detect.sigma import Detector, RuleSet
from pandemonium_blue.normalize import mappers

pytestmark = pytest.mark.docker

CANARY = "a36dc209-4f00-4171-8e18-9b0549c6183c"
RELOAD = ('type=CONFIG_CHANGE msg=audit(1798229000.{n}:{n}): auid=1000 ses=3 subj=unconfined op={op} '
          'key="{key}" list=4 res=1')
TOUCH = ('type=SYSCALL msg=audit(1798229001.300:300): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd '
         'a2=0 a3=0 items=1 ppid=900 pid=901 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 '
         'sgid=1000 fsgid=1000 tty=pts0 ses=3 comm="cat" exe="/usr/bin/cat" key="pdm_canary" '
         'type=CWD msg=audit(1798229001.300:300): cwd="/home/a" '
         'type=PATH msg=audit(1798229001.300:300): item=0 name="/srv/pii/payroll_2026_full_export.csv" inode=12 '
         'dev=08:01 mode=0100640 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL')
SEND = """
import socket, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.connect("/var/ossec/queue/sockets/queue")
for line in open("/t/events.txt", encoding="utf-8"):
    s.send(("1:/var/log/audit/audit.log:" + line.strip()).encode())
    time.sleep(0.2)
"""


def test_only_a_touch_of_the_canary_raises_the_alarm(tmp_path):
    try:
        found = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        found = False
    if not found:
        pytest.skip(f"{IMAGE} is not available")
    lines = [RELOAD.format(n=201, op="add_rule", key="pdm_canary"), RELOAD.format(n=202, op="remove_rule", key="pdm_canary"),
             RELOAD.format(n=203, op="add_rule", key="pandemo_connect"), TOUCH]
    (tmp_path / "events.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    (tmp_path / "run.sh").write_text(RUN, encoding="utf-8", newline="\n")
    (tmp_path / "send.py").write_text(SEND, encoding="utf-8", newline="\n")
    rules = (BLUE / "configs" / "wazuh" / "rules" / "local_rules.xml").read_text(encoding="utf-8")
    (tmp_path / "local_rules.xml").write_text(rules, encoding="utf-8", newline="\n")
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash", "-v", f"{tmp_path}:/t:ro",
                        IMAGE, "/t/run.sh"], capture_output=True, text=True, encoding="utf-8", timeout=180)
    assert "RULES REFUSED" not in r.stdout
    alerts = [json.loads(line) for line in r.stdout.splitlines() if line.startswith("{")]
    alerts = {a["data"]["audit"]["id"]: a for a in alerts if "audit" in (a.get("data") or {})}
    assert {i: a["rule"]["id"] for i, a in alerts.items()} == {"201": "80705", "202": "80705", "203": "80705", "300": "100301"}
    ruleset = RuleSet.load(SIGMA_DIR)
    fired = {i: [d for d in Detector(ruleset).run([mappers.map_wazuh(a, "t").event.to_dict()]) if CANARY in json.dumps(d, default=str)]
             for i, a in alerts.items()}
    assert [i for i, hits in fired.items() if hits] == ["300"]
