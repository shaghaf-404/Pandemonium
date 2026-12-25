"""Do the Windows events behind Blue's Sigma rules survive a real Wazuh manager?

Blue reads Wazuh alerts, so an event the manager keeps at level 0 never reaches
a Sigma rule. Every positive Windows rule case is written as the XML a Windows
agent sends, handed to the pinned manager image (no network), and the alerts
that come out go through Blue's mapper and rules.

The events are made up from the rule cases, not recorded on a domain controller.
Skipped when Docker or the image is missing (it is 2.9 GB, so CI does not pull it).
"""
import html
import json
import subprocess
from pathlib import Path

import pytest

from pandemonium_blue.detect.ruletest import SIGMA_DIR
from pandemonium_blue.detect.sigma import Detector, RuleSet
from pandemonium_blue.normalize import mappers

yaml = pytest.importorskip("yaml")
pytestmark = pytest.mark.docker

BLUE = Path(__file__).resolve().parents[1]
CASES = SIGMA_DIR.parent / "tests"
IMAGE = "wazuh/wazuh-manager:4.14.11"
SECURITY = ("Security", "Microsoft-Windows-Security-Auditing", 0)
CHANNEL = {104: ("System", "Microsoft-Windows-Eventlog", 4), 1102: ("Security", "Microsoft-Windows-Eventlog", 4),
           4104: ("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", 3),
           7045: ("System", "Service Control Manager", 4)}
SYSMON = ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon", 4)
#: The agents drop these two at the source (configs/wazuh/shared/lab-windows-*/agent.conf): too many of them.
NOT_SENT = {4656, 5145}
#: The path is the first Windows field the mapper reads for each detail.
FIELD = {name: next(k for k in keys if k.startswith("win.eventdata.")).split(".")[-1]
         for name, keys in mappers._HOST_FIELDS if any(k.startswith("win.eventdata.") for k in keys)}
FIELD["command"] = "commandLine"

RUN = """
O=/var/ossec
for d in permanent exclusion; do cp -an $O/data_tmp/$d/. / 2>/dev/null; done
cp /t/local_rules.xml $O/etc/rules/local_rules.xml
chown -R wazuh:wazuh $O/etc/rules $O/etc/lists; chmod 660 $O/etc/rules/*.xml
$O/bin/wazuh-analysisd -t >/dev/null 2>&1 || { echo "RULES REFUSED"; exit 1; }
$O/bin/wazuh-db; $O/bin/wazuh-analysisd; sleep 10
$O/framework/python/bin/python3 /t/send.py; sleep 5
cat $O/logs/alerts/alerts.json
"""
SEND = """
import json, socket, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.connect("/var/ossec/queue/sockets/queue")
for line in open("/t/events.jsonl", encoding="utf-8"):
    s.send(("f:EventChannel:" + line.strip()).encode())
    time.sleep(0.2)
"""


#: A tab or line break in a value, which an attacker can choose, must not hide the doubled paths.
CONTROL = {
    "run-key": {"event_code": 13, "image": "C:\\Users\\a\\x.exe",
                "target_object": "HKU\\S-1-5-21\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\up\tdate"},
    "psexec-pipe": {"event_code": 17, "image": "C:\\Windows\\PSEXESVC.exe", "pipe_name": "\\PSEXESVC-PC\n1"},
}


def _xml(event):
    details = dict(event.get("details") or {})
    code = details.pop("event_code")
    channel, provider, level = CHANNEL.get(code) or (SECURITY if code >= 1000 else SYSMON)
    keywords = "0x8010000000000000" if code in (4625, 4771) else "0x8020000000000000"
    data = {FIELD[k]: v for k, v in details.items() if k in FIELD}
    for side, field in (("source", "subjectUserName"), ("destination", "targetUserName")):
        if (event.get(side) or {}).get("user"):
            data[field] = event[side]["user"]
    if (event.get("source") or {}).get("ip"):
        data["ipAddress"] = event["source"]["ip"]
    if code == 4104:
        data["scriptBlockId"] = "00000000-0000-0000-0000-000000000001"
    fields = "".join(f"<Data Name='{k[0].upper() + k[1:]}'>{html.escape(str(v))}</Data>" for k, v in data.items())
    return code, (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/>"
                  f"<EventID>{code}</EventID><Version>0</Version><Level>{level}</Level><Task>1</Task><Opcode>0</Opcode>"
                  f"<Keywords>{keywords}</Keywords><TimeCreated SystemTime='2026-12-25T18:00:00.000000000Z'/>"
                  f"<EventRecordID>1</EventRecordID><Correlation/><Execution ProcessID='600' ThreadID='700'/>"
                  f"<Channel>{channel}</Channel><Computer>DC-01.pandemonium.lab</Computer><Security/></System>"
                  f"<EventData>{fields}</EventData></Event>")


def _cases():
    """(rule file, event code, case name, first event) of every positive Windows rule case."""
    for path in sorted([*CASES.glob("win_*.yml"), *CASES.glob("honey_*.yml")]):
        for case in yaml.safe_load(path.read_text(encoding="utf-8"))["positive"]:
            first = (case.get("events") or [case.get("event")])[0]
            event = first.get("event", first)
            if (event.get("details") or {}).get("event_code"):
                yield path.stem, event["details"]["event_code"], case, event


@pytest.fixture(scope="module")
def alerts(tmp_path_factory):
    try:
        found = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        found = False
    if not found:
        pytest.skip(f"{IMAGE} is not available")
    work = tmp_path_factory.mktemp("wazuh")
    rows = [{"Message": f"case-{i}", "Event": _xml(event)[1]} for i, (_, _, _, event) in enumerate(_cases())]
    rows += [{"Message": name, "Event": _xml({"details": details})[1]} for name, details in CONTROL.items()]
    (work / "events.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8", newline="\n")
    (work / "run.sh").write_text(RUN, encoding="utf-8", newline="\n")
    (work / "send.py").write_text(SEND, encoding="utf-8", newline="\n")
    rules = (BLUE / "configs" / "wazuh" / "rules" / "local_rules.xml").read_text(encoding="utf-8")
    (work / "local_rules.xml").write_text(rules, encoding="utf-8", newline="\n")
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash", "-v", f"{work}:/t:ro", IMAGE,
                        "/t/run.sh"], capture_output=True, text=True, encoding="utf-8", timeout=180)
    assert "RULES REFUSED" not in r.stdout
    out = {}
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            alert = json.loads(line)
            win = (alert.get("data") or {}).get("win")
            if win:
                out.setdefault(win["system"]["message"].strip('"'), alert)
    return out


def test_every_event_the_agents_send_becomes_an_alert(alerts):
    missing = [f"{rule}: {case['name']}" for i, (rule, code, case, _) in enumerate(_cases())
               if f"case-{i}" not in alerts and code not in NOT_SENT]
    assert missing == []


def test_single_event_rules_fire_on_the_live_alerts(alerts):
    ruleset = RuleSet.load(SIGMA_DIR)
    silent = []
    for i, (rule, code, case, event) in enumerate(_cases()):
        whole = {"event_id": f"evt-{i:016x}", "timestamp": "2026-12-25T18:00:00Z", **event}
        if f"case-{i}" not in alerts or not list(Detector(ruleset).run([whole])):
            continue                    # a correlation needs more than its first event
        if not list(Detector(ruleset).run([mappers.map_wazuh(alerts[f"case-{i}"], "t").event.to_dict()])):
            silent.append(f"{rule}: {case['name']}")
    assert silent == []


def test_control_characters_do_not_hide_a_path(alerts):
    ruleset = RuleSet.load(SIGMA_DIR)
    for name, details in CONTROL.items():
        event = mappers.map_wazuh(alerts[name], "t").event.to_dict()
        for field in ("target_object", "pipe_name"):
            assert event["details"].get(field) == details.get(field)
        assert list(Detector(ruleset).run([event])), name
