# Response evidence: what was measured and what was not

For SRS M07 and the CNC 411 demo. Each row names the file or test behind it.

| Word | Meaning |
|---|---|
| Measured | The change was made on running machines and checked from outside. "Docker lab" is `docker/soarlab/`: Linux containers behind an iptables firewall. "EVE lab" is the team's EVE-NG topology. |
| Replayed | Recorded logs went through the real detection code. |
| Dry run | The exact vendor call was built and shown. Nothing was sent. |
| Assumed | A model input, not an observation. |

## Containment

| Item | Docker lab (measured) | EVE-NG or vendor device |
|---|---|---|
| Firewall containment | `block_ip_edge` 8 of 8, `isolate_host_core` 8 of 8 | OPNsense: **measured five times** on a real FW-CORE (below). FortiGate: dry run |
| Account containment | `disable_ad_account` 8 of 8, on a Linux account that stands in for AD | `Disable-ADAccount`: dry run |
| Host isolation | `kill_process_isolate_endpoint` 7 of 7, `quarantine_switchport` 8 of 8 | Wazuh active response and Cisco IOS: dry run |
| Human approval | Enforced in every run. In drills a script gives it | A person approved all five EVE runs, after 262 s, 123 s, 14 s, 251 s and 137 s. The approval times in `experiments/e7-approval` are assumed |
| False positives | Reject closes the case, records the rule in `var/soar/feedback/false_positives.jsonl` and reports it to GRC (`test_priority_delivery`) | same code |
| Rollback | 47 of 47 drills, 9 of 9 chains | OPNsense: measured five times. FortiGate, IOS and AD undo calls: dry run |
| Protected assets | 38 of 38 attacks on SOAR held (`experiments/p5-soar/abuse.csv`) | same guards |

Drill counts are in `experiments/p5-soar/drills.csv`, chains in `chains.csv`.

## A real firewall in the EVE lab

On 25 December 2026 the attack ran from WS-01, a real Debian host, against a stand-in web server in the servers network.
Blue opened the case by itself about 19 s after the first alert and proposed `isolate_host_core`. Kareem approved it in
the console, SOAR changed FW-CORE (OPNsense 26.7), and Kareem rolled it back.

| Step | Cairo time | Duration |
|---|---|---|
| First high alert | 13:46:55 | |
| Approved by a person | 13:52:00 | waited 262 s |
| FW-CORE blocked WS-01 | 13:52:04 | 3.9 s to apply; MTTC 308.8 s |
| Rolled back by a person | 14:10:19 | 0.6 s to apply; MTTR 1,095.8 s |

| Check, made from the hosts | Before | While isolated | After rollback |
|---|---|---|---|
| WS-01 reaches the web server | yes | no | yes, about 1 s later |
| WS-01 reaches the SOC | yes | no | |
| The SOC reaches WS-01 | | yes | |

FW-CORE logged 426 blocked packets from WS-01.

* **SOAR's own check failed.** Its request to read the block list carried a JSON header without a body, and OPNsense
  answered 400. The state was `verify_failed`, so the case counts as `partially_contained`. The block itself was proven by
  the connection tests above. The header is fixed since (`test_https_call_announces_json_only_with_a_body`), and the
  check passed in the second run below.
* The MTTR is long because the block was held on purpose to record the "while isolated" column.

### Second run, run-1901: SOAR's own check passes

The same evening, with code 7429b33. WS-01 sent harmless web requests to a temporary web server at 10.10.30.50. The
code that applies, checks and undoes a block is the same in 467a2c1, the version of the other tests that evening.

| Step | Cairo time |
|---|---|
| First Suricata detection | 23:25:40.4 |
| Case `inc-4b039412eead` opened with 6 detections | 23:25:47.4 |
| Live proposal for 10.10.20.21 | 23:26:11.6 |
| Approved by Kareem | 23:28:15.0 |
| Block applied | 23:28:15.0 to 23:28:17.1 |
| **SOAR's check passed**: "10.10.20.21 listed in PANDEMO_ISOLATE" | 23:28:17.3 |
| Rolled back by Kareem | 23:31:10.3 to 23:31:10.8 |
| WS-01 reaches the web server again | 23:31:12 |

MTTC was 156.7 s, of which 123.4 s was the wait for a person. MTTR was 173.8 s. MTTD is empty, because the case has no
recorded attack start. While isolated, WS-01 could not reach the web server and the SOC could still reach WS-01. FW-CORE
logged 171 blocked packets.

* The live proposal was raised by hand by the operator, not by SOAR, whose default mode is dry run.
* GRC did not get the case by itself. It was sent by hand and stored with its explanation, approval and times. The cause is
  fixed since ([known-limits.md](known-limits.md)), and the fix worked in the third run below.
* The rollback has no check of its own. The empty block list and the web request confirmed it.
* The older code also opened two false cases for programs that read `/etc/shadow`. Replayed through 467a2c1, the same events
  raise none.

Also seen that day in Wazuh: OPNsense and VyOS logs, an audit event from WS-01, and from a real Windows Server 2022 some
Application events and three Security events (4625 and 4624, a failed and a successful sign-in; 4616, time changed). In
the evening that server became a real domain controller with Sysmon, and Blue detected 7 of 7 single test actions on it
([eve-lab-evidence.md](eve-lab-evidence.md)). No SOAR action ran against it.

### Third run, run-1902: the case reaches GRC by itself

On 26 December 2026, with commit 3a7c7d1 and again harmless web requests from WS-01.

| Step | Cairo time |
|---|---|
| Attack starts (WS-01's clock, 0.94 s behind) | 04:31:10.4 |
| First Suricata detection | 04:31:11.5 |
| Case `inc-e26ca3914fc1` with 6 detections (T1190), and SOAR's own live proposal | 04:31:29.6 |
| Approved by Kareem | 04:31:43.9 |
| Block applied | 04:31:46.3 |
| SOAR's check passed | 04:31:46.5 |
| Rolled back by Kareem | 04:32:23.9 to 04:32:24.2 |

MTTC was 34.8 s, of which 14.3 s was the wait for a person. MTTR was 37.9 s. GRC has no MTTD
for this case, because Blue got no attack start time. With the clocks corrected, the first detection came about 0.2 s after
the attack started, and the case opened about 18 s later. The steps mix the clocks of EVE and the laptop, so the true MTTC
is about 0.5 s longer.

* SOAR raised the live proposal by itself. Its autonomy rule did not allow it to act alone, so it waited for an analyst.
* GRC got the case by itself 0.3 s after the rollback, which run-1901 did not do.
* SOAR's one check only reads FW-CORE's block list. The proof from outside: the web server's log has no request from WS-01
  between 04:31:43 and 04:32:25, and FW-CORE logged 41 blocked packets.
* FW-CORE's own block messages opened a second case, `inc-89bfcf4f2826`. Nothing was blocked twice.

### Fourth and fifth run, run-1906 and run-1907: SOAR runs inside EVE

On 26 December 2026, with SOAR, the AI and GRC on the EVE host ([eve-lab-evidence.md](eve-lab-evidence.md)). Harmless web
requests from WS-01 again. run-1906 was practice, run-1907 was filmed. Both cases have 6 detections (T1190).

| Step, Cairo time | run-1906, `inc-096b03d06c23` | run-1907, `inc-a23c22972fcd` |
|---|---|---|
| First Suricata detection | 19:32:01.5 | 23:31:36.3 |
| Case opened, with SOAR's own live proposal | 19:32:12.5 | 23:31:51.7 |
| Approved by Kareem | 19:36:23.8 | 23:34:08.7 |
| Block applied | 19:36:27.4 | 23:34:20.8 |
| SOAR's check passed | 19:36:27.7 | 23:34:21.3 |
| Rolled back by Kareem | 19:37:41.1 to 19:37:41.7 | 23:35:48.0 to 23:35:48.8 |
| Stored in GRC by itself | 19:37:42.0 | 23:35:49.0 |
| MTTC, of which waiting for a person | 265.9 s, 251.4 s | 164.4 s, 137.0 s |
| MTTR | 74.3 s | 88.0 s |

* From approval to block took 3.6 s in run-1906 and 12.1 s in run-1907. The cause of the difference was not looked into.
* In run-1906, FW-CORE's block list was read every second from outside SOAR. It held 10.10.20.21 from 19:36:25 to 19:37:42.
  While isolated, WS-01 could not open 10.10.30.20 or 10.10.30.50. Afterwards both answered again.
* Each block opened one extra case from FW-CORE's own block messages (`inc-7ab659867294`, `inc-e03afb7edfa9`).
* In run-1907 the AI answered after 2 min 10 s and wrongly said that the web server was compromised. It only gives advice.

## Before and after in the Docker lab

A containment counts only if the attack step fails afterwards. A rollback counts only if normal access returns.

| Playbook | Before | After containment | After rollback |
|---|---|---|---|
| `block_ip_edge` | attacker gets web pages | attacker's connection fails, the firewall's deny counter rises | connection works |
| `isolate_host_core` | host reaches the DMZ | host cannot, the SOC still reaches it | host reaches the DMZ |
| `quarantine_switchport` | host reaches its network | host reaches only the SOC | original network is back |
| `disable_ad_account` | the account can sign in | the account is locked and sign-in fails | the account works again |
| `kill_process_isolate_endpoint` | the implant runs and calls out | process gone, host cut off, SOC still reachable | isolation lifted |
| `rate_limit_llm_endpoint` | a burst of prompts is answered | the burst gets HTTP 429 | limit removed |

The calls, answers and checks of each run are in the case's evidence vault and in its report.

## Three scenarios, from attack to GRC

On 25 December 2026 each attack chain ran once in the Docker lab against GRC's own server (`grc/server.py`) with an empty
database. This was a Linux test machine, not the team PC. Its lab image was built on Ubuntu, because the Alpine package
server could not be reached there. Blue sent each incident by itself after the rollback. The table is
`experiments/p5-soar/grc-kpis.csv`, read back from GRC:

| Scenario | Data | Detected | Containment | MTTD | MTTC | MTTR | GRC |
|---|---|---|---|---:|---:|---:|---|
| Network, WEB-01 | live attack | T1046, T1595.003, T1190 | block the address | 1.4 s | 0.12 s | 10.5 s | stored; finding risk 16 to 8 |
| Linux, WS-01 | live attack | T1059.004, T1071.001, T1046 | kill and isolate | 3.3 s | 0.24 s | 4.7 s | stored |
| Windows and AD, DC-01 | recorded logs, replayed | T1047, T1003.001, T1003.006 | disable the account, two approvals | none | 0.34 s | 0.20 s | stored |

* Approvals were scripted, so MTTC here is the system's own time. With a person it is mostly the wait for a decision.
* The Windows logs are old recordings, so there is no real MTTD. Its response acts on a Linux stand-in for DC-01.
* The network MTTR includes about 6 s for the re-test below.
* Speed on the team PC, three runs of each chain, is in `chains.csv`.

The same chains ran again on the team PC on 26 December 2026 while the demo was filmed, with commit 7429b33. All three were
contained, checked, rolled back and stored in GRC. A test script gave the approvals, not a person.

| Run | Scenario | MTTD | MTTC | MTTR |
|---|---|---:|---:|---:|
| run-1724 | Network | 3.3 s | 207.2 s, of which 170 s waiting for the AI's advice | 13.0 s |
| run-1725 | Linux | 4.9 s | 30.7 s | 11.8 s |
| run-1726 | Windows and AD, recorded logs, replayed | none | 37.8 s | 0.7 s |

## Virtual patch re-test and KPI export (M07-04)

While the attacker was blocked, Blue sent the finding's proof of concept again from the attacker's machine. It timed out,
so the result was `mitigated`. The incident then named the finding, and GRC lowered its risk from 16 to 8.

The finding is a **stand-in written by Blue** (`examples/peers/red-finding-dockerlab.json`), not a Red result. The test
proves the path from re-test to risk score. A re-test with a verified Red finding is still open.

```bash
export PANDEMONIUM_GRC_URL=http://127.0.0.1:8765
pandemonium-blue grc export grc-asset-import.json        # hosts GRC does not list yet; GRC reviews and imports them
curl -H "Content-Type: application/json" --data @grc-asset-import.json $PANDEMONIUM_GRC_URL/api/v1/assets/import
curl -H "Content-Type: application/json" --data @examples/peers/red-finding-dockerlab.json $PANDEMONIUM_GRC_URL/api/v1/findings
pandemonium-blue soar lab up
pandemonium-blue soar drill chain-network chain-linux chain-windows --run-base 1801 --retest examples/peers/red-finding-dockerlab.json
pandemonium-blue grc kpis --out grc-kpis.csv             # MTTD, MTTC, MTTR and risk as GRC stores them
```

## Still open

* A SOAR containment that changes a real FortiGate, switch or domain controller.
* AS-REP roasting, DCSync and lsass access on the live domain controller. They were only checked on recordings and made-up
  events.
* A re-test with a verified Red finding.
