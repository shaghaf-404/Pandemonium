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
| Firewall containment | `block_ip_edge` 8 of 8, `isolate_host_core` 8 of 8 | OPNsense: **measured once** on a real FW-CORE (below). FortiGate: dry run |
| Account containment | `disable_ad_account` 8 of 8, on a Linux account that stands in for AD | `Disable-ADAccount`: dry run |
| Host isolation | `kill_process_isolate_endpoint` 7 of 7, `quarantine_switchport` 8 of 8 | Wazuh active response and Cisco IOS: dry run |
| Human approval | Enforced in every run. In drills a script gives it | A person approved the EVE run after 262 s. The approval times in `experiments/e7-approval` are assumed |
| False positives | Reject closes the case, records the rule in `var/soar/feedback/false_positives.jsonl` and reports it to GRC (`test_priority_delivery`) | same code |
| Rollback | 47 of 47 drills, 9 of 9 chains | OPNsense: measured once. FortiGate, IOS and AD undo calls: dry run |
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
  the connection tests above. The header is fixed since (`test_https_call_announces_json_only_with_a_body`), but the fix has
  not run against the real firewall.
* The MTTR is long because the block was held on purpose to record the "while isolated" column.
* This is one run.

Also seen that day in Wazuh: OPNsense and VyOS logs, an audit event from WS-01, and from a real Windows Server 2022 some
Application events and three Security events (4625 and 4624, a failed and a successful sign-in; 4616, time changed). In
the evening that server became a real domain controller with Sysmon, and Blue detected 7 of 7 single test actions on it
([eve-lab-evidence.md](eve-lab-evidence.md)). No SOAR action ran against it.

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
* A second OPNsense run in which SOAR's own check passes.
* AS-REP roasting, DCSync and lsass access on the live domain controller. They were only checked on recordings and made-up
  events.
* A re-test with a verified Red finding.
