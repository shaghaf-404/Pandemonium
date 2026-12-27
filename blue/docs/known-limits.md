# Known limits found in the EVE lab

Found from 25 to 27 December 2026 by running Blue beside the EVE-NG lab.

## Fixed in the code

Seen working in EVE that evening, on the real Debian host WS-01: the shadow rule, one case from two sensors with
the attacker's address, the Wazuh folders, the audit rules without `/srv/pii`, the quiet audit rule reload and the
SSH key check. The Windows fixes were seen working on DC-01 as a real domain controller ([eve-lab-evidence.md](eve-lab-evidence.md)). The other fixes were not repeated in EVE.

| Problem | Fix | Checked how |
|---|---|---|
| The rule `lin_shadow_access` raised false alarms for normal Debian 13 programs (`wazuh-modulesd`, `wazuh-syscheckd`, `sshd-session`, `systemd-executor`) | Their exact paths are allowed. The same name in another folder still alerts | Rule cases for each program |
| An incident took the attacker's address only from its first detection, so a host alert first lost it | The first detection that has an address fills it in. The incident id does not change | `test_detect` |
| Wazuh's seven `lab-*` shared folders were created as root, so the manager could not write the agent settings | A start script gives them to the `wazuh` user | The real 4.14.11 image: 7 permission errors before, 0 after, and all 7 groups got their settings |
| The audit rules failed to load when `/srv/pii` was missing | A rule the host cannot take is skipped | Real `auditctl` and `augenrules`: exit code 1 before, 0 after |
| The case report said "Containment ran live." for a live proposal nobody had approved | It says so only after an action was applied | `test_soar` |
| Suricata's `EXTERNAL_NET` leaves out the lab networks, so most web attack rules skip attacks between two of them | `SURICATA_EXTERNAL_NET=any` for the live sensor, set in `eve-host/eve.env`. The default and the dataset replays are unchanged | The real 8.0.8 image on one internal request: 0 alerts by default, 1 with `any` |
| On the EVE host, Wazuh gives `172.25.0.1` as the location of all device logs, because Docker there forwards them from its own address. Blue's cases then named the manager instead of the device | Blue takes the device's name from the log line's header. Wazuh's own screens still show the address | `test_normalize`, and test log lines through a running Wazuh |
| Wazuh drops most Windows events that are not suspicious on their own, and Blue only reads Wazuh's alerts. Of 40 made-up events, one for each positive Windows rule case, 26 never reached Blue, among them AS-REP roasting, DCSync, encoded PowerShell and lsass access | Local Wazuh rules 100310 to 100322 keep the events Blue reads | `test_wazuh_windows`, on the real 4.14.11 image: 38 of 40 now arrive. The other 2 are the ones the agents do not send |
| Live Wazuh doubles the backslashes and escapes the quotes in Windows events, so rules that match a path missed them | The extra escaping is undone before the rules run, also when a value holds a tab or line break | `test_normalize`, `test_wazuh_windows`, and the public attack logs below |
| Reloading the audit rules raised the critical canary file alarm, seen in EVE. A real touch under the canary's own audit key stayed silent in Wazuh | Blue ignores the key when an audit rule is only loaded or removed, and local Wazuh rule 100301 reports a touch. The canary's audit rule now comes before the ones for its folder, which used to take the event | EVE: a reload is quiet and a touch raises Blue's alarm, by file name. Rule 100301 did not fire there with the old order, and did with the new one. `test_wazuh_auditd` checks the rule and Blue's alarm together |
| A new SSH key in a home folder was missed on WS-01. The rule exists, but no Linux agent group watched the home folders | All four Linux groups watch `authorized_keys` files under `/home` and `/root`, and no other file there | EVE: missed in the first run, detected in a separate retest after the change. In the real 4.14.11 image, other files stay quiet |
| Blue's web rules (SQL injection, path traversal and others) never saw live requests, because Wazuh keeps plain HTTP records to itself. Red's SQL injection on WEB-01 was missed | Local Wazuh rule 100103 passes on requests whose address looks like an attack; Blue's own rules still decide | Red, Blue and GRC together in Docker: missed before, detected after. `test_wazuh_web` checks the web rule cases and ordinary requests |
| One pattern in the SQL injection rule could take practically forever on a request with many `/*a*/` parts, which would stop the watcher. The security scan of PR 51 found it | The pattern reads each comment in only one way | `test_rule_speed` runs every rule's patterns on text built to slow them down: over 20 s before, under 1 s after |
| A finished case could stay out of GRC. SOAR's own dry-run proposal for the same action was still open after the live block was rolled back, so the case never counted as settled. Rejecting it marked the whole case as a false positive | The dry-run copy is withdrawn after the rollback, an expired proposal settles its case, and rejecting a leftover no longer changes a case that was contained | Seen on the real FW-CORE in run-1901. `test_priority_delivery`. In EVE, the case of run-1902 reached GRC by itself after the rollback |
| auditd names users by number, and SOAR once proposed to disable the account "0" (dry run, nobody approved it) | A number from auditd is not used as an account name | `test_soar` |
| Windows writes `::1` as the source of its own local actions. Blue took it for an attacker's address, so nine tests on DC-01, replayed through the watcher, opened two cases instead of one | A loopback address on a known asset is not used as the attacker's address | `test_detect`, `test_watch` |
| The watcher waited for the AI's answer, 2 to 6 minutes for each case, and read no new alerts in that time | The AI now works in its own thread, one case at a time and the newest first | `test_watch_background`, which fails on the old code. EVE: a second case opened while the AI was still writing about the first |
| Inside Docker, the Overview page called step 5, approve and contain, "not started", because a container cannot see the containment lab | The page shows no state for that step there | `test_console` |

**Windows rules through a real Wazuh.** The 49 public attack logs were replayed through an isolated Wazuh 4.14.11 and then
Blue: 10 caught with the old Wazuh rules, 39 with all of these fixes. Read straight from the recordings, without Wazuh, it
is 42. Of the 10 missed, 7 are missed on the recordings too, and 3 raise no Wazuh alert (events 5145 and 4656 or 4663).
These are replayed recordings, not attacks on a live domain controller.

The address fix works inside one incident. If the host alert and the network alert reach the watcher in different polls,
they open two cases, and only the second one has the address. This happened on DC-01 on 26 December, with start-up noise and test pings.

## Still open

| Limit | Effect | Way around it |
|---|---|---|
| The scan rule needs 30 ports in a minute and Zeek records | A small scan of 6 ports was not detected | None; lowering it would raise false alarms |
| The agents do not send Windows events 4656 and 5145, because there are too many | The lsass handle case and the ADMIN$ copy case are not seen that way | Sysmon events 10, 17 and 18 cover most of the same attacks |
| On the real domain controller, only 7 single test actions and one harmless chain of 5 suspicious steps were run, all detected. AS-REP roasting, DCSync, lsass access and a real attack were not run there | Live results for those can be lower than on recordings | DC-01 has to audit the right events, see [eve-ng-telemetry.md](eve-ng-telemetry.md) |
| Lateral movement through a network device (WS-01 to CORE-SW to CTRL-BLUE) is linked by the device's name, tested on scripted sign-in lines only. In EVE, the test path was refused by a device, so it proved nothing. A device whose address or name is not under `hosts` in `configs/assets/lab-assets.json` is still not joined | A renamed or new device breaks the chain | Add its addresses there and its name to `NETWORK_DEVICES` in `detect/lateral.py` |
| `isolate_host_core` also cuts the host's Wazuh agent (port 1514), seen on WS-01 | An isolated host sends no logs until the rollback | The SOC can still reach the host, and the network sensors still see it |
| FW-CORE's own block messages open a second case for the isolated host | One extra case per isolation | Close it with the first one |
| A rollback on OPNsense has no check of its own | SOAR reports it as done without reading the block list again | Test the connection, as in the EVE runs |
| Starting a container again with the same address raises the ARP spoofing alarm, because its hardware address is new | One false case per restart in Docker, for example on each `docker compose run red` | Reject it as a false positive |
| The lateral movement graph raised no false alarm in 4,557 normal sessions of CIC-IDS2017, but no host there both receives and opens sessions, so the chain alarm was not really tested ([lateral-graph](../experiments/lateral-graph/README.md)) | A person must judge each alert | SOAR never acts on it alone |
| GRC's quality check marked the explanation of run-1902 as failed. That GRC version wants 10 fields for every case, among them score, confidence and top features, which only an ML detection can fill. GRC's pull request 60 asks each kind only for its own fields | With the old version GRC stores the case and shows the explanation, but its AI quality gate says "fail" | Blue now sends `rule` as the kind when a case comes only from sensor alerts. Blue sends no `confidence` for ML cases, so an ML-only case still fails the gate |
| The rule for broken access control (Suricata sid 9000501) counts requests to `/resource/`, not different ids. In the EVE lab each request arrives three times, so one normal page view is enough for an alert there | False alarms on APP-01 | Check in the case that the ids differ. It was tested with `curl` only, not yet with Red's own access check |
| Every sign-in on DC-01 opens a case because of `explorer.exe`, and so does its start-up | False cases, and a later attack can join one of them | Reject them as false positives; read the detections, not only the title |
| The local AI model can be wrong. In run-1907 it said that a web server was compromised, but the requests were a harmless test | An analyst could be misled | It is marked as advice only. A person decides on every live block |
