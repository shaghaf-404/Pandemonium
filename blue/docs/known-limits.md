# Known limits found in the EVE lab

Found on 25 December 2026 by running Blue beside the EVE-NG lab.

## Fixed in the code, not yet repeated in EVE

| Problem | Fix | Checked how |
|---|---|---|
| The rule `lin_shadow_access` raised false alarms for normal Debian 13 programs (`wazuh-modulesd`, `wazuh-syscheckd`, `sshd-session`, `systemd-executor`) | Their exact paths are allowed. The same name in another folder still alerts | Rule cases for each program |
| An incident took the attacker's address only from its first detection, so a host alert first lost it | The first detection that has an address fills it in. The incident id does not change | `test_detect` |
| Wazuh's seven `lab-*` shared folders were created as root, so the manager could not write the agent settings | A start script gives them to the `wazuh` user | The real 4.14.11 image: 7 permission errors before, 0 after, and all 7 groups got their settings |
| The audit rules failed to load when `/srv/pii` was missing | A rule the host cannot take is skipped | Real `auditctl` and `augenrules`: exit code 1 before, 0 after |
| The case report said "Containment ran live." for a live proposal nobody had approved | It says so only after an action was applied | `test_soar` |
| Suricata's `EXTERNAL_NET` leaves out the lab networks, so most web attack rules skip attacks between two of them | `SURICATA_EXTERNAL_NET=any` for the live sensor, set in `eve-host/eve.env`. The default and the dataset replays are unchanged | The real 8.0.8 image on one internal request: 0 alerts by default, 1 with `any` |
| On the EVE host, Wazuh gives `172.25.0.1` as the location of all device logs, because Docker there forwards them from its own address. Blue's cases then named the manager instead of the device | Blue takes the device's name from the log line's header. Wazuh's own screens still show the address | `test_normalize`, and test log lines through a running Wazuh |
| Live Wazuh doubles the backslashes in Windows paths, so rules that match a path missed them. The 49 public attack logs, rewritten in that format, gave 37 caught instead of 42 | The doubled backslashes are undone before the rules run | `test_normalize`. The 49 logs have not been rerun in the live format with this fix |

The address fix works inside one incident. If the host alert and the network alert reach the watcher in different polls,
they open two cases, and only the second one has the address.

## Still open

| Limit | Effect | Way around it |
|---|---|---|
| The scan rule needs 30 ports in a minute and Zeek records | A small scan of 6 ports was not detected | None; lowering it would raise false alarms |
| Wazuh raises no alert for the Windows events behind the AS-REP roasting and DCSync rules (4768 and 4662) | Those two rules work on recorded logs but cannot fire live | Local Wazuh rules are being written |
| Lateral movement through a network device (WS-01 to CORE-SW to CTRL-BLUE) is not linked. A device's sign-in log gives its name, its next session gives its address, and the asset list has no entry that joins them | Only chains between known hosts raise the alert | Add the device's name and addresses to the asset list |
| The lateral movement graph has no measured false-alarm rate | A person must judge each alert | SOAR never acts on it alone |
