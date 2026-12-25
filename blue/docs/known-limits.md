# Known limits found in the EVE lab

Found on 25 December 2026 by running Blue beside the EVE-NG lab. None of these is fixed yet.

| Limit | Effect | Way around it |
|---|---|---|
| The Sigma rule `lin_shadow_access` does not know some normal Debian 13 programs: `wazuh-modulesd`, `wazuh-syscheckd`, `sshd-session`, `systemd-executor` | False alarms on `/etc/shadow` | Check the program name before acting |
| An incident takes the attacker's address only from its first detection | If a host alert comes first, the address is lost. In one dry run SOAR then suggested disabling an account instead of isolating WS-01 | The analyst checks the suggested playbook before approving |
| Suricata's `EXTERNAL_NET` excludes the lab networks | Most web attack rules skip attacks between two lab networks | Set it to `any` on the EVE host only. A global change would alter the dataset replay results |
| Wazuh's seven `lab-*` shared folders are created as root | The manager cannot write the merged agent settings into them. Seen on the EVE host and on the normal Docker stack | Correct the owner and mode inside the container. It held after a restart |
| auditd does not start if `/srv/pii` is missing, because the rules file then fails to load | No audit events from that host | Create the folder first |
| The case report says "Containment ran live." for a live proposal nobody has approved yet | Misleading text | Check the case status |
| On the EVE host, Wazuh shows `172.25.0.1` as the location of all device logs | The sender's address is hidden | Use the host name in the log line |

The scan rule needs 30 ports in a minute and Zeek records. A small scan of 6 ports was not detected.
