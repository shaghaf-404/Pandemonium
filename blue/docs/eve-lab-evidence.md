# EVE lab evidence, 25 to 27 December 2026

Times are UTC unless a table says Cairo. Summary and limits: `response-evidence.md` and `known-limits.md`.
The raw files are on the lab PC and not in this repository.

Tests 6 to 13 ran in a separate Blue lab, before the machines moved into the team topology.

**Stand-ins (temporary network namespaces, not machines):** 10.10.30.10 in
test 6 (not the real DC-01), 10.10.30.50, 10.10.20.50 and 10.10.20.51.
**Real:** FW-CORE (OPNsense), CORE-SW and CTRL-BLUE (VyOS), Wazuh 4.14.11,
Suricata 8.0.8. All SQL and script text is test input.

Two cautions:
- The mirror copies more than one port, so one request can appear up to three
  times in Suricata and Wazuh. Do not count raw alerts as attacks.
- Wazuh shows `172.25.0.1` as the location for device logs. The real device is
  in the host name.

## Device logs: real SSH sign-ins to the two VyOS nodes, by syslog

    {"timestamp":"2026-12-25T11:02:06.130+0000","rule":{"id":"5715","level":3,"description":"sshd: authentication success."},"location":"172.25.0.1","host":"ctrl-blue"}
    {"timestamp":"2026-12-25T11:02:06.157+0000","rule":{"id":"5501","level":3,"description":"PAM: Login session opened."},"location":"172.25.0.1","host":"ctrl-blue"}
    {"timestamp":"2026-12-25T11:02:09.134+0000","rule":{"id":"5715","level":3,"description":"sshd: authentication success."},"location":"172.25.0.1","host":"core-sw"}
    {"timestamp":"2026-12-25T11:02:11.262+0000","rule":{"id":"5502","level":3,"description":"PAM: Login session closed."},"location":"172.25.0.1","host":"core-sw"}

## Test 6: firewall rules for SOAR, 10:49:56 (`nc -z -w3 <host> <port>`)

    10.10.40.10 -> 10.10.30.10:5986  ALLOWED  (expected ALLOWED) normal
    10.10.40.10 -> 10.10.30.10:22    BLOCKED  (expected BLOCKED) normal
    10.10.40.30 -> 10.10.30.10:5986  BLOCKED  (expected BLOCKED) normal
    pfctl -t PANDEMO_ISOLATE -T add 10.10.30.10   (by hand, not by SOAR)
    10.10.40.10 -> 10.10.30.10:22    ALLOWED  (expected ALLOWED) isolated
    10.10.30.10 -> 10.10.99.1:443    BLOCKED  (expected BLOCKED) isolated
    10.10.30.10 -> 10.10.40.10:1515  BLOCKED  (expected BLOCKED) isolated
    isolated hosts left: 0

FW-CORE log, count / interface / action:

    2 vlan0.30 block in 10.10.30.10->10.10.40.10:1515
    3 vlan0.30 block in 10.10.30.10->10.10.99.1:443
    3 vlan0.40 block in 10.10.40.10->10.10.30.10:22
    1 vlan0.40 pass  in 10.10.40.10->10.10.30.10:5986
    1 vlan0.40 pass  in 10.10.40.10->10.10.30.10:22   (while isolated)

## Test 7: blocked connections to a Wazuh alert (`nc`, 22 tries)

11:02:51.102 start, 11:03:00 end: 10.10.30.50 -> 10.10.40.10:9999.
FW-CORE log: 22 matching lines, for example

    <134>1 2026-12-25T11:03:00+00:00 FW-CORE.internal filterlog ... vlan0.30,match,block,in,4,...,tcp,60,10.10.30.50,10.10.40.10,57178,9999,0,S

Wazuh:

    {"timestamp":"2026-12-25T11:02:58.186+0000","rule":{"id":"87702","level":10,"description":"Multiple pfSense firewall blocks events from same source."},"agent":"wazuh.manager","location":"172.25.0.1","host":"FW-CORE.internal","src":"10.10.30.50","dst":"10.10.40.10","dport":"9999"}

## Test 8: Suricata on the mirror port pnet8, 11:04:38 (`curl`, one request)

    10.10.30.50 -> 10.10.40.10:1514  /rest/products/search?q=apple'%20OR%201=1--
    {"timestamp":"2026-12-25T11:04:41.782+0000","rule":{"id":"100100","level":8,"description":"Suricata (Pandemonium rule): PANDEMONIUM SMOKE SQL injection tautology in URI"},"location":"/var/log/pandemonium/suricata/eve.json","src":"10.10.30.50","dst":"10.10.40.10","dport":"1514","signature":"PANDEMONIUM SMOKE SQL injection tautology in URI"}

A first try at 11:03:47 gave nothing: Suricata was still loading its rules.

## Test 9: multi-stage attack, stock Suricata setting

`nc -z -w 1` on ports 22 80 139 445 3389 8080, then `curl`.
10.10.20.50 (Users) -> 10.10.30.50 (Servers).

    11:09:03.393 scan starts, port 80 open
    11:09:03.453 200 /
    11:09:03.499 200 /?id=1%27%20OR%20%271%27%3D%271
    11:09:03.529 200 /?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E
    11:09:03.557 404 /.git/config
    11:09:03.590 404 /admin
    11:09:03.635 200 /?id=1%20UNION%20SELECT%20username,password%20FROM%20users--
    {"timestamp":"2026-12-25T11:09:03.861+0000","rule":{"id":"86601","level":3,"description":"Suricata: Alert - ET INFO Python SimpleHTTP ServerBanner"},"src":"10.10.30.50","dst":"10.10.20.50"}

The only alert is about the server banner, so the sensors missed the attack.
Two earlier tries failed because of the test setup (web server not ready, then
a stale ARP entry). Their output is kept on the PC.

## Test 10: SOAR isolate_host_core, DRY-RUN, nothing sent

    POST https://10.10.99.3/api/firewall/alias_util/add/PANDEMO_ISOLATE      {"address":"10.10.20.50"}
    POST https://10.10.99.3/api/diagnostics/firewall/kill_states             {"filter":"10.10.20.50"}
    GET  https://10.10.99.3/api/firewall/alias_util/list/PANDEMO_ISOLATE     (verify)
    POST https://10.10.99.3/api/firewall/alias_util/delete/PANDEMO_ISOLATE   {"address":"10.10.20.50"}   (rollback)

## Test 11: same attack, EXTERNAL_NET=any (EVE override only)

53,813 rules loaded, 0 failed. 11:12:12.694 scan starts, 11:12:12.938 end.

    {"timestamp":"2026-12-25T11:12:14.780+0000","rule":{"id":"100101","level":10,"description":"Suricata high severity: ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt"},"src":"10.10.20.50","dst":"10.10.30.50","dport":"80"}
    {"timestamp":"2026-12-25T11:12:14.785+0000","rule":{"id":"100101","level":10,"description":"Suricata high severity: ET WEB_SERVER SELECT USER SQL Injection Attempt in URI"},"src":"10.10.20.50","dst":"10.10.30.50","dport":"80"}
    {"timestamp":"2026-12-25T11:12:12.837+0000","rule":{"id":"100102","level":6,"description":"Suricata medium severity: ET HUNTING curl User-Agent to Dotted Quad"},"src":"10.10.20.50","dst":"10.10.30.50","dport":"80"}

## Test 12: normal browsing, same setting (10.10.20.51, six page requests, 11:12:25)

Level 10 alerts: none. Notes: rule 100102 (level 6, curl) and 86601 (level 3, server banner).

## Test 13: Blue's Sigma rules, run afterwards on saved data (not live)

`pandemonium-blue normalize --eve ... --wazuh-file ...`, then `pandemonium-blue detect events.jsonl`

| Data | Events | Detections |
|---|---|---|
| Before (test 9) | 102 | 4 |
| After (test 11) | 130 | 4 |
| Benign (test 12) | 97 | 0 |

    11:12:12.826 high   T1190      SQL injection in a request URI
    11:12:12.854 medium T1189      Cross-site scripting payload in a request URI
    11:12:12.886 medium T1595.003  Probe for sensitive web files (/.git/config)
    11:12:12.936 high   T1190      SQL injection in a request URI

Not detected: `/admin`, and the port scan. That rule needs 30 ports in a minute
and Zeek records; the attack tried 6 ports and Zeek was off.

---

# Team topology (Pandemonium.unl), 25 Dec 2026 afternoon

All of the below ran after the installed Blue nodes were moved into the team's
own topology `Pandemonium.unl` (names, positions and links unchanged; 5 nodes
powered: FW-CORE, CORE-SW, CTRL-BLUE, DC-01, WS-01). SIEM/IDS/SOAR stay as
icons whose links now reach the EVE host's Docker (Wazuh + Suricata), per the
course rule. FW-CTRL and the other teams' nodes are still off (no images).

## WS-01: real Linux host

- Debian 13 genericcloud, 10.10.20.21 (Users VLAN), key-only login.
- Wazuh agent (ID 001) Active; auditd rules from `configs/auditd/pandemonium.rules`.
- A real auditd event raised a Wazuh alert.

## DC-01: real Windows host

- At the time of these tests: standalone Windows Server 2022 (DomainRole 2, NOT a promoted domain
  controller; eval expired). Its Wazuh agent name is DC-01.
- 10.10.30.10 (Servers VLAN). Wazuh agent (ID 002, group lab-windows-dc) Active.
- First DC-01 alerts: agent connected (rule 501), two Windows application
  errors (60602, level 9), a failed license activation (60646, matches the
  expired eval). Application and Security events raised alerts in Wazuh. First Security event:
  "System time changed" (event 4616, 12:11:42 UTC), raised when Kareem corrected
  the clock. No System or Sysmon events have been seen, and whether Sysmon is
  installed was not checked. There are no AD/Directory Service logs, so
  `disable_ad_account` cannot be shown on it.
- Sign-in test by Kareem at the console, both with a Wazuh alert: one wrong
  password (event 4625) at 12:17:55 UTC, rule 60122, level 5; then a successful
  sign-in (event 4624) at 12:18:04 UTC, rule 60118, level 3.
- Wazuh CIS benchmark for Windows Server 2022: 96 checks passed, 263 failed.
  This is a configuration check, not detection.
- DC-01's own event times were 8 hours ahead before 12:11:42 UTC. Wazuh's alert
  times are correct throughout.

## Live, approved, reversible SOAR containment on FW-CORE

Attack ran from the real WS-01 (10.10.20.21) against a stand-in web server in
Servers. Blue opened case `inc-f5d2d536b2f5` by itself ~19 s after the first
alert and proposed `isolate_host_core`. Kareem approved in the console; SOAR
applied it to the real OPNsense firewall; Kareem rolled it back.

| Step | Time (Cairo) |
|---|---|
| First high alert | 13:46:55 |
| Kareem approved | 13:52:00 (262 s approval wait) |
| FW-CORE blocked WS-01 | 13:52:04 (apply 3.9 s) |
| Kareem rolled back | 14:10:19 (0.6 s) |

- Detection → block (MTTC): 308.8 s. Block → recovery (MTTR): 1,095.8 s (the
  block was deliberately held while we captured before/after).
- Before: WS-01 reached the test server and the SOC. After: both blocked; the
  SOC could still reach WS-01; alias PANDEMO_ISOLATE held 10.10.20.21; FW-CORE
  logged 426 blocked packets. After rollback: WS-01 reconnected ~1 s later.
- SOAR's own verify step shows VERIFY_FAILED, so Blue treats the case as
  `partially_contained`. No GRC record was made for this case, because the
  incident had no exercise run ID. The failed verify is a code bug, not a firewall failure: `soar/adapters/base.py`
  `send_https` sends a Content-Type header on an empty-body GET, so OPNsense
  returns 400. The block was confirmed by the separate connection tests above.
  The fix was written after this run (commit 7429b33). It passed on FW-CORE in
  run-1901 the same evening, see [response-evidence.md](response-evidence.md).
- SOAR's OPNsense key was limited to the firewall alias/state functions (other
  endpoints returned 401), and was disabled again after the test;
  `live_playbooks` emptied.

---

# Second session, 25 Dec 2026 evening (times are UTC)

Drawing with the Docker clouds (18 nodes, 20 networks). Running: FW-CORE, CORE-SW, CTRL-BLUE, WS-01, later also DC-01.
Blue code 60d0dc9 until 20:21, then 467a2c1. These are harmless single actions, not a full attack.
Nothing was blocked and no SOAR action ran.

## Linux tests on WS-01, 20:14 to 20:20

| Test | Time | Blue |
|---|---|---|
| Quiet control window | 20:14:55 | quiet |
| sudo to a root shell | 20:15:35 | detected |
| Cron job | 20:15:56 | detected |
| systemd service | 20:16:17 | detected |
| SSH key added | 20:16:38 | **missed**: Wazuh had no file check on /home |
| SUID bit | 20:16:59 | detected |
| Shell opens an outbound connection | 20:17:20 | detected |
| Bulk read of made-up PII files | 20:17:40 | detected |
| Archive staging | 20:18:00 | detected |
| Log tampering | 20:18:20 | detected |
| 9 failed SSH sign-ins | 20:18:40 | detected |

This run: 9 of 10. There were two extra "bulk read of PII files" alarms at 20:14:35, while the test created
its own files. The SSH key test alone was repeated at 20:25:04, after a check on `authorized_keys` was added
to WS-01's group, and was detected 0.4 s later.

## One case from two sensors, 20:13:25

A read of /etc/shadow on WS-01 and a web SQL injection against a stand-in web server, 0.2 s apart. The saved
alerts were replayed through Blue in one poll: one case, `inc-c0d327be1cd1`, attacker 10.10.20.21, 8
detections. SOAR proposed isolating 10.10.20.21 on FW-CORE, as a dry run. 4 of the 8 detections were the
false canary alarm below. Alerts that arrive in different polls were not tested.

## Canary file

| Step | Time | Wazuh | Blue |
|---|---|---|---|
| Audit rules reloaded, old code | 20:13:05 | 80705 | **false critical alarm** |
| Canary audit rule reloaded, 467a2c1 | 20:22:44 | 80705 | quiet |
| Made-up empty canary created, read, deleted, 467a2c1 | 20:22:59 to 20:23:13 | 80790, 80784, 80791 | alarm for each |

Wazuh rule 100301 did not fire here, because the audit rules for the folder took the event before the
canary's own rule. With the order changed, 100301 (level 12) fired on WS-01 for creating, reading and deleting
a made-up empty canary, at 20:35:35, 20:35:39 and 20:35:41. The reload before it raised only 80705, level 3.
Blue was not run again on these three alerts.

## Lateral movement, 20:23:25

WS-01 (real) to APP-01 10.10.30.20 (stand-in) to 10.10.30.51 (stand-in), over SSH with one-time keys. Blue's
graph: `10.10.20.1 -> WS-01 -> APP-01 -> standin-c`, 2 detections, both high. The first hop, 10.10.20.1, is
the admin's own sign-in to WS-01 and not part of the test.

## DC-01 as a real domain controller, 21:04 to 21:06

Kareem set it up at the console: Windows Server 2022, domain `pandemonium.lab`, DNS on DC-01, audit policy on,
Sysmon 15.31, Wazuh agent 002 active. The first try of the logging step failed, because the Wazuh service was
slow to stop and stayed off. The second try worked. Blue code 467a2c1.

| Test | Time | Wazuh rule (level) | Blue |
|---|---|---|---|
| Normal program start | 21:04:46 | 67027 | quiet, as intended |
| PowerShell with an encoded command | 21:04:57 | 92057 (12) | detected |
| certutil decodes a file | 21:05:08 | 92072 (4) | detected |
| Kerberos ticket with RC4, the Kerberoasting pattern | 21:05:24 | 100312 (4) | detected |
| User added to Domain Admins | 21:05:35 | 60159 (12) | detected |
| Run key written with reg.exe | 21:05:45 | 92302 (6) | detected |
| Run key written with PowerShell | 21:05:58 | 100320 (3) | detected |
| WMI event subscription | 21:06:10 | 89502 (14) | detected |
| 5 sign-ins with an unknown user | 21:06:25 | 60122 (5) | quiet, Blue's limit is 15 |

7 of 7 attack tests detected and both quiet tests quiet. There were 10 detections; the 3 extra ones are second
hits for the encoded command, certutil and WMI tests. These are single harmless actions with made-up accounts,
not a full attack, and all test items were removed. No false alarm rate was measured. AS-REP roasting, DCSync
and lsass access were not tested here.

## The final drawing, 21:42 to 21:50

After the drawing was matched to the team's (13 nodes, 18 networks), FW-CORE, CORE-SW, CTRL-BLUE and WS-01 were
started again. FW-CORE's static routes were still there and WS-01 reported to Wazuh. The same harmless web attack from
WS-01, with Blue as in main 01c12a8 (the same package as 467a2c1), gave one case with 6 detections, and SOAR proposed
isolating 10.10.20.21 as a dry run. The SSH sign-in raised no false `/etc/shadow` case. DC-01 was not started again.

## FortiGate logs

Not proven. A stand-in for the FortiGate never reached FW-CORE, so no log came through the new UDP 514 rule.

---

# Third session, 26 Dec 2026, 02:20 to 02:37 UTC

Blue code 3a7c7d1, the team's drawing. The firewall block of this session, run-1902, is in
[response-evidence.md](response-evidence.md). SOAR could reach the firewall only from 02:28:28 to 02:32:34.

## A chain on DC-01, run-1903, 02:27:25 to 02:28:20

Harmless steps with made-up accounts, started by Kareem. SOAR was in dry run. Nothing was left behind.

| Step | Time | Technique | Wazuh rule (level) | Blue |
|---|---|---|---|---|
| Accounts created for the test | 02:27:27 | T1098 | 60109, 60110 (8) | no detection, Wazuh only |
| Twelve failed sign-ins | 02:27:31 | T1110.003 | 60204 (10) | detected |
| One normal sign-in | 02:27:46 | | 60106 (3) | quiet, as intended |
| PowerShell with an encoded command | 02:27:52 | T1059.001 | 92057 (12), 92213 (15) | detected |
| Kerberos ticket with RC4 | 02:27:59 | T1558.003 | 100312 (4) | detected |
| User added to Domain Admins and removed | 02:28:05 | T1098, T1484 | 60159 (12) | detected |
| Run key written | 02:28:11 | T1547.001 | 92302 (6), 92041 (10) | detected |

5 of 5 suspicious steps detected, all in one case, `inc-b26a3864c8ef`. SOAR proposed nothing, because DC-01 is critical.

**DC-01 had two cases, and noise opened both before the chain began.** The server's start-up (Wazuh rule 92201) and the
operator's own ping checks opened `inc-30952780a41e`, with an address. The next poll brought another start-up alert
without an address, which opened the second case. The chain was then added to that one, so it shares a case with noise.

## DC-01 left idle, 25 Dec, 21:07:10 to 21:42:00

Blue raised no detection and no case. Wazuh raised 251 alerts: 248 at level 3, 1 at level 4 and 2 at level 6. The server
was idle, so this is not a false alarm rate for normal office use.

## APP-01 as a container on pnet7, 02:35:42

The team's `pandemonium-targets:0.1.0` image at 10.10.30.20 answered WS-01 on port 80. One harmless request with SQL text
gave 3 Suricata detections and the case `inc-0084e656e889`. SOAR proposed nothing, because APP-01 is critical. The
application itself was not tested further.

## A sign-in path through the switch, 02:34:56: did not work

An administrator's SSH path from CTRL-BLUE through CORE-SW to WS-01 was refused at the second jump. No setting was changed.
So the device links in the lateral movement graph are still tested on sample lines only. No teammate's VPN address
answered in this session.

---

# Fourth session, 26 and 27 Dec 2026, the whole SOC inside EVE (times are UTC)

EVE ran on the laptop's Fedora under KVM. SOAR, the AI (qwen2.5:3b) and GRC ran with Docker on the EVE host, next to Wazuh,
Suricata and Zeek: five machines and ten containers. Files: [eve-host/soc](../eve-host/soc/README.md) and
[eve-host/fedora](../eve-host/fedora/README.md). Code: main 7a6a4d3 with two local changes, the watcher that does not wait
for the AI and one line on the Overview page. The two firewall blocks of this session, run-1906 and run-1907, are in
[response-evidence.md](response-evidence.md).

After a full laptop restart, everything was up again in 5 min 26 s (26 Dec, 19:23:31 to 19:28:57). Measured once.

## The chain on DC-01, twice, started by Kareem

The same harmless chain as run-1903. SOAR was in dry run and proposed nothing, because DC-01 is critical.

| Step | First run | Second run | Wazuh rule (level) |
|---|---|---|---|
| Started | 18:03:45 | 21:46:00 | |
| Twelve failed sign-ins | detected | detected | 60204 (10) |
| PowerShell with an encoded command | detected | detected | 92057 (12), 92213 (15) |
| Kerberos ticket with RC4 | detected | detected | 100312 (4) |
| User added to Domain Admins and removed | detected | detected | 60159 (12) |
| Run key written and removed | detected | detected | 92302 (6), 92041 (10) |
| Case | `inc-a23849a619a8` | `inc-64fb9418fadc` | |

5 of 5 suspicious steps detected in both runs, and nothing was left behind. Both cases were already open: the sign-in
before the chain starts `explorer.exe`, which raises a level 12 alert. That is a false alarm, and the chain joined it.

## The Linux chain on WS-01, twice

Nine harmless steps with made-up files, removed again, at 17:54 and 21:38. Each run opened one case, `inc-7dce1d578996` and
`inc-ba1dab01d7f5`. All nine steps ran, but which of them raised a detection was not counted here; the table of the second
session has that. SOAR has no playbook for these cases, so they stay with the analyst.

## The watcher while the AI is writing

`inc-70eeebb9a520` opened at 16:55:39 and got its AI answer at 17:00:57. In between, a second attack opened
`inc-1e24bc412d1c` at 16:57:29. Before the change, the watcher waited for the answer and read no new alerts.

## Broken access control (BOLA), 27 Dec, 04:22

A new Suricata rule, sid 9000501, for one source that asks for several `/resource/<id>` pages on APP-01.

1. Recorded traffic replayed through Suricata: the rule fired.
2. Live: 14 `curl` requests from WS-01, `/resource/2001` to `/resource/2014`. Suricata raised 14 alerts, Wazuh reported them as
   rule 100100 (level 8), and SOAR opened `inc-b60bc7e17de6` on APP-01 with 14 detections, about 10 s after the first one.

**This was a self-test with `curl`. Red's own access check has not been run against this rule.** The 14 alerts also show a limit:
the lab's mirror delivers each request three times, so the "three requests" were reached by every single one. See
[known-limits.md](known-limits.md).
