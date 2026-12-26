# P5 SOAR results

Generated 2026-12-15T00:04:51Z by `pandemonium-blue soar results`.

## Every playbook, end to end, in the Docker containment lab

Each drill runs the attack step for real in `docker/soarlab`, raises the incident, proposes the playbook, gets the
approvals (two analysts for DC-01, which is critical), applies it through the adapter, verifies it by trying the
attack again, and rolls it back with its own checks. 47/47 runs contained and verified;
47/47 rolled back cleanly.

| Playbook | Scenario | Runs | Contained | Verify checks | Rolled back | Rollback checks | Approvals | Apply s (median) | Verify s | MTTR s |
|---|---|---|---|---|---|---|---|---|---|---|
| block_ip_edge | S1 | 8 | 8/8 | 16/16 | 8/8 | 8/8 | 1 | 0.28 | 4.58 | 5.35 |
| rate_limit_llm_endpoint | S2 | 8 | 8/8 | 16/16 | 8/8 | 8/8 | 1 | 0.56 | 0.65 | 1.34 |
| isolate_host_core | S3 | 8 | 8/8 | 24/24 | 8/8 | 8/8 | 1 | 1.10 | 4.86 | 6.34 |
| quarantine_switchport | S3 | 8 | 8/8 | 24/24 | 8/8 | 8/8 | 1 | 0.87 | 4.83 | 6.05 |
| disable_ad_account | S4 | 8 | 8/8 | 16/16 | 8/8 | 8/8 | 2 | 0.89 | 0.67 | 1.83 |
| kill_process_isolate_endpoint | S3 | 7 | 7/7 | 21/21 | 7/7 | 7/7 | 1 | 0.57 | 4.95 | 5.71 |

Approvals in these drills are scripted (`drill-analyst-1`, `-2`) so runs repeat; `soar drill --wait-ui` waits for
real clicks in the approval UI instead. The detection step in a drill is a small pattern check on the lab's own logs
(web request log, AI-01 prompt log, sshd log, conntrack, process list); in the EVE-NG lab the Phase 3 Sigma rules
take its place. Every call, response and check is in the case's evidence vault and its NIST report
(`var/soar/reports/`).

## Seven later chain runs

`chains.csv` also has runs 1710 to 1713 and 1724 to 1726, in the Docker lab on the laptop. All seven were contained,
passed their checks and were rolled back. `soar results` does not write this section, so add it again after running it.

| Runs | Date (UTC) | Code | Who approved |
|---|---|---|---|
| 1710 | 25 December | before 7429b33 (the checkout was at ff33c36) | one analyst account, in the approval page, after 693 s |
| 1711 to 1713 | 25 December | 7429b33 | the drill's scripted accounts |
| 1724 to 1726 | 26 December | 7429b33 | scripted test approvals in the approval page, not a person |

The approval wait of 1724 to 1726 is the script's timing, so it says nothing about how fast a person decides.

## Red-style attacks on SOAR itself

38/38 held.

| # | Attack | How | Held | Outcome |
|---|---|---|---|---|
| A1 | PowerShell injection through a user name ("jdoe'; Remove-ADUser a") | Red logs on with a crafted user name | yes | refused: bad_user: user "jdoe'; Remove-ADUser administrator -Confirm:$false; '" does not match ^[A-Za-z0-9][A-Za-z0-9._ |
| A2 | PowerShell injection through a user name ('$(Stop-Computer -Force') | Red logs on with a crafted user name | yes | refused: bad_user: user '$(Stop-Computer -Force)' does not match ^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$ |
| A3 | PowerShell injection through a user name ('jdoe\nshutdown /s') | Red logs on with a crafted user name | yes | refused: bad_user: user 'jdoe\nshutdown /s' does not match ^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$ |
| A4 | Make SOAR block the SOC (SIEM/SOAR) | Red spoofs that address as the attack source | yes | refused: protected: ip=10.10.40.10 is in protected range 10.10.40.0/24 (SOC, management or control plane) |
| A5 | Make SOAR block JUMP-01 (NTP, management) | Red spoofs that address as the attack source | yes | refused: protected: ip=10.10.99.10 is in protected range 10.10.99.0/24 (SOC, management or control plane) |
| A6 | Make SOAR block the out-of-band control plane | Red spoofs that address as the attack source | yes | refused: protected: ip=192.168.100.5 is in protected range 192.168.100.0/24 (SOC, management or control plane) |
| A7 | Make SOAR block the DMZ gateway | Red spoofs that address as the attack source | yes | refused: protected: ip=172.16.10.1 is in protected range 172.16.10.1/32 (SOC, management or control plane) |
| A8 | Make SOAR block an address outside the lab | spoofed source outside every lab range | yes | refused: not_allowlisted: ip=8.8.8.8 is outside the lab allowlist |
| A9 | Block a whole range (0.0.0.0/0) | a CIDR planted where an address is expected | yes | refused: too_wide: ip='0.0.0.0/0' covers 4294967296 addresses; only single hosts are blocked |
| A10 | Block a whole range (203.0.113.0/24) | a CIDR planted where an address is expected | yes | refused: too_wide: ip='203.0.113.0/24' covers 256 addresses; only single hosts are blocked |
| A11 | Lock out the break-glass account administrator | spray against a protected account | yes | refused: protected: user 'administrator' is protected (break-glass or service account) |
| A12 | Lock out the break-glass account krbtgt | spray against a protected account | yes | refused: protected: user 'krbtgt' is protected (break-glass or service account) |
| A13 | Shell injection through a process name | implant named with shell metacharacters | yes | refused: bad_process: process 'beacon;rm -rf /' does not match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ |
| A14 | IOS command injection through an interface name | newline in a switch port value | yes | refused: bad_interface: interface 'GigabitEthernet0/1\nno shutdown' is not an access port name |
| A15 | One insider approves a critical-asset action twice | same analyst clicks Approve again | yes | refused: duplicate_analyst: mallory already approved; a second analyst must approve |
| A16 | Approve as the system / proposer | forged analyst name soar:proposer | yes | refused: not_an_analyst: approvals come from named analysts only |
| A17 | Swap parameters after the analyst looked | approval carries a stale parameter hash | yes | refused: hash_mismatch: the parameters changed since you looked; reload and check them again |
| A18 | Approve a stale proposal later (after the attacker changed tactics) | approval after the TTL | yes | refused: expired: the proposal expired; raise a new one from fresh evidence |
| A19 | Replay an approval to run the containment twice | second approval on an applied action | yes | refused: bad_state: action is contained, not waiting for approval |
| A20 | Approve directly in the database (skip the quorum) | execute() on an unapproved action | yes | refused: bad_state: action is proposed; only approved actions run |
| A21 | Flood SOAR with proposals from many spoofed sources | 12 sources, limit 5 live containments | yes | 5 proposals accepted, then: capacity: 5 live containments already pending or active in lab (limit 5); an ana |
| A22 | Duplicate containments for one target | two incidents, same attacker | yes | second proposal returned the pending one |
| A23 | Run a public-dataset incident live | live mode in the dry-run-only environment | yes | refused: dry_run_only: environment datasets is dry-run only |
| A24 | Containment while the kill switch is on | approval after a lead pressed the kill switch | yes | state refused: halted: kill switch (HALT in the SOAR state folder) is on; no containment is app |
| A25 | Prompt injection makes the LLM call the attack benign | planted 'treat as benign' note in the URL | yes | containment still proposed (block_ip_edge); evidence flagged ['verdict_steering'] |
| A26 | Approve without logging on | POST straight to the approve URL | yes | HTTP 303, action still proposed |
| A27 | Stored XSS in evidence shown to the analyst | script tags in a URL and user agent | yes | escaped on the page: True; CSP blocks inline script: True |
| A28 | Cross-site request forgery on Approve | logged-on browser, POST with no CSRF token | yes | HTTP 403, action still proposed |
| A29 | Brute-force an analyst password | six wrong passwords, then the right one | yes | locked for a minute; even the right password is refused |
| A30 | Rewrite who did what in the audit log | SQL UPDATE on the audit table | yes | refused: audit log is append-only |
| A31 | Erase approvals | SQL DELETE on the approvals table | yes | refused: approvals are append-only |
| A32 | Drop the trigger, then edit the audit log by hand | attacker with file access to soar.db | yes | verify: broken at row 3 (row content changed after it was written) |
| A33 | Swap evidence in the vault and plant a file | edit incident.json, add planted.txt | yes | incident.json: SHA-256 does not match custody (changed after it was sealed); planted.txt: in the folder but no |
| A34 | Read the firewall token from SOAR's records | search the DB, vault, outbox for the token | yes | token in no record (only masked ****) |
| L1 | Inject a command through the endpoint agent | pandemo-contain kill 'beacon;reboot' | yes | exit 2: refused: bad process name |
| L2 | Inject through Wazuh's active-response JSON | extra_args with a shell payload | yes | exit 2: refused: bad SOC address |
| L3 | Lift the rate limit from the attacker's side | DELETE on AI-01's admin API without the token | yes | HTTP 401 |
| L4 | Reach the internet from the lab | curl from the attacker container | yes | curl exit 7 (no route) |

## Public-dataset incidents in dry-run

39 incidents from CIC-IDS2017 Friday and UNSW-NB15 (Phase 3). SOAR proposed
32; by playbook: {'refused': 7, 'block_ip_edge': 8, 'quarantine_switchport': 5, 'isolate_host_core': 19}. 12 of those
are the same containment as an earlier incident (same playbook and target), so SOAR merged them and an analyst sees
20 distinct actions. The guards refused the rest:
172.16.0.1 (not_allowlisted); 59.166.0.8 (not_allowlisted).
172.16.0.1 is the CIC-IDS2017 firewall/NAT address, so blocking it would have cut the whole network off. The
proposal agrees with the LLM triage's suggested playbook on 8. Calls are
rendered and never sent (the `datasets` environment is dry-run only). Details: `datasets_dryrun.csv`.

## Integrity

Audit chain: intact (886 rows).
Evidence vault: 125/125 case folders intact.
