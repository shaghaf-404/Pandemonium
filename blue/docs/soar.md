# Phase 5: SOAR with analyst approval

SOAR turns an incident into a containment proposal, waits for named analysts
to approve it, applies it through an adapter, checks that it worked by trying
the attack again, and can roll it back. Everything it does is in a
hash-chained audit log, an evidence vault and a NIST SP 800-61r3 report.

```
incident ─► facts ─► playbook pick ─► guards ─► proposal ─► approve (1, or 2 for critical assets)
                                                                  │
                     report ◄── vault ◄── verify ◄── apply ◄──────┘     rollback (analyst or TTL)
```

The LLM triage from Phase 4 is shown to the analyst as advice only. E6 showed
that a single planted line in the evidence flips about half of its verdicts,
so no verdict, benign or malicious, starts or stops an action. Only a named
analyst can approve, and the engine enforces that, not the UI.

## Run it

```powershell
python -m pip install -e ".[soar]"                     # FastAPI UI; add [soar-lab] for the real lab devices
pandemonium-blue soar analyst add kareem --role lead   # asks for a password; --generate prints one
pandemonium-blue soar analyst add analyst2

pandemonium-blue soar lab up                           # Docker containment lab (below)
pandemonium-blue soar lab status                       # paths that must work, paths that must be cut, no internet
pandemonium-blue soar drill                            # all six playbooks end to end, scripted approvals
pandemonium-blue soar drill s4-password-spray --wait-ui   # waits for two analysts in the UI
pandemonium-blue soar drill chain-network chain-linux chain-windows   # three multi-stage attacks, one incident each
pandemonium-blue soar serve                            # http://127.0.0.1:8765

pandemonium-blue soar ingest datasets --propose        # Phase 3 incidents, dry-run proposals
pandemonium-blue soar ingest redcheck --propose        # Red tool runs from Phase 4 hardening
pandemonium-blue soar list
pandemonium-blue soar approve <action-id> --as kareem  # the CLI path, same rules as the UI
pandemonium-blue soar rollback <action-id> --as kareem --reason "false positive"

pandemonium-blue soar abuse --live                     # Red-style attacks on SOAR itself
pandemonium-blue soar report --all                     # var/soar/reports/<case>.md and .html
pandemonium-blue soar verify                           # audit chain and evidence vault
pandemonium-blue soar results                          # experiments/p5-soar/ and experiments/e7-approval/
pandemonium-blue soar halt                             # kill switch; resume lifts it
```

State lives in `var/soar/` (gitignored): `soar.db` (cases, actions, approvals,
audit), `vault/`, `reports/`, `outbox/` (bus messages), `feedback/`
(false positives for rule tuning), `analysts.json` (PBKDF2 hashes).

## Attack chains

`soar/chains.py` holds three multi-stage attacks. Each opens one incident with
one explained detection per stage, then goes through the same approval,
containment, check and rollback as a drill. Results go to
`experiments/p5-soar/chains.csv`.

| Chain | Stages | Where it runs | Response |
|---|---|---|---|
| `chain-network` | T1046, T1595.003, T1190 | live, Docker lab | block the address at the edge |
| `chain-linux` | T1059.004, T1071.001, T1046 | live, Docker lab | kill the process and isolate WS-01 |
| `chain-windows` | T1047, T1003.001, T1003.006 | replay of recorded Windows logs | disable the lab account, two approvals |

The network and Linux stages use small pattern checks. `chain-windows` uses the
Sigma rules on two public recordings, because the Docker lab has no Windows
machine. It reports no detection time, and its response acts on the lab's Linux
stand-in for DC-01, not on Active Directory. It needs the recordings and
`python-evtx` (in the `[ml]` extra); `--samples FOLDER` points to another copy.

On 25 December 2026 each chain ran three times on the team PC, on commit
`ff33c36`: 9 of 9 were contained, verified and rolled back. The approvals were
scripted, so `approval_wait_sec` is not a person deciding. The Windows chain has
no detection time, and its rollback has no check of its own (`rollback_checks`
is 0).

## Playbooks

| Playbook | Scenario | Lab adapter | Docker-lab adapter | Verify | Rollback |
|---|---|---|---|---|---|
| `block_ip_edge` | S1 web attack, outside source | FortiGate address + `PANDEMO-BLOCK` group (or OPNsense alias) | iptables `PANDEMO_EDGE` on fw | attacker reconnect fails; deny counters move | remove, reconnect works |
| `isolate_host_core` | S3 lateral movement | OPNsense alias + state kill | iptables `PANDEMO_CORE` (SOC still allowed) | host cut off from DMZ; SOC still reaches it | remove |
| `quarantine_switchport` | S3, attacker on the same VLAN | Cisco IOS: access VLAN 999, port bounce | move the container to the quarantine network | host reaches only the SOC | previous VLAN restored |
| `disable_ad_account` | S4 password spray | `Disable-ADAccount` over WinRM | `usermod -L -e 1` + kill sessions | account locked; logon fails | enable (unless it was disabled before) |
| `kill_process_isolate_endpoint` | S3 implant | Wazuh active response `pandemo-contain` | same script inside the container | process gone; host isolated; SOC reachable | release isolation |
| `rate_limit_llm_endpoint` | S2 prompt injection | AI-01 admin API | AI-01 admin API in the lab | limit set; burst gets 429 | limit removed |

Each playbook file (`pandemonium_blue/soar/playbooks/*.yaml`) holds its
parameters and where they come from, its approval class, its verify checks,
its rollback, its time-to-live, the ATT&CK mitigations it implements and the
CSF 2.0 categories it serves. `select()` ranks the playbooks that fit the
evidence: LLM endpoint first, then a user under credential attack, then a
named process, then the source's place in the network (same subnet: switch
quarantine; inside: core isolation; outside: edge block).

## Which case comes first

The approval queue and the case list are sorted by severity x asset
criticality, each from 1 (low) to 4 (critical). A medium alert on a critical
server (8) comes before a high alert on a medium workstation (6). An asset
nobody listed counts as high.

With `PANDEMONIUM_GRC_URL` set, the criticality is GRC's. Blue reads it at start
and the console reads it again every five minutes. New cases use the new value;
cases that are already open keep theirs. If GRC is down, its last answer is
used. An asset GRC does not list keeps the tier in `configs/assets/lab-assets.json`.

## Reporting to GRC

The console, the watcher, the drills and the CLI send a case to GRC by
themselves once it is settled: its containment was rolled back, or an analyst
rejected it as a false positive. The record holds the explanation, containment
state, MTTD, MTTC, MTTR and re-test results. GRC keeps the first record it gets
and refuses a changed one, which is why Blue waits for the end. To report a
containment that stays in place, use "Send to GRC now" on the case page.

GRC refuses an incident without a run id. Traffic from Red carries it; for live
cases without one, Blue uses `PANDEMONIUM_RUN_ID`. Set the same `run-NNNN` in
all three systems. A case that still has none is logged as `grc_not_sent`.

## Guards

Every parameter passes the guards twice: when it is proposed and again just
before it is applied.

* Addresses must be a single host (`/32`), inside the environment's
  allowlist, and outside the protected ranges: the SOC, management (JUMP-01,
  NTP), the out-of-band control plane and the gateways.
* User, process, interface, asset and container names must match strict
  patterns, so a crafted user name cannot become PowerShell or shell code.
  Protected accounts (administrator, krbtgt, root, the SOAR service account
  and the Blue admin account) are refused, and so are the protected assets
  (JUMP-01, SIEM-01, IDS-01, SOAR-01, ORCH-01, CTRL-BLUE).
* `datasets` is dry-run only. Live mode stops when `var/soar/HALT` exists.
* At most 25 live containments can be pending or active per environment, so a
  flood of fake incidents cannot lock the network down.
* A proposal identical to one already pending or active is merged into it.

## Approval

* Approvals come from named analysts (`soar analyst add`). Names starting with
  `soar` are reserved for the system. The proposer cannot approve, and one
  analyst cannot approve twice.
* Critical assets (DC-01, AI-01) need two different analysts; others need one.
* The approval carries the parameter hash the analyst saw. If anything changed
  since, the engine refuses it.
* Proposals expire after 30 minutes. Contained actions are lifted when their
  time-to-live runs out (`soar sweep`, which the UI server runs every minute).
* Reject marks the case a false positive and writes it to
  `var/soar/feedback/false_positives.jsonl` for rule tuning.

## Approval UI

`soar serve` binds to 127.0.0.1 only. Queue, case pages with evidence,
detections and triage, the approve/reject/rollback forms, a step bar
(Propose, Approve, Apply, Verify, Roll back) that updates live over
Server-Sent Events, the audit log, and the NIST report for each case.

* The Content-Security-Policy allows scripts only from `/static`, and every
  value is HTML-escaped, so script planted in evidence cannot run.
* Every POST needs the session's CSRF token and a same-origin `Origin`
  header. The cookie is HttpOnly and SameSite=Strict.
* Five wrong passwords lock the account for a minute.
* Evidence flagged by the taint scanner (prompt-injection text) is marked
  untrusted on the case page, and so is the triage built from it.
* A lead can pull the kill switch from the audit page.

## Records

* **Audit log:** an append-only SQLite table (triggers refuse UPDATE and
  DELETE) in which each row carries the SHA-256 of the row before it.
  `soar verify` recomputes the chain, so an edit made around the triggers
  still shows.
* **Evidence vault:** one folder per case. Files are never overwritten and are
  set read-only. `custody.jsonl` records each file's hash, who added it, when,
  and the audit head at that moment, and is hash-chained too. `verify` finds
  edited, missing and planted files.
* **Bus outbox:** `blue.containment` gets every state change and
  `blue.metrics` gets the GRC incident record (`contracts/schemas/incident.schema.json`),
  each with the audit head.
* **Report:** NIST SP 800-61 Rev. 3 (April 2025) is a CSF 2.0 Community
  Profile, so the report is organised by CSF categories: DE.AE detection and
  evidence, RS.AN analysis, RS.MA management and approvals, RS.MI containment
  and verification, RC.RP recovery, RS.CO reporting, and ID.IM lessons. It
  includes MTTD, approval wait, apply, verify, MTTC and MTTR.

## The Docker containment lab

The EVE-NG lab cannot run on the same PC as Docker Desktop, so
`docker/soarlab/compose.yml` gives every playbook something real to act on:

| Network | Subnet | Hosts |
|---|---|---|
| ext | 172.30.98.0/24 | attacker .66 |
| dmz | 172.30.97.0/24 | web .10 (HTTP), ai01 .20 (chat + admin API) |
| users | 172.30.96.0/24 | ws01 .21 (beacon process), ws02 .22 |
| servers | 172.30.94.0/24 | dc01 .10 (SSH accounts) |
| soc | 172.30.95.0/24 | soc .10 |
| quarantine | 172.30.93.0/24 | reaches the SOC only |

`fw` sits on every network at `.254` and forwards with the `PANDEMO_EDGE` and
`PANDEMO_CORE` chains. Nodes delete their default route, and IP masquerade is
off, so nothing reaches the internet (checked by `lab status` and abuse case
L4). Docker drops forwarding between `internal: true` networks, which is why
the networks are not marked internal.

Each drill runs the attack for real, detects it with a small pattern check on
the lab's own logs (web request log, AI-01 prompt log, sshd log, conntrack
events, process list), opens the case, and goes through the approval, apply,
verify and rollback steps. In the EVE-NG lab the Phase 3 Sigma rules take the
detection step's place.

## Results

`soar results` writes `experiments/p5-soar/` (README, CSVs and a results page)
and `experiments/e7-approval/`.

* **Drills:** 47 of 47 runs contained and verified, and 47 of 47 rolled back
  with their own checks, across all six playbooks (`drills.csv`). By playbook,
  the median apply time is 0.3 to 1.1 s and the median verify time 0.7 to 5 s.
* **Measured or simulated:** [response-evidence.md](response-evidence.md) marks
  every result as measured, replayed, dry run or assumed.
* **Attacks on SOAR:** 38 of 38 held (`abuse.csv`). These cover injection
  through user names, attempts to block the SOC, management, control plane,
  gateways or ranges, one-analyst and self-approval, parameter swaps, floods,
  the kill switch, planted prompt injection, XSS, CSRF and brute force on the
  UI, edits to the audit and vault records, secret leaks, and four live cases
  in the lab.
* **Public datasets (dry-run):** 39 Phase 3 incidents gave 32 proposals,
  merged into 20 distinct actions. The guards refused 7, six of them on
  172.16.0.1, the CIC-IDS2017 firewall/NAT address.
* **E7 human vs. automatic approval:** acting on the LLM verdict would have
  left 1 attack running and contained 9 benign hosts on clean evidence, and
  left 17 attacks running once the evidence was injected. SOAR's own time is a
  few seconds, so almost all of MTTC is the decision. The human approval times
  in E7 are assumptions, not measurements.

## When the EVE-NG lab is up

1. Set the secrets as environment variables on the SOC host: `FORTIGATE_TOKEN`,
   `OPNSENSE_KEY`/`OPNSENSE_SECRET`, `SWITCH_USER`/`SWITCH_PASSWORD`,
   `AD_USER`/`AD_PASSWORD`, `WAZUH_API_USER`/`WAZUH_API_PASSWORD`,
   `AI01_ADMIN_TOKEN`. They never go in the config or the repo.
2. Check `configs/soar/soar.yaml`, environment `lab`: the device addresses, the
   switch port map, the Wazuh agent map, and which firewall the edge block uses.
3. Install `configs/wazuh/active-response/pandemo-contain.sh` on the agents and
   add the `pandemo-contain` command to the manager.
4. Install `[soar-lab]` (Netmiko, pywinrm). Run each playbook in dry-run, read
   the rendered calls, then run it live once with `--wait-ui`.

## Limits

* Only the OPNsense adapter has changed a real device, once
  ([response-evidence.md](response-evidence.md)). FortiGate, IOS, AD and Wazuh
  have only run in dry-run: their calls follow the vendor APIs, but they have
  not touched a real device yet.
* Drill detection is a stand-in for the Sigma rules, and drill approvals are
  scripted so runs repeat. The UI path was tested by hand.
* Analyst sessions live in the server's memory, so restarting `soar serve`
  logs everyone out.
