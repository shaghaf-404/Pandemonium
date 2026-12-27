# Pandemonium :: Blue

The vendor-neutral SOC pipeline (CNC 411). It sees every Red move in the lab, explains why each alert fired, contains the attack only after a human approves, and hands measured results to GRC.

```
Collect › Normalize › Detect + Explain › Triage › Approve + Contain › Verify + Report
```

> Lab-only. Containment adapters refuse any target outside the lab subnets, and no AI output can trigger an action on its own.

## Results, from detection to rollback

Every number comes from the file in the last column, which also says how it was made and what it does not show.

| Question | Result | Data | File |
|---|---|---|---|
| Confusion matrix, network flows | Blue's rules: F1 0.992, false alarms 0.36% on CIC-IDS2017 Friday; F1 0.568 and 2.11% on UNSW-NB15. XGBoost: 0.997 and 0.829 | public datasets, held-out blocks | [final-evaluation](experiments/final-evaluation/README.md), [e1-rules-vs-ml](experiments/e1-rules-vs-ml) |
| Confusion matrix, mixed systems | 132 attack and 131 benign samples, no mistakes | test samples written by Blue, not live traffic | [mixed-os](experiments/mixed-os/README.md) |
| A model on another dataset | Fails: F1 from 0.000 to 0.444 | CIC to UNSW and back | [e4-cross-dataset](experiments/e4-cross-dataset/README.md) |
| Windows attacks | 42 of 49 target files | public recordings | [windows-attack-samples](experiments/windows-attack-samples/README.md) |
| Red's tool classes | 11 of 11 attacks, no rule alert on the benign visitor | live in Docker | [red-tools](experiments/red-tools/README.md) |
| Real machines in EVE-NG | DC-01 7 of 7 single actions, and 5 of 5 suspicious steps of a harmless chain, in each of three runs; WS-01 9 of 10, the tenth caught in a retest | live, harmless actions | [eve-lab-evidence.md](docs/eve-lab-evidence.md) |
| Lateral movement graph, false alarms | none in 4,557 normal admin sessions. **Weak test**: no host there could form a chain | public dataset, two days | [lateral-graph](experiments/lateral-graph/README.md) |
| Why an alert fired | rules name the matched fields, ML gives its top 5 features. How often a person agrees is **not measured** | public datasets | [e5-explanations](experiments/e5-explanations/README.md) |
| Local LLM triage | 39 incidents, every final answer cites valid evidence, 67% agree on alert or benign | public datasets | [e6-llm-triage](experiments/e6-llm-triage/README.md) |
| Human or automatic approval | automatic action on every alert would have contained 14 benign hosts in 39 incidents | simulated, approval times assumed | [e7-approval](experiments/e7-approval/README.md) |
| Containment and rollback | 47 of 47 drills contained, checked and rolled back | live in the Docker lab, scripted approval | [p5-soar](experiments/p5-soar/README.md), [drills.csv](experiments/p5-soar/drills.csv) |
| Attacks on SOAR itself | 38 of 38 refused or held | Docker lab | [abuse.csv](experiments/p5-soar/abuse.csv) |

Times for each scenario, from the first attack step to containment and recovery:

| Scenario | MTTD | MTTC | MTTR | Rolled back | File |
|---|---:|---:|---:|---|---|
| Network, WEB-01, Docker lab | 1.4 s | 0.12 s | 10.5 s | yes | [grc-kpis.csv](experiments/p5-soar/grc-kpis.csv) |
| Linux, WS-01, Docker lab | 3.3 s | 0.24 s | 4.7 s | yes | same |
| Windows and AD, DC-01, recorded logs | **missing**: a recording has no attack start | 0.34 s | 0.20 s | yes, on a Linux stand-in | same |
| Network, real FW-CORE in EVE-NG, run-1901, approved by a person | **missing**: no attack start was recorded | 156.7 s, of which 123.4 s waiting for the person | 173.8 s | yes | [response-evidence.md](docs/response-evidence.md) |
| The same, run-1902 | **missing in GRC**; about 0.2 s by the corrected test clocks | 34.8 s, of which 14.3 s waiting for the person | 37.9 s | yes | same |

Approvals in the Docker lab are scripted, so those MTTC values are the system's own time.
What is still open: [known-limits.md](docs/known-limits.md).

## Run the whole Blue system

One command starts every part in order, checks each one before the next, and
opens the Blue console. Windows, PowerShell, from this `blue` folder:

```powershell
.\run-blue.ps1                    # or double-click run-blue.bat
```

| Step | What starts | Health check before going on |
|------|-------------|------------------------------|
| 1 | Python package (`pip install -e ".[soar]"` the first time) | imports work |
| 2 | Docker Desktop (started if it is not running) | `docker info` answers |
| 3 | Telemetry: Wazuh manager, indexer, dashboard, sensor tap, Suricata, Zeek | every container running, indexer cluster green, dashboard port open |
| 4 | Local LLM: Ollama with qwen2.5:3b (CPU build fetched once) | Ollama answers and has the model |
| 5 | Containment lab: 8 containers, no internet | every lab path and the no-internet check pass |
| 6 | First accounts (`admin`, `lead`) if none exist | passwords written to `var\soar\analysts-initial.txt` |
| 7 | Blue console on http://127.0.0.1:8765 | `/healthz` answers |

Profiles, because Docker Desktop has about 8 GB on a 16 GB PC:

```powershell
.\run-blue.ps1 -Profile full      # everything (default)
.\run-blue.ps1 -Profile demo      # LLM + containment lab + console, no Wazuh (lightest live demo)
.\run-blue.ps1 -Profile soc       # telemetry + LLM + console, no lab
.\run-blue.ps1 -Profile console   # console only; every results page reads files, no Docker
.\run-blue.ps1 -Profile local     # console + local AI, no Docker (for the test shop: localsite demo)
.\run-blue.ps1 -Port 8780 -NoBrowser
```

Stop everything (containers are removed, their data volumes kept):

```powershell
.\stop-blue.ps1                   # or stop-blue.bat; -KeepDocker leaves the containers running
```

Notes:

* Docker Desktop and EVE-NG (VMware) cannot run at the same time on this PC. The launcher warns when a VMware VM is running; quit Docker Desktop from the tray before starting EVE-NG.
* Everything the launcher prints is kept in `var\launcher\run-<time>.log`; the console's own log is `var\launcher\console.log`.
* An older approval UI still running on port 8765 is replaced. If it was started from an administrator window, press Ctrl+C there first.
* If PowerShell refuses to run the script (execution policy), use the `.bat` files; they run it for this one call only.
* `pandemonium-blue console health` prints the same checks at any time.

### The Blue console

Sign in with an account from `var\soar\analysts-initial.txt`. The `admin`
account makes the others (Admin, Accounts), each with a generated password
shown once. Every number on the console is read from files the pipeline
wrote on this machine; a page whose data is missing names the command that
produces it.

| Area | Pages |
|------|-------|
| Monitor | Overview (all six stages), System health (every container, Wazuh, Ollama, lab), Telemetry (sensors, normalized streams, latest Suricata alerts) |
| Detect | Incidents with the detections behind them, Sigma rules with tests and hits, ML models (E1, E4, SHAP figures, model cards), Honeytokens, Red tool check |
| Triage | LLM triage results (E6, prompt injection, retrieval) and each incident's cited claims |
| Respond | Approval queue, Cases (Approve, Reject, Roll back, live progress), Playbooks, Evidence vault (re-hashed on every view), NIST 800-61r3 Reports, SOAR results (drills, attacks on SOAR, E7) |
| Test | Outcomes (what each layer caught, missed, flagged by mistake and let through; what SOAR contained and what the guards refused), Rule lab, ML lab, Containment lab |
| Admin | Audit log with the kill switch, Accounts |

The three labs are for testing by hand:

- **Rule lab**: pick any of the rules' own test cases or write events in the
  same YAML format, run them through every Sigma rule, and see what fires.
- **ML lab**: 761 real flows from the held-out test blocks (every attack
  family, benign traffic, and XGBoost's own misses and false alarms), scored
  live by the three models against their frozen thresholds, with SHAP for
  each one. Change feature values and score again. The flows come from
  `pandemonium-blue console samples`, which the launcher runs once.
- **Containment lab**: pick a playbook and a target; SOAR runs its guards and
  renders the exact apply, verify and rollback commands without sending
  anything. Buttons try the classic tricks (block 0.0.0.0/0, isolate the SOC,
  disable `administrator`, command injection). On the Docker lab a tier 2
  analyst or above can raise a live test case: a second analyst approves it
  in the queue, SOAR applies it to the lab containers and verifies it, and it
  is rolled back from the case page.

Roles (`pandemonium_blue/console/roles.py`):

| Role | Can |
|------|-----|
| Viewer | read every metrics page (for GRC, teachers, management); no evidence, no actions |
| SOC analyst, tier 1 | also incidents, cases, evidence and triage claims; propose dry-run containment |
| SOC analyst, tier 2 | also approve or reject, propose live containment, read the audit log |
| Incident responder | also roll back and pull the kill switch |
| SOC lead | everything above, and resume after a halt |
| Administrator | accounts and system health, audit log, kill switch; cannot propose, approve or roll back (separation of duties) |

The SOAR engine still enforces its own rules under the roles: two different
analysts for a critical asset, the parameter hash the analyst saw, expiry,
and the allowlist guards. Accounts from the CLI:
`pandemonium-blue soar analyst add NAME --role tier1` (also `list`, `role`, `disable`, `enable`, `reset`).

## What's here so far (Phase 0 foundation, Phase 1 telemetry, Phase 2 normalize and label, Phase 3 detection, Phase 4 triage, Phase 5 containment)

| Path | What it is | Status |
|------|------------|--------|
| `docker-compose.yml` | Wazuh 4.14.11 (manager, indexer, dashboard), Suricata 8.0.8, Zeek 8.0.12, replay tap and tools | done |
| `configs/` | Wazuh manager, local rules and per-host agent groups; Suricata overrides and local rules; Zeek site policy; auditd; Sysmon notes | done |
| `pandemonium_blue/replay/` | pcap replay: offline (sensors read the pcap) and live (tcpreplay onto the tap), dataset runner, pcap generator | done |
| `pandemonium_blue/collect/` | readers for Suricata eve.json, Zeek logs (JSON and TSV) and Wazuh indexer alerts | done |
| `pandemonium_blue/stack.py` | `stack up / check`: start the stack and follow a test attack into Wazuh | done |
| `datasets/` | manifest for CIC-IDS2017 (corrected labels) and UNSW-NB15 pcaps | done; pcaps are downloaded by hand |
| `docs/telemetry.md`, `docs/eve-ng-telemetry.md` | how to run it, and how to deploy agents and sensors in EVE-NG | done; lab part waits on the EVE-NG host |
| `pandemonium_blue/events.py` | `BlueEvent`, the one normalized shape every detector reads, with a stable `event_id` hash for dedup | done |
| `pandemonium_blue/metrics/` | confusion matrix (precision, recall, F1, accuracy, FPR) and MTTD / MTTC / MTTR | done |
| `schemas/blue_event.schema.json` | JSON Schema for a normalized event (strict: unknown fields are rejected) | done |
| `pandemonium_blue/normalize/` | Wazuh, Suricata and Zeek mappers; validation, dedup, late events, run-id join (header, flow, Red step log, round window) and asset enrichment | done |
| `pandemonium_blue/metrics/labeler.py` | labels from Red's step log (lab runs), CIC-IDS2017 corrected flows or schedule, UNSW-NB15 ground truth | done; dataset labels need the downloads |
| `pandemonium_blue/correlate/` | events grouped by run and asset; detections from every layer grouped into incidents | done |
| `pandemonium_blue/detect/sigma.py`, `detect/rules/` | Sigma engine on Blue events (modifiers, conditions, v2 correlations) and 67 detecting rules in 66 files for network, web, LLM, Windows, Linux and honeytokens, each with positive and negative tests | done |
| `pandemonium_blue/detect/ml/` | flow features (119), RandomForest, XGBoost and IsolationForest, SHAP explanations, evaluation and figures | done |
| `pandemonium_blue/detect/deception/` | honeytokens (decoy accounts, canary file, fake API key, decoy host name) and their lab deployment kit | done; deployment waits on the lab |
| `experiments/`, `docs/model_cards/` | E1 rules vs. ML vs. combined, E4 cross-dataset, E5 explanations, Windows rules on public attack logs, ATT&CK coverage layer, model cards (`pandemonium-blue results`) | done |
| `schemas/detection.schema.json` | one detection from any layer | done |
| `docs/detection.md` | rules, ML, honeytokens, how results are produced | done |
| `configs/assets/lab-assets.json` | asset inventory in GRC's format | placeholder until GRC publishes theirs |
| `docs/normalize-label.md` | field mapping, normalizer rules, labeling rules | done |
| `../contracts/` | shared schemas with Red and GRC (asset profile, incident, treatment, Red step log, run window) | draft, needs Red and GRC sign-off |
| `pandemonium_blue/triage/` | local LLM triage: Ollama client (CPU-only fetch for slow links), ATT&CK v20.1 knowledge base, BM25 + embedding RAG index, evidence bundles, fixed prompt and JSON schema, citation validator with one repair turn, prompt-injection check | done |
| `experiments/e6-llm-triage/`, `docs/triage.md` | E6: citation validity, agreement, rejection rate, latency and retrieval recall on the Phase 3 incidents | done |
| `pandemonium_blue/redcheck.py`, `docker/redcheck/`, `docs/redcheck.md` | Red's tool classes (nmap, nikto, gobuster, sqlmap, hydra from Kali) against Juice Shop and OpenSSH on an isolated network, scored through Blue's sensors, rules and ML | done |
| `experiments/red-tools/` | which Blue layer catches each Red tool, and false positives on a benign visitor (`pandemonium-blue redcheck run`) | done |
| `pandemonium_blue/soar/` | SOAR: 6 playbooks, guards (allowlist, protected ranges, strict parameter patterns, kill switch), approval engine (N analysts, parameter hash, expiry), adapters with dry-run (FortiGate, OPNsense, Cisco IOS, AD, Wazuh active response, AI-01 admin API) and Docker-lab adapters, verify and rollback, hash-chained audit log, evidence vault, NIST SP 800-61r3 reports | done; OPNsense has run twice on a real device, the other device adapters only in dry-run |
| `pandemonium_blue/soar/web.py`, `pandemonium_blue/console/` | the Blue console: one role-based site over every stage, with the approval UI (FastAPI, CSP, CSRF, live progress over Server-Sent Events), health checks and account admin | done |
| `run-blue.ps1`, `stop-blue.ps1` (and `.bat`) | start and stop the whole Blue system in order, with health checks | done |
| `docker/soarlab/`, `configs/wazuh/active-response/` | containment lab: firewall, DMZ, users, servers, SOC and quarantine networks, no internet; endpoint containment script | done |
| `experiments/p5-soar/`, `experiments/e7-approval/`, `docs/soar.md` | drills of every playbook, attacks on SOAR itself, dataset dry-run, E7 human vs. automatic approval | done |
| `pandemonium_blue/interop/`, `docs/openapi.yaml` | GRC client (assets in, incidents out, retry outbox), virtual-patch re-test, OpenAPI 3.0 of the console's JSON endpoints | done |
| `examples/peers/` | mock Red and GRC payloads, and a walk through the pipeline from a fresh clone | done |
| `experiments/final-evaluation/` | every confusion matrix, FPR and threshold comparison on one page (`pandemonium-blue final-eval`) | done |
| `docs/response-evidence.md` | containment, the three scenarios and the re-test: measured, replayed, dry run or assumed | done |
| `docs/srs-traceability.md` | every SRS feature Blue owns: code, evidence, and what is missing | done |

## Run the telemetry stack

```powershell
cd blue
python -m pip install -e ".[dev]"
pandemonium-blue stack up       # Wazuh, Suricata, Zeek; first run makes TLS certs
pandemonium-blue stack rules    # once: ET Open rules
pandemonium-blue stack check    # replays a test attack and follows it into Wazuh
```

Dashboard: https://127.0.0.1:8443. Replay any capture with
`pandemonium-blue replay offline <pcap>` or `replay live <pcap>`; public
datasets with `pandemonium-blue datasets replay <id>`. Full guide:
[docs/telemetry.md](docs/telemetry.md). Lab deployment:
[docs/eve-ng-telemetry.md](docs/eve-ng-telemetry.md).

## Normalize and label

```powershell
pandemonium-blue normalize var/offline/smoke --out var/normalized/smoke --strict
pandemonium-blue label var/normalized/smoke/events.jsonl --steplog red-steps.jsonl
pandemonium-blue correlate var/normalized/smoke/labeled.jsonl
```

Inputs can also be the live sensor files (`--eve`, `--zeek`), Wazuh
(`--wazuh-indexer`, `--wazuh-file`) or a whole replayed dataset folder.
Every record read is emitted, a duplicate, skipped or rejected, and
`normalize.json` says how many of each. Full guide:
[docs/normalize-label.md](docs/normalize-label.md).

## Detect and measure

```powershell
python -m pip install -e ".[dev,ml]"
pandemonium-blue rules test                                   # every rule's test cases
pandemonium-blue rules matrix                                 # mixed-OS confusion matrix -> experiments/mixed-os/
pandemonium-blue detect var/normalized/unsw-0122/labeled.jsonl
pandemonium-blue results                                      # rules, features, training, evaluation, SHAP, tables
pandemonium-blue deception render                             # honeytoken scripts for the lab hosts
```

`results` needs the labeled CIC-IDS2017 Friday and UNSW-NB15 22-1-2015
replays from Phase 2 and writes everything under `experiments/`. Full guide:
[docs/detection.md](docs/detection.md).

## Triage with a local LLM

```powershell
pandemonium-blue triage setup                       # Ollama, qwen2.5:3b, ATT&CK v20.1, RAG index
pandemonium-blue triage bundle                      # evidence bundles from the Phase 3 incidents
python -u -m pandemonium_blue triage run            # streams one line per incident
pandemonium-blue triage eval                        # experiments/e6-llm-triage/
pandemonium-blue triage show <incident-id>
```

Every claim must cite the event, detection or incident ids it rests on; the
validator rejects uncited claims, ids that are not in the input, techniques
outside the retrieved ATT&CK pages and addresses or ports that the cited
evidence does not contain. Output stays `ai_inferred`. Full guide:
[docs/triage.md](docs/triage.md).

## Contain with analyst approval

```powershell
python -m pip install -e ".[soar]"
pandemonium-blue soar analyst add kareem --role lead   # asks for a password (--generate prints one)
pandemonium-blue soar lab up                           # Docker containment lab
pandemonium-blue soar drill                            # every playbook: attack, detect, approve, apply, verify, roll back
pandemonium-blue console serve                         # Blue console (approval UI included) on http://127.0.0.1:8765
pandemonium-blue soar abuse --live                     # Red-style attacks on SOAR itself
pandemonium-blue soar results                          # experiments/p5-soar/ and experiments/e7-approval/
```

Nothing on a Tier 1 or Tier 2 asset is applied without a named analyst's
approval (two for critical assets), and the LLM verdict never acts on its
own. Only Tier 3/4 assets can be contained by policy (`autonomy:` in
`configs/soar/soar.yaml`): a reversible edge block or rate limit, detection
confidence of at least 0.9, no ML drift warning, no tainted evidence, never a
protected asset; the policy approval is audited like a human one. Every target passes the
lab allowlist and protected-range guards, every step is in a hash-chained
audit log, and every case gets an evidence vault and a NIST SP 800-61r3
report. Full guide: [docs/soar.md](docs/soar.md).

## Everything in Docker (SRS rule: EVE-NG is only network and victims)

Windows (PowerShell):

```powershell
cd blue
copy .env.example .env
docker compose --profile certs run --rm wazuh-certs        # once
docker compose --profile soc up -d --build                 # Wazuh, Suricata, Zeek, Ollama, console, watcher
docker compose --profile soc run --rm blue-console soar analyst add kareem --role lead --generate
docker compose --profile soc run --rm blue-console triage setup   # once: LLM + ATT&CK index
docker compose --profile soc restart blue-watch
```

On Linux the commands are the same, with `cp` for `copy`, after
`sudo sysctl -w vm.max_map_count=262144` (Wazuh's indexer needs it).

The console restarts until the first account exists; that is expected, and it
comes up a few seconds after `analyst add`. Stop everything with
`docker compose --profile soc down` (data volumes are kept).

To connect GRC (`docker compose -f grc/docker-compose.yml up -d --build` from the
repository root), set `PANDEMONIUM_GRC_URL` in `blue/.env` and run the `up` line again:

- Docker Desktop: `http://host.docker.internal:8765`.
- Docker Engine on Linux: GRC listens on the host's loopback only, which
  containers cannot reach. Join it to Blue's network with
  `docker network connect --alias grc pandemonium-blue_default grc-grc-1`
  and use `http://grc:8765`.

### With Red and GRC, from the root `docker-compose.yml`

Blue's sensors listen to the replay tap by default, so they do not see Red's attacks in this stack until they
are pointed at the lab's DMZ network. From the repository root, on Linux, after the steps in the root README:

```bash
docker compose --profile tools run --rm rules-update                 # once: the Suricata rules
docker compose --profile soc run --rm blue-console soar analyst add NAME --role lead --generate
docker network inspect pandemonium_lab-dmz --format 'br-{{slice .Id 0 12}}'   # the interface name
```

Add this to the root `.env`, then run `docker compose --profile blue --profile soc up -d` again:

```
SENSOR_NETWORK_MODE=host
SENSOR_IFACE=br-...              # from the last command; it changes when the network is made again
SURICATA_EXTERNAL_NET=any
PANDEMONIUM_RUN_ID=run-0001      # the run id Red uses
```

Checked on 25 December 2026 in Linux Docker: Red's `webcheck` on WEB-01 opened a Blue case for its cross-site
scripting, which GRC stored with the explanation after `grc push`. A later run added the SQL injection to the
same case.

Checked on 26 December 2026 in Docker Desktop on Windows, with commit 784942f: everything started, and six harmless
requests from SIM-EXT to WEB-01 opened one case with 5 detections, which GRC stored with the explanation after
`grc push`. Red's own tool, containment and the KPIs were not run there. The console restarts until the first account
exists, so run the `analyst add` line before opening it. GRC gets a case by itself only once the case is settled.

Console: http://127.0.0.1:8766. Which EVE-NG images the Blue machine needs,
and how the lab reaches these containers: [docs/eve-ng-blue-host.md](docs/eve-ng-blue-host.md).

## Talk to GRC and Red (SRS v2.0)

```powershell
pandemonium-blue grc status                      # GRC URL, outbox, last delivery
pandemonium-blue grc assets --check              # live GET /api/v1/assets/profile (cache, then lab-assets.json fallback)
pandemonium-blue grc export FILE                 # Blue's hosts GRC does not list, for GRC to import
pandemonium-blue grc kpis --out grc-kpis.csv     # MTTD, MTTC, MTTR and risk, read back from GRC
pandemonium-blue grc push CASE                   # POST /api/v1/incidents; queued and retried if GRC is down
pandemonium-blue grc flush
pandemonium-blue retest ACTION finding.json      # virtual patch: re-run Red's PoC after containment
pandemonium-blue srs-export events.jsonl out.jsonl   # events in the SRS canonical field names
```

Set `PANDEMONIUM_GRC_URL` (or put it in `var/soar/range.env`). Without it Blue
runs standalone and writes incidents to `var/grc/standalone.jsonl`. If GRC runs with
sign-in, also set `PANDEMONIUM_GRC_TOKEN` to the `svc-blue` token from GRC. With a missing
or wrong token the incidents wait in the outbox. Field
mapping: [docs/srs-event-schema.md](docs/srs-event-schema.md).

## Live test on this PC, outside Docker

A small test shop runs on `http://127.0.0.1:8090` (three accounts, a search
box, an admin API), gets attacked from this PC, and Blue reacts end to end:

```powershell
.\run-blue.bat -Profile local            # the Blue console and the local AI, no Docker
pandemonium-blue localsite demo           # shop + case watcher + attack; leave it open
```

The attack is a password brute force on `alice`, SQL injection in the search
box and probing for `/.env` and `/.git/config`. The shop writes its request
log in Zeek's `http.log` layout (Zeek does not run on Windows outside
Docker), the watcher runs the Sigma rules over it and opens a case. In the
console, propose `disable_ad_account` (dry-run first, then live), approve it
as a second analyst, and SOAR locks `alice` through the shop's admin API and
checks that a sign-in now gets HTTP 423. Roll back unlocks her.
`pandemonium-blue localsite status` shows the lock. Attacker and shop are
both 127.0.0.1, and SOAR never blocks a loopback address, so locking the
account is the containment here. Everything stays on this PC.

## Go live in the EVE-NG range

The console you see on this PC is filled with experiment data (public
datasets, Red tool runs, Docker lab drills). For the range, start with a
clean case store and follow these steps in order.

1. **Keep the experiments as evidence and start empty.** Stop Blue, move the
   case store aside (it holds the hash-chained audit log the project report
   cites), start again: the launcher makes new admin and lead accounts.

   ```powershell
   .\stop-blue.ps1
   Move-Item var\soar var\archive-soar-experiments
   ```

2. **Device keys.** Copy `configs\soar\range.env.example` to
   `var\soar\range.env` (git-ignored) and fill in the keys. Put the real
   device addresses in `configs\soar\soar.yaml` under `environments: lab`.
3. **GRC's asset list.** `pandemonium-blue soar assets import grc-assets.csv --check`
   shows what changes, then run it without `--check`. A critical asset
   (DC-01, APP-01 today) needs two different analysts to approve.
4. **Check.** `pandemonium-blue soar check --reach` says PASS, WARN or FAIL
   for every key, address, device and the Wazuh indexer. Fix every FAIL.
5. **Start.** `.\run-blue.ps1 -Profile soc`. With the telemetry stack up,
   the case watcher starts too (`soar watch --env lab`): it reads new Wazuh
   alerts every 30 seconds, runs the Sigma rules over the last 15 minutes,
   and opens a case per attacker and asset, with LLM triage as advice. It
   never proposes, approves or applies anything. Its log is
   `var\launcher\watch.log`, and the Health page shows its last poll.
6. **Dry-run first.** Every range playbook starts dry-run only
   (`live_playbooks: []` in `soar.yaml`): analysts propose and approve, and
   SOAR shows the exact device call without sending it. When the team has
   watched a playbook do the right thing, add its name to `live_playbooks`.
7. **Leave the ML models as they are.** They are trained and evaluated only on
   the public datasets (corrected CIC-IDS2017 and UNSW-NB15). Range traffic is
   for live detection, not for training or tuning.

## Run the tests

```bash
cd blue
python -m pip install -e ".[dev]"
python -m pytest -q
```

`python -m pytest -q -m "not docker"` skips the tests that replay pcaps through the real sensor images.

Every push and pull request is also scanned for committed secrets
(`.github/workflows/secrets.yml`, rules in `.gitleaks.toml`).

CI (`.github/workflows/blue.yml`) runs the unit, contract and config tests on every pull request that touches `blue/` or `contracts/`, and a `replay` job that pushes an attack pcap and a benign pcap through Suricata and Zeek: the attack must alert, the benign one must not.

## Roadmap

| Phase | Goal | Gate |
|-------|------|------|
| P0 Foundation | scaffold, CI, shared contracts | scaffold merged, Red and GRC approve contracts, CI green |
| P1 Telemetry | Wazuh, Suricata, Zeek, Sysmon, auditd, firewall syslog | a test attack on S1 to S5 shows up with the right host and time |
| P2 Normalize | normalizer and labeler | every event validates or is counted as rejected; dataset v1 frozen |
| P3 Detect | ~40 Sigma rules with tests, 3 ML models with SHAP, honeytokens | rules vs. ML vs. combined table |
| P4 Triage | local LLM summaries that must cite evidence | citation validity measured on 30 incidents |
| P5 Contain | approval UI, 6 playbooks with verify and rollback | every playbook runs through the Approve button |
| P6 Integrate | close the loop with Red and GRC, run S1 to S7 | every scenario meets its pass criterion |
| P7 Deliver | report, demo video, defense | a teammate can run the repo from this README |

## Ground rules

- Everything stays inside the isolated EVE-NG lab.
- Every event carries `exercise_run_id` so one attack can be traced from Red's finding to GRC's treatment.
- AI output is `ai_inferred` until a human approves it.
- Work on `feature/<task>` or `fix/<issue>` branches; no direct pushes to `main`; another member reviews every PR.
