# Blue SRS traceability (CNC 411)

Baseline: Enterprise SRS v2.0. This lists every feature Blue owns or shares, where
it lives, what proves it, and what is missing.

| Status | Meaning |
|---|---|
| Done | The code exists and a test or a recorded run in `experiments/` exercises it. |
| Partial | Part of the requirement is done; the last column names the rest. |
| Not done | Nothing exists yet. |

"Docker lab" below means the containment lab in `docker/soarlab/`. "EVE lab" means
the EVE-NG tests of 25 December 2026, where the attacked web server was a stand-in.
[response-evidence.md](response-evidence.md) separates measured from simulated results. Test names refer to `blue/tests/`.

## Mandatory: M05 to M07

| ID | Requirement | Code | Evidence | Status | Missing |
|---|---|---|---|---|---|
| M05-01 | Logs from at least two perimeter sources | `configs/suricata`, `configs/zeek`, `normalize/mappers.py` | Suricata and Zeek replay in CI (`test_replay_docker`); FortiGate alert mapping (`test_normalize`). EVE lab: OPNsense and VyOS syslog and Suricata alerts reached Wazuh | Partial | A real FortiGate, which is Red's edge node |
| M05-02 | Windows and AD events (4624/4625, 4769, 4688, WMI, registry) | `detect/rules/sigma/windows`, `collect/evtx.py`, `configs/sysmon` | 42 of 49 public recorded attack logs caught (`experiments/windows-attack-samples`), 39 of 49 when replayed through a real Wazuh ([known-limits.md](known-limits.md)); `test_srs_coverage`. EVE lab: 7 of 7 single test actions detected on a real domain controller (process, Kerberos ticket, Domain Admins change, registry, WMI), and sign-ins 4624 and 4625 raised Wazuh alerts ([eve-lab-evidence.md](eve-lab-evidence.md)) | Done | Single harmless actions, not an attack chain. AS-REP roasting, DCSync and lsass access were not run live |
| M05-03 | Linux auth, syslog and auditd (sudo, cron, systemd, sockets) | `detect/rules/sigma/linux`, `configs/auditd` | Rule tests; `test_srs_coverage`. EVE lab: sudo, cron, systemd and outbound socket each detected live on a real Debian host (WS-01), 9 of 10 Linux tests in the first run ([eve-lab-evidence.md](eve-lab-evidence.md)) | Done | Single harmless actions, not a full attack |
| M05-04 | One canonical event schema | `events.py`, `normalize/`, `schemas/srs_event.schema.json` | `test_normalize`, `test_srs_coverage`; ECS and OCSF names in `srs-event-schema.md` | Done | |
| M06-01 | Correlation rules (T1558.003, T1110.003, T1557.002) | `detect/sigma.py`, 67 detecting rules in 66 files | 264 of 264 rule cases (`test_detect`); ARP spoofing through real Zeek (`test_srs_coverage`) | Done | |
| M06-02 | Behavioral ML | `detect/ml/` (119 flow features: SSH attempts, DNS entropy, per-host rates); lateral-movement graph in `detect/lateral.py` | `experiments/e1-rules-vs-ml`, `test_detect_ml`; the graph on scripted sessions and on real Zeek records of a generated capture (`test_lateral`, [detection.md](detection.md)). EVE lab: one SSH chain from WS-01 through two stand-in hosts detected | Partial | The graph uses fixed thresholds beside the ML models, not as a feature inside them, and public data could not test false alarms of the chain shape (`experiments/lateral-graph`) |
| M06-03 | Explanation on every detection and response | `detect/ml/shap_explain.py`, rule match evidence, `soar/report.py` | `experiments/e5-explanations`, `test_interop` | Done | |
| M06-04 | LLM/RAG triage with ATT&CK and asset criticality | `triage/`, `soar/priority.py` | 39 incidents, 100% valid citations, 67% alert agreement (`experiments/e6-llm-triage`); queue ordered by GRC criticality (`test_priority_delivery`); `test_triage` | Done | Triage is advice only; the low technique agreement (24%) is explained in [triage.md](triage.md) |
| M06-05 | Confusion matrix and threshold trade-off | `detect/final_eval.py`, `detect/ml/evaluate.py`, `detect/mixedos.py` | `experiments/final-evaluation` (all matrices, FPR, thresholds), `test_final_eval`, `test_mixedos` | Done | The mixed-OS matrix uses curated samples, not lab traffic |
| M07-01 | Vendor-neutral actions | `soar/adapters/` (FortiGate, OPNsense, Cisco IOS, AD, Wazuh, Docker lab) | 47 of 47 drills contained and rolled back in the Docker lab (`experiments/p5-soar`). EVE lab: three times, a real OPNsense isolated WS-01 after a person approved and released it on rollback; in the last two SOAR's own check passed ([response-evidence.md](response-evidence.md)) | Partial | FortiGate, Cisco IOS, AD and Wazuh adapters have only run dry; no VyOS adapter |
| M07-02 | Automatic on Tier 3/4, human approval on Tier 1/2 | `soar/autonomy.py`, `soar/engine.py` | `test_autonomy`, `test_soar` | Done | |
| M07-03 | Never cut off protected hosts | `soar/guards.py`, `configs/soar/soar.yaml` | 38 of 38 attacks on SOAR held (`experiments/p5-soar`), `test_soar` | Done | |
| M07-04 | Re-test Red's PoC; export MTTD, MTTC, MTTR | `interop/retest.py`, `soar/deliver.py`, `soar/report.py` | Docker lab: a stand-in finding was mitigated and GRC lowered its risk from 16 to 8 (`experiments/p5-soar/grc-kpis.csv`); `test_interop` | Partial | A re-test with a real Red finding; in the range the PoC is printed for Red to run |

## Shared: M01 and the dependencies

| ID | Requirement | Code | Evidence | Status | Missing |
|---|---|---|---|---|---|
| M01-02 | Read asset criticality from GRC | `interop/grc.py` | Against GRC's own server (`test_interop`) | Done | GRC's example list lacks five hosts Blue protects; `grc export` writes the import file for GRC |
| M01-03 | Correlate run ID and attack stage | `normalize/`, `configs/zeek`, `configs/suricata` | `test_normalize`, `test_srs_coverage` | Done | |
| M01-05 | Send incidents with explanation and times to GRC | `interop/grc.py`, `soar/deliver.py`, `soar/report.py` | Sent by itself when a case settles; accepted and shown by GRC's own server (`test_priority_delivery`, `test_interop`) | Done | |
| M01-06 | Role workspaces and audited actions | `console/roles.py`, `soar/store.py` | `test_console`, `test_soar` | Done | |
| DEP-01 | OpenAPI 3.0 and JSON Schema | `docs/openapi.yaml`, `schemas/`, `../contracts/` | `test_examples`, `test_contracts` | Partial | The shared contracts still say DRAFT; the team has to freeze them |
| DEP-02 | Run ID never reaches the ML | `detect/ml/features.py` | `test_dep02` | Done | |
| A-04 | Standalone and integrated modes | `interop/grc.py`, `examples/peers/` | `test_interop`, `test_examples` | Done | |

## Stretch and bonus: E01 to E08

| ID | Blue's part | Code | Evidence | Status | Missing |
|---|---|---|---|---|---|
| E02-01 | Flag drift and wait for a human | `detect/ml/drift.py`, `soar/autonomy.py` | `test_autonomy`; `experiments/e4-cross-dataset` | Partial | The guard does not mark every flow the model gets wrong as uncertain |
| E04-01 | Roles and tamper-evident audit log | `console/roles.py`, `soar/store.py` | `test_console`, `test_soar` | Partial | One sign-in shared with Red and GRC |
| E05-01 | Tokens, latency and cost per run | `triage/ollama.py`, `triage/evaluate.py` | Median 162.5 s, 3,098 prompt and 574 output tokens on average (`experiments/e6-llm-triage/summary.json`); local model, so no API fee | Partial | Token budgets and a FinOps page |
| E06-01 | Quality gate and fallback | `triage/validate.py`, `soar/watch.py` | `test_triage`; cases still open when the LLM is down (`test_watch`) | Partial | A queue that retries triage later |
| E08-01 | Duplicates, late events, malformed input, peer outage | `normalize/`, `interop/grc.py` | `test_normalize`, `test_interop` | Partial | The live evasion round with Red |

E01 is Red's, E03 is GRC's, and E07 (one timeline) is in GRC's dashboard, which shows
Blue's incident and explanation.
