# Pandemonium :: Blue

The vendor-neutral SOC pipeline (CNC 411). It sees every Red move in the lab, explains why each alert fired, contains the attack only after a human approves, and hands measured results to GRC.

```
Collect › Normalize › Detect + Explain › Triage › Approve + Contain › Verify + Report
```

> Lab-only. Containment adapters refuse any target outside the lab subnets, and no AI output can trigger an action on its own.

## What's here so far (Phase 0: foundation)

| Path | What it is | Status |
|------|------------|--------|
| `pandemonium_blue/events.py` | `BlueEvent`, the one normalized shape every detector reads, with a stable `event_id` hash for dedup | done |
| `pandemonium_blue/metrics/` | confusion matrix (precision, recall, F1, accuracy, FPR) and MTTD / MTTC / MTTR | done |
| `schemas/blue_event.schema.json` | JSON Schema for a normalized event | done |
| `../contracts/` | shared schemas with Red and GRC (asset profile, incident, treatment) | draft, needs Red and GRC sign-off |
| `collect/`, `normalize/`, `detect/`, `correlate/`, `triage/`, `soar/`, `report/`, `bus/` | empty packages, one per pipeline stage | later phases |

## Run the tests

```bash
cd blue
python -m pip install -e ".[dev]"
python -m pytest -q
```

CI (`.github/workflows/blue.yml`) runs the same tests on every pull request that touches `blue/` or `contracts/`.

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
