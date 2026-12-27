---
title: "Pandemonium — Red Team Technical Report (CNC 418)"
subtitle: "Offensive AI agent: plan · execute · verify · report"
date: "27 December 2026"
---

# Pandemonium — Red Team (CNC 418) Technical Report

## Title & team

**Project:** Pandemonium — an integrated Red / Blue / GRC cyber-range that plays one
continuous game of chess: Red attacks, Blue detects and contains, GRC re-scores risk
and changes the board for the next round.

**This report covers CNC 418 — the Red Team offensive agent (`pandemonium-red`, CLI `pandemo`).**

| Member | Course | Role | ID |
|---|---|---|---|
| Shaghaf | CNC 418 — Red | Offensive agent: engines, planner, verification, GRC interop | `<ID>` |
| Kareem  | CNC 411 — Blue | Detection, XAI, SOAR | `<ID>` |
| Alsafy  | CNC 419 — GRC | Framework mapping, ISRM, BIA, budget | `<ID>` |

> Repository: `github.com/shaghaf-404/Pandemonium` · package `pandemonium-red` 0.3.3 ·
> entry point `pandemo` · results (report + SARIF + ledger) under `out/`.

---

# 1. System architecture

Red is one of three standalone "brains" that exchange machine-readable records, all
correlated by a shared **`exercise_run_id`** and tagged with provenance
(*ai-inferred*, *verified*, or *human-approved*).

```
   GRC ──asset profiles──▶ RED ──verified finding + run_id──▶ BLUE
    ▲   GET /api/v1/assets/profile   POST /api/v1/findings        │
    │                                (JSON + SARIF 2.1.0)         │ incident + metrics
    └──◀── config change ◀── risk + plan ◀──────────────────────┘
                     ( the next move on the board )
```

**Cross-course contracts (Red's side):**

| Interface | Direction | Carries |
|---|---|---|
| `GET /api/v1/assets/profile` | GRC → Red | `asset_id`, `criticality_tier`, applicable standards |
| `POST /api/v1/findings` | Red → GRC & Blue | verified finding + `verified_poc`, as JSON **and** SARIF 2.1.0 |

**Red's internal pipeline (one round):**

```
 targets ─▶ PLANNER ─▶ EXECUTOR (hands) ─▶ VERIFIER (oracle) ─▶ TRUST GATE ─▶ GATEWAY ─▶ GRC
 (M02-01)   (M01/M03)   (HexStrike/mock)    (M04-02)            (M04-01/03)   (M01/M04-04)
```

A finding is only ever published if an **independent oracle** confirms it and the
**trust gate** agrees — scanner text alone is never enough. In the live demo the Red
agent on `RED-OPS-01` (`192.168.100.21`) reaches GRC over the control-plane VPN and
publishes to `http://192.168.100.40:8765`; the attack nodes (`SIM-EXT`, internal
`WS-01`) sit on the data plane so Blue's sensors see the traffic. The full host/zone
layout is in `lab/eve-ng/` (topology, IP plan, live topology screenshot).

---

# 2. Tools, models & frameworks

| Layer | Choice | Why |
|---|---|---|
| Language / packaging | Python ≥3.10, shipped as `pandemonium-red` on PyPI + GHCR image | one `pandemo` command, installs anywhere; container is non-root, read-only rootfs, all caps dropped |
| Planner ("brain") | **rule** playbook (default) or **LLM** via local **Ollama** | rule brain is deterministic and free; LLM is optional and self-hosted — no data leaves the lab |
| Execution ("hands") | **HexStrike** tool server (real) or a **mock executor** (`demo`) | real scans when a server is present; mock for a safe, no-setup run |
| Verification | custom deterministic oracles + optional **Playwright/Chromium** (XSS) | proof, not scanner text (M04-02) |
| Reporting | **SARIF 2.1.0** + Markdown + JSONL audit ledger | industry-standard, ingestible by Blue/GRC, CWE/MITRE tagged (M04-04) |
| Safety | hard-coded **default-deny allowlist** (YAML) + trust boundary | the agent refuses out-of-scope targets in code (M04-01) |
| Interop | small JSON-over-HTTP gateway to GRC | asset profiles in, findings out (M01) |

The four attack engines live in `pandemonium_red/engines/` (`web_session`,
`access_control`, `llm_rag`, `mobile_api`) and are registered in one `EngineRegistry`
selected by the planner.

---

# 3. SRS module coverage (M01–M12, E01–E08)

CNC 418 is responsible for the **M01–M04** offensive band (M05–M12 are Blue/GRC
course modules, satisfied by those teams and consumed by Red through the shared
contracts). Red's coverage:

| Module | Requirement | Where / how | Status |
|---|---|---|---|
| **M01** | Cross-course interop | `gateway.py` — asset profiles in, findings out, `run_id` headers | ✅ |
| **M02-01** | Target prioritisation | `gateway.prioritized_targets()` — most-critical first, allowlist-filtered | ✅ |
| **M02-02** | Web & Session | `engines/web_session.py` — XSS, boolean/time SQLi, SSRF (OOB), CORS/SOP, clickjacking, session reuse, CVSS 3.1 | ✅ |
| **M02-03** | Business Logic & Access Control | `engines/access_control.py` — BOLA/IDOR, traditional + **SDCT** counterfactuals | ✅ |
| **M02-04** | LLM & RAG | `engines/llm_rag.py` — direct/indirect injection, system-prompt leakage, insecure output handling | ✅ |
| **M02-05** | Mobile Backend & API | `engines/mobile_api.py` — OpenAPI/HAR/GraphQL ingestion, h/v authz, JWT, debug-route disclosure | ✅ |
| **M03** | Multi-step attack chaining + campaign | `orchestrator.py` — kill-chain + multi-round `chess` loop | ✅ |
| **M03-04** | Request budgets / throttling | `engines/budget.py` — `RequestBudget(max=200, per_target=120)` | ✅ |
| **M04-01** | Allowlist (default-deny) | `trust.py` + `config/allowlist.yaml` — refused in code before any packet | ✅ |
| **M04-02** | Evidence-based verification | `verify.py` — browser render, OOB callback, DB boolean/time, differential access | ✅ |
| **M04-03** | Anti-hallucination gate | `gateway.publish_finding()` → `trust.require_publishable()` — never publish the unverified | ✅ |
| **M04-04** | SARIF / CWE / MITRE reporting | `report.py` + `schemas/finding.schema.json` — SARIF 2.1.0 with technique IDs | ✅ |
| **E01** | WAF evasion (enhancement) | `--evade` — retry blocked scans with evasion techniques | ✅ (attempted) |
| M05–M12 | Blue detection / GRC governance | owned by CNC 411 / CNC 419; Red consumes profiles & emits findings | ↔ cross-course |

---

# 4. Key architectural questions & answers

**Q1 — How do you stop an AI agent from *hallucinating* vulnerabilities?**
Two independent gates. First, every candidate must pass a **deterministic oracle**
(M04-02): a canary reflected exactly, an out-of-band callback actually received, a
boolean/time DB differential, or a cross-user access differential. Second, the
**trust gate** (`require_publishable`, M04-03) refuses to publish anything whose
evidence does not re-derive — including a strict `run-NNNN` id format and
authorization-claim checks. In testing, a run with a malformed `run-id` produced
`0 published` precisely because the gate rejected all four findings: the guard works.

**Q2 — How do you keep an autonomous attacker *safe and in scope?***
A hard-coded **default-deny allowlist** (M04-01). The target is validated *in code*
before a single packet leaves; anything outside `127.0.0.1`, the DMZ, Servers, Users
and simulated-internet subnets is refused. A request budget (M03-04) bounds volume.

**Q3 — What makes a finding "verified" vs merely detected?**
`exploit-confirmed` needs a working proof (e.g. a rendered XSS or a returned
cross-user object); `detected-only` means a signal exists but exploitation was not
proven. Both are published with their status so Blue/GRC can weigh them — but the
provenance never over-claims.

**Q4 — How does Red integrate with Blue and GRC without coupling?**
Through narrow JSON/SARIF contracts over HTTP and one shared `exercise_run_id`. Red
pulls prioritised assets from GRC and pushes verified findings; it never calls a Blue
or GRC internal. On the range this runs over the control-plane VPN, so Red touches no
Blue/GRC host directly.

---

# 5. Architecture Decision Records (ADRs)

**ADR-1 — Deterministic-verifier-first.**
*Context:* AI scanners over-report. *Decision:* a finding is `verified` only by an
independent oracle, never by scanner text. *Consequence:* fewer, trustworthy findings;
directly closes the audit's M04-02/03 gap.

**ADR-2 — Ship as a PyPI package + container, keep services out of EVE-NG.**
*Context:* the course requires reproducible microservices outside EVE-NG.
*Decision:* `pip install pandemonium-red` / GHCR image; EVE-NG holds only the network
and victim endpoints. *Consequence:* one-command install anywhere; the demo is
reproducible and the attack box can be a thin Kali node.

**ADR-3 — Default-deny allowlist in code, not config-only.**
*Context:* an autonomous agent must never stray. *Decision:* enforce scope in the
trust layer before any I/O. *Consequence:* out-of-scope targets are impossible, not
just discouraged; safe to run unattended.

**ADR-4 — Standalone vs integrated mode.**
*Context:* Red must demo alone *and* feed GRC. *Decision:* `--mode standalone` writes
locally; `--mode integrated` also publishes to GRC. *Consequence:* the Red demo never
hard-depends on another team being up, yet the closed loop works when they are.

---

# 6. AI FinOps metrics

Measured on `RED-OPS-01` (Kali, isolated CPython 3.12 via `uv`).

| Metric | Value | Notes |
|---|---|---|
| Latency / round | **~0.18 s** (rule brain, mock hands) | `run --demo`, wall-clock |
| LLM tokens / run | **0** (default rule brain) | deterministic playbook — no model call |
| Cost / run | **$0** | no paid API; optional LLM is **local Ollama** (self-hosted) |
| Request budget | **≤200 / run, ≤120 / target** | `RequestBudget` bounds network volume (M03-04) |
| Publish round-trip | finding → GRC `POST /api/v1/findings` → accepted | confirmed live: **4 published to GRC** |

**FinOps posture:** the default path spends **zero tokens and zero dollars** — the
cost control *is* the architecture (rule brain + bounded budget). Enabling the LLM
brain adds latency but still no external cost because inference is local.

---

# 7. Multi-step attack-chain trace + PoC verification *(CNC 418 mandatory)*

### 7.1 Multi-round closed loop (`chess`)

```
$ pandemo chess --demo --rounds 3
  brain  rule playbook
  hands  mock (demo data, nothing sent)
  mode   standalone (run run-0001)
  style  chess campaign — up to 3 rounds

  round 1  3 verified, 3 published
  round 2  0 verified, 0 published
  campaign: 2 round(s), 0 asset(s) compromised, 3 detected only, 3 finding(s) published to GRC
  report  out/report-run-0001.md
  sarif   out/findings-run-0001.sarif
  ledger  out/ledger-run-0001.jsonl  (16 events)
```

### 7.2 The attack-chain trace (audit ledger, `recon → scan → verify → publish`)

```json
{"exercise_run_id":"run-0001","round":1,"stage":"recon","target":"http://10.10.30.20","action":"service discovery","outcome":"open"}
{"exercise_run_id":"run-0001","round":1,"stage":"web_scan","target":"http://10.10.30.20","action":"web vulnerability scan","outcome":"vuln","detail":"[CVE-2024-0001] [http] [high] http://10.10.30.20/admin"}
{"exercise_run_id":"run-0001","round":1,"stage":"verify","target":"http://10.10.30.20","action":"confirm web vulnerability","outcome":"scanner-confirmed"}
{"exercise_run_id":"run-0001","round":1,"stage":"publish","target":"APP-01","action":"report to GRC","outcome":"published","detail":"find-761cdd30"}
```

Every event carries the shared `exercise_run_id`, a stage, a target, and an outcome —
the complete provenance trail the panel can audit end-to-end.

### 7.3 Programmatic PoC verification (SARIF `verified_poc` + `chain`)

```json
{
  "ruleId": "T1046",
  "level": "warning",
  "message": { "text": "Exposed service on DB-01" },
  "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "DB-01" } } }],
  "properties": {
    "finding_id": "find-bc7f21a4",
    "exercise_run_id": "run-12262004",
    "verification_state": "verified",
    "confirmation": "exposure",
    "stride_category": "Information Disclosure",
    "verified_poc": "re-ran recon on 10.10.20.11; open service confirmed:\n22/tcp open ssh\n3000/tcp open http",
    "chain": [{ "order": 1, "target": "10.10.20.11", "technique": "T1046",
                "description": "fall back to confirming an exposed network service",
                "evidence": "re-ran recon ..." }]
  }
}
```

The `verified_poc` field is the *programmatic* proof: the engine re-executed the
check and recorded the exact evidence. SARIF is emitted to
`https://json.schemastore.org/sarif-2.1.0.json`, tool `Pandemonium-Red`, with MITRE
technique IDs and STRIDE categories — ready for Blue's SIEM and GRC's ledger.

---

# 8. Live execution evidence (real terminal screenshots)

All of the following were captured **live** on the engagement workstation during
preparation for this defense.

**8.1 The `pandemo` console + full command set** — one interface for the lab, the four
engines, and the campaign / reporting modes:

![pandemo console and help](screenshots/user-console-help.png)

**8.2 The live victim lab (`lab up` + `lab status`)** — five containerised targets up
and reachable; the self-contained range the engines actually run against:

![live Docker victim lab](screenshots/user-lab-live.png)

**8.3 Integrated run — verified findings published to GRC (live, over the control-plane VPN):**

![Red publishes verified findings to GRC](screenshots/02-integrated-grc.png)

**8.4 Attack-chain trace (audit ledger) + SARIF `verified_poc` (M04):**

![audit ledger and SARIF verified_poc](screenshots/04-evidence-ledger-sarif.png)

**8.5 Lab topology (EVE-NG, live):**

![EVE-NG live topology](../../../lab/eve-ng/topology/eve-live-topology-2026-12-26.jpg)

> Submission artifacts live under the Red `out/` volume: `report-run-*.md`,
> `findings-run-*.sarif`, `ledger-run-*.jsonl`, and per-finding `find-*.json`.

---

# 9. Deployment / user guide

**Install (modern Python):**
```bash
python3 -m venv ~/pdm && ~/pdm/bin/pip install pandemonium-red==0.3.3
pandemo --help
```
**Self-contained victim lab + the four engines (no other host needed):**
```bash
pandemo lab up                                   # start the Docker victims
pandemo webcheck    http://127.0.0.1:3000/       # M02-02 Web & Session
pandemo apicheck    http://127.0.0.1:8090/ --config lab-api.json        # M02-05
pandemo accesscheck http://127.0.0.1:8080/ --config lab-identities.json --strategy both  # M02-03
pandemo llmcheck    --fixture vulnerable-chatbot # M02-04
pandemo lab down
```
**Interactive console (one interface for everything):**
```text
pandemo
pandemo> status            # what's connected + mode
pandemo> mode integrated   # send verified findings to GRC
pandemo> demo              # full attack chain on mock data
pandemo> campaign          # real multi-step chain
pandemo> chess             # multi-round closed loop + ledger
```
**Report to GRC:** `--mode integrated --grc http://<grc>:<port> --run-id run-NNNN`
(or set `PANDEMO_GRC_URL`). The full defense scenario, per-host prerequisites and
troubleshooting are in `lab/eve-ng/RED-DEMO-SCENARIO.md`.

---

# 10. Division of work

The team runs one owner per course; within CNC 418 the Red components break down as:

| Red component | Module | Owner |
|---|---|---|
| Web & Session engine | M02-02 | Shaghaf |
| Access Control engine (+SDCT) | M02-03 | Shaghaf |
| LLM & RAG engine | M02-04 | Shaghaf |
| Mobile Backend & API engine | M02-05 | Shaghaf |
| Planner + chain + chess loop | M01/M02-01/M03 | Shaghaf |
| Verification + trust + allowlist + SARIF | M04-01…04 | Shaghaf |
| GRC interop (consumes profiles, emits findings) | M01 | Shaghaf ↔ Alsafy (GRC) |
| Findings consumed by detection | — | Shaghaf → Kareem (Blue) |

Cross-course integration (asset profiles in, findings/incidents across) is joint
work over the shared `contracts/`.

---

# 11. Limitations & honesty notes

- **Real scans need a HexStrike server.** Without one, `run`/`campaign` complete with
  0 verified findings (every attempt rejected); `demo` gives a no-setup run. This is
  by design — the anti-hallucination gate would rather publish nothing than guess.
- **Live victims depend on Host A.** Red's side (attacker, routes, GRC reporting) is
  verified; exploiting real victims needs the target host's edge + containers up.
- **GRC port.** The report endpoint was validated live on `:8765`; if the GRC team
  moves it, override with `--grc`.

---

*Prepared for the CNC 418 live defense, 27 December 2026. All evidence in this report
was produced by the live `pandemo` tool on the range and is reproducible from the
repository.*
