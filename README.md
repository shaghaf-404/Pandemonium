<div align="center">
♟️ Pandemonium
 
### A living cyber-range where attack, defense, and governance play one long game of chess.
 
*Think like attackers. Engineer like defenders. Decide like risk owners.*
 
![track](https://img.shields.io/badge/track-integrated%20Red–Blue–GRC-6C4AB6)
![courses](https://img.shields.io/badge/CNC-418%20·%20411%20·%20419-1D9E75)
![lab](https://img.shields.io/badge/lab-EVE--NG-185FA5)
![containers](https://img.shields.io/badge/run-Docker%20Compose-0C447C)
![status](https://img.shields.io/badge/status-in%20development-BA7517)
 
</div>

 
## The idea
 
Most security stacks are three strangers: offense scales badly, defense drowns in alerts, and governance lives in a spreadsheet that never hears about the attack until it's over.
 
**Pandemonium puts all three on one board.** An AI **Red** agent attacks a synthetic enterprise. A **Blue** pipeline watches, detects, explains itself, and contains the threat. A **GRC** brain holds the enterprise context, recalculates risk live, and issues a treatment decision — which is pushed back as a real configuration change on the defenses.
 
So the attacker never plays the same board twice. Every round is a move. **That's the game.**
 
---


# Project Description

**Background.** Enterprise security today is split across three disciplines that rarely operate as one system. Offensive testing is deep but manual and hard to scale against fast-changing web, API, and AI-integrated applications, while signature-based scanners generate high false-positive rates and miss logic flaws. Defensive operations drown analysts in alerts, and AI-driven detections are often opaque — a confidence score with no evidence behind it. Governance, risk, and compliance (GRC) remains largely a static, spreadsheet-driven exercise, disconnected from the live telemetry that should be driving risk decisions. The result is three silos that cannot react to one another in time.

**Motivation (integrated track).** Our team, *Pandemonium*, pursues the integrated Red–Blue–GRC track: we build all three systems and connect them into one platform where they exchange machine-readable information and respond to each other in a continuous, closed loop. The exercise behaves like a game of chess — the Red agent makes a move, the Blue pipeline detects and contains it, and the GRC engine recalculates risk and issues a treatment decision that is applied back as a concrete defensive configuration change, so the "board" the attacker faces is different in the next round. Every event is correlated through a shared `exercise_run_id`, and every record carries its provenance (AI-inferred, verified, or human-approved).

**Specific aims.**

1. An AI Red Team agent that plans, executes, and programmatically verifies multi-step attack chains against isolated lab targets restricted by a hard-coded allowlist, exporting findings as JSON/SARIF 2.1.0.
2. A vendor-agnostic Blue Team pipeline (SIEM/SOAR) with explainable detection, confusion-matrix evaluation, and multi-vendor automated containment with human-in-the-loop guardrails.
3. A standard-neutral GRC platform providing cross-framework mapping, pluggable ISRM scoring, a budget-constrained treatment optimizer, and BIA validation (RTO + WRT ≤ MTD, with RPO as a separate bound).
4. An integration layer — shared contracts, `exercise_run_id` correlation, and a closed-loop controller — that turns GRC decisions into defensive changes and preserves end-to-end traceability under adversarial and failure conditions.

-----
 
## ♟️ The loop
 
```
   GRC ──asset profiles──▶ RED ──attack + run_id──▶ BLUE
    ▲                                                 │
    │                                                 │  incident + metrics
    └──◀── config change ◀── risk + plan ◀────────────┘
                 ( the next move on the board )
```
 
Everything is stitched together by a shared `exercise_run_id`, and every record is tagged with its provenance: **AI-inferred**, **verified**, or **human-approved**.
 
---
 
## The three brains
 
| Brain | Course | What it does | Owner |
|-------|--------|--------------|-------|
| **Red** | CNC 418 | Plans, executes, and *verifies* multi-step attack chains against lab targets on a hard-coded allowlist | Shaghaf |
| **Blue** | CNC 411 | Vendor-agnostic SIEM/SOAR: detects, explains (XAI), and contains — with human-in-the-loop guardrails | Kareem |
| **GRC** | CNC 419 | Standard-neutral governance: cross-framework mapping, ISRM scoring, budget optimizer, BIA | Alsafy |
 
Each brain is a standalone system — its own container, its own README, its own demo. The magic is that they talk.
 
---
 
## Repo layout
 
```
pandemonium/
├── contracts/      ★ shared schemas + IDs — the single source of truth
├── red/              CNC 418 — attack agent + verification
├── blue/             CNC 411 — detection + XAI + SOAR
├── grc/              CNC 419 — mapping + risk + BIA
├── integration/    ★ orchestrator + event bus + the closed loop
├── lab/              EVE-NG topology, firewalls, targets, synthetic enterprise
├── docs/             architecture, API, proposal, demo runbook
└── docker-compose.yml   the whole platform
```
 
> `contracts/` and `integration/` are what make this *one platform* instead of three dashboards behind one login.
 
---
 
## Quick start

### Install the Red tool

The Red CLI ships as a Python package:

```bash
pipx install pandemonium-red
pandemo status
```

Plain pip works too:

```bash
python -m pip install pandemonium-red
pandemo status
```

The same CLI is available as a container image:

```bash
docker run --rm ghcr.io/shaghaf-404/pandemonium-red:latest status
```

For development from this checkout:

```bash
pip install -e "red[dev]"
```

> Why not `sudo apt install pandemo`? APT is for Debian system packages, requires
> a hosted, signed APT repository, and does not work on Windows or macOS. A Python
> CLI ships cleanly through PyPI/pipx, with a container image as the fallback.

### Run the whole platform (Docker)

Needs Docker Engine 24+ with Compose 2.24+. No EVE-NG required.

```bash
cp .env.example .env
docker compose up -d --build            # Red, GRC and the lab targets
docker compose ps                       # GRC dashboard: http://127.0.0.1:8765
docker compose logs red                 # what Red is connected to

# attack a lab target, then a full round
docker compose run --rm red webcheck http://172.16.10.10:3000/ --browser \
  --mode integrated --asset-id WEB-01   # verified findings go to GRC
docker compose run --rm red run --mode integrated

docker compose down                     # add -v to also delete the data
```

To put the same containers behind the EVE-NG firewalls, see
[`lab/eve-ng/docker-eve-bridge.md`](lab/eve-ng/docker-eve-bridge.md).

### Bringing up Blue

Blue needs about 8 GB of RAM; on Linux first run
`sudo sysctl -w vm.max_map_count=262144`. Generate the Wazuh certificates once,
then start Blue with the rest of the platform:

```bash
docker compose --profile certs run --rm wazuh-certs
docker compose --profile blue --profile soc up -d --build
```

Or keep Blue as its own project, attached to the shared `pandemonium` network:

```bash
docker compose -f blue/docker-compose.yml -f blue/compose.pandemonium.yml up
```

Accounts and the local model: [`blue/README.md`](blue/README.md).

---
 
## 🔌 How the brains talk
 
| Interface | Direction | Carries |
|-----------|-----------|---------|
| `GET /api/v1/assets/profile` | GRC → Red & Blue | `asset_id`, `criticality_tier`, `mtd_minutes`, `applicable_standards` |
| `POST /api/v1/findings` | Red → Blue & GRC | verified finding + `verified_poc`, as JSON & SARIF 2.1.0 |
| `POST /api/v1/incidents` | Blue → GRC | `mttd_sec`, `mttc_sec`, `mttr_sec`, `containment_action`, `residual_status` |
 
Full schemas live in [`contracts/`](contracts/).
 
---
 
## Safety & scope
 
This is an isolated war-game, and it stays that way:
 
- **Hard-coded allowlist** — the Red agent only ever touches approved lab targets (`localhost`, lab subnets). Anything else is refused in code.
- **Sandbox only** — all offense and automated containment run inside the EVE-NG lab, never against production or public infrastructure.
- **Synthetic data only** — no real corporate records or personal data ever touch an external model.
- **Human-in-the-loop** — disabling accounts, isolating critical hosts, and accepting risk all require a human sign-off.
---
 
## Team
 
| Member | Role |
|--------|------|
| **Shaghaf** | Red Team lead (CNC 418) |
| **Kareem** | Blue Team lead (CNC 411) |
| **Alsafy** | GRC lead (CNC 419) |
 
All three own the integration layer together, and any member can defend any part of the codebase.
 
---
 
<div align="center">
Integrated Cybersecurity Capstone · Fall 2026
 
*Built for the lab. Kept in the lab.*
 
</div>
 
