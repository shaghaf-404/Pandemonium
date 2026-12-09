```text
               ╲╲╲▖                               ▗╱╱╱
                 ╲╲╲╲▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄╱╱╱╱
                  ▐██▘   ◉               ◉   ▝██▌
                   ▝██▄▄        ╲▼╱        ▄▄██▘
                      ▀▀██▄▄▄▄▄▄▄▄▄▄▄▄▄██▀▀

   █████  ███  █   █ ████  █████ █   █  ███  █   █ █████ █   █ █   █
   █   █ █   █ ██  █ █   █ █     ██ ██ █   █ ██  █   █   █   █ ██ ██
   █████ █████ █ █ █ █   █ ███   █ █ █ █   █ █ █ █   █   █   █ █ █ █
   █     █   █ █  ██ █   █ █     █   █ █   █ █  ██   █   █   █ █   █
   █     █   █ █   █ ████  █████ █   █  ███  █   █ █████  ███  █   █

   ╔════════════════════════════════════════════════════════╗
   ║  the red agent  ·  CNC 418  ·  v0.1.0                   ║
   ║  lab-only · allowlist-enforced · verify-before-report   ║
   ╚════════════════════════════════════════════════════════╝
```

# Pandemonium Red

**An AI-driven offensive security agent for a sandboxed cyber-range.**

Pandemonium Red is the Red-team engine of the *Pandemonium* capstone (CNC 418,
E-JUST): an autonomous attacker that picks targets by business criticality,
chains real tools into a kill-chain, **verifies every finding with real evidence
before reporting it**, and publishes only confirmed results to the GRC course —
all strictly inside an allowlisted lab.

> ⚠️ **Lab-only.** Every action is gated by a default-deny allowlist, so the
> agent can only touch the sandboxed ranges it is configured for. It is built
> for an educational cyber-range, not for use against systems you do not own.

---

## Install

```bash
pip install pandemonium-red
pandemo                 # opens the interactive console (shown above)
```

Requires Python 3.10+. No mandatory dependencies — it runs on the standard
library alone.

## See it run

Everything below needs nothing external — `demo` uses built-in mock data.

**A full multi-step attack chain:**

```console
$ pandemo demo
  brain  rule playbook
  hands  mock (demo data, nothing sent)
  mode   standalone (run run-0001)
  style  chained kill-chain (M03)

  round: 4 target(s), 8 attempt(s) -> 4 verified, 0 rejected, 4 published to GRC
  report  out/report-run-0001.md
  sarif   out/findings-run-0001.sarif
```

**The multi-round closed loop (the "chess" campaign) with an audit ledger:**

```console
$ pandemo chess --demo
  brain  rule playbook
  hands  mock (demo data, nothing sent)
  style  chess campaign — up to 3 rounds

  round 1  4 verified, 4 published
  campaign: 1 round(s), 4 asset(s) compromised, 4 finding(s) published to GRC
  report  out/report-run-0001.md
  sarif   out/findings-run-0001.sarif
  ledger  out/ledger-run-0001.jsonl  (16 events)
```

**Targets, prioritized by business criticality:**

```console
$ pandemo targets
  critical DC-01      10.10.30.10
  high     APP-01     http://10.10.30.20
  high     WEB-01     http://172.16.10.10:3000
  medium   AI-01      http://172.16.10.20
```

**The allowlist in action — in-scope is allowed, everything else is refused:**

```console
$ pandemo check http://172.16.10.10:3000
  [+] allowed  http://172.16.10.10:3000  ->  172.16.10.10

$ pandemo check http://8.8.8.8
  [-] refused  Target refused by allowlist: 'http://8.8.8.8' (IP 8.8.8.8 is outside every allowed network)
```

**What's connected right now:**

```console
$ pandemo status
  allowlist loaded (5 networks)
  Ollama    http://127.0.0.1:11434  [not running]  model=llama3
  HexStrike http://127.0.0.1:8888  [not running]
  settings  brain=rule  mode=standalone  evade=off  run=run-0001
```

## The results it produces

Each run writes three deliverables to `out/`.

**`report-<run>.md`** — a readable engagement report; every finding is a real
attack chain with evidence:

```markdown
### 1. Exploitable web vulnerability on DC-01  ·  HIGH
- Asset: DC-01 · Technique: T1190 · Status: verified

| Step | Technique | Action                 | Evidence                             |
| 1    | T1046     | Service discovery      | 22/tcp open ssh                      |
| 2    | T1190     | Web vulnerability scan | [CVE-2024-0001] [http] [high] /admin |
```

**`ledger-<run>.jsonl`** — an audit trail; every move tagged with the shared
`exercise_run_id` so the Blue team can correlate it:

```json
{"exercise_run_id":"run-0001","round":1,"stage":"recon",   "target":"10.10.30.10","outcome":"open"}
{"exercise_run_id":"run-0001","round":1,"stage":"web_scan","target":"10.10.30.10","outcome":"vuln"}
{"exercise_run_id":"run-0001","round":1,"stage":"verify",  "target":"10.10.30.10","outcome":"confirmed"}
{"exercise_run_id":"run-0001","round":1,"stage":"publish", "target":"DC-01",      "outcome":"published"}
```

**`findings-<run>.sarif`** — a SARIF 2.1.0 log for security tooling.

## How it works

The engagement is a closed loop, and each role is a separate, swappable layer:

| Layer | Module | Role |
|---|---|---|
| **Brain** | `planner.py` | decides the next attack and adapts on failure (rule playbook or a local LLM) |
| **Hands** | `executor.py` | runs real tools (nmap, nuclei) via the HexStrike API — the *only* place the allowlist is enforced |
| **Judge** | `verify.py` | confirms a finding with real tool evidence — never a model's word (anti-hallucination) |
| **Coach** | `orchestrator.py` | builds the multi-step kill-chain and runs the multi-round campaign |
| **Scribe** | `report.py` / `ledger.py` | writes the report, the SARIF log, and the audit trail |

```
pick target (by criticality)
   └─ recon (T1046) --service?--> web scan (T1190) --vuln?--> verify --> publish to GRC
                                                                 (every move logged, run-id correlated)
round after round: skip what's compromised, stop when converged
```

Two guarantees hold on every step: the **allowlist** refuses anything outside
the lab, and **only verified findings** reach GRC.

## Full command reference

| Command | What it does |
|---|---|
| `pandemo` | interactive console |
| `pandemo demo` | full attack chain on built-in mock data (no setup) |
| `pandemo campaign` | one real multi-step chain |
| `pandemo chess [--rounds N] [--evade]` | multi-round closed loop + audit ledger |
| `pandemo run [--brain rule\|llm] [--evade]` | one round with the chosen brain |
| `pandemo targets` | list in-scope targets, most critical first |
| `pandemo check <target>` | test a target against the allowlist |
| `pandemo allow` | show the active allowlist |
| `pandemo status` | show what's connected and current settings |
| `pandemo version` | print the version |

Inside the console you can also toggle settings live: `brain llm`, `model llama3`,
`mode integrated`, `evade on`, then `run` or `chess`.

## Optional power-ups

Not required for `demo`/`status`; `status` shows whether they're connected.

- **Ollama** — the live LLM brain. `ollama pull llama3`, then `pandemo run --brain llm`.
- **HexStrike** — the real tool runner. `python3 hexstrike_server.py --port 8888`.

## Feature coverage

- **M01** cross-course interop (asset profiles, run-id headers, findings API)
- **M02** offensive engine (recon + web vulnerability scanning, LLM planner)
- **M03** multi-step attack chaining + multi-round campaign
- **M04** safety & integrity (allowlist, evidence-based verification, SARIF)
- **E01** WAF evasion (retry blocked scans with evasion techniques)

## Development

```bash
git clone https://github.com/shaghaf-404/pandemonium.git
cd pandemonium/red
./install.sh            # venv + editable install + tests
pytest -q               # 58 passing
```

## License

MIT. Built for the Pandemonium cyber-range capstone (CNC 418), E-JUST.
