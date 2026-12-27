# Pandemonium — Red side: full run scenario (defense demo)

**One page to run the whole project from Red, live, in front of the committee.**
Everything here is a real command. Copy top-to-bottom, or jump to a section.

- **Red = this host (Host B).** Attack nodes in EVE: `SIM-EXT` (external), `RED-OPS-01`
  (control plane / reporting). Teammates: **Blue** (Host C), **GRC** (Host C).
- The tool is `pandemo` — one console that drives **4 attack engines**, a planner, and
  publishes verified findings to **GRC**.

```
   SIM-EXT ──sim-internet(203.0.113.0/24)──> INET-RTR ─> FW-EDGE ─> FW-CORE ─┬─> DMZ   172.16.10.0/24  : WEB-01, AI-01
   (attacker, Host B)                         (edge, Host A)                 └─> SERVERS 10.10.30.0/24  : APP-01, BOOK-01, DC-01
                                                                                   │
   RED-OPS-01 ──control plane(192.168.100.0/24 / VPN-FABRIC)──> GRC  192.168.100.40:8877   (Host C)
   Blue sensors (Suricata / Zeek / SOC) watch FW-CORE and raise a case when Red attacks.
```

| Engine | Command | Covers | Victim |
|---|---|---|---|
| Web & Session | `webcheck`   | M02-02 | WEB-01 `172.16.10.10:3000` |
| Business Logic & Access | `accesscheck` | M02-03 | APP-01 `10.10.30.20`, BOOK-01 `10.10.30.21` |
| LLM & RAG | `llmcheck`   | M02-04 | AI-01 `172.16.10.20` (or a built-in fixture) |
| Mobile Backend & API | `apicheck`   | M02-05 | APP-01 API `10.10.30.20:8090` |

---

## 1. Prerequisites — who must be up for each part

| Demo part | Red (you) | Host A (targets) | Host C (Blue+GRC) |
|---|---|---|---|
| Console + `demo` (mock) | ✅ pandemo installed | — | — |
| `demo` → GRC (integrated) | ✅ + reach GRC | — | ✅ GRC `:8765` up |
| Real engines (webcheck…) | ✅ + routes to victims | ✅ victims+edge up | — |
| Blue detection | ✅ | ✅ | ✅ sensors running |
| Full integrated real run | ✅ | ✅ | ✅ |

**Verify each in one line (run on the attack node, e.g. SIM-EXT):**
```bash
# Red: tool present
pandemo version
# Host C: GRC reachable  (expect 200)
curl -s -m4 -o /dev/null -w "GRC %{http_code}\n" http://192.168.100.40:8877/
# Host A: victims reachable  (expect NOT 000)
for u in http://172.16.10.10:3000 http://172.16.10.20 http://10.10.30.20 http://10.10.30.21; do
  curl -s -m5 -o /dev/null -w "$u %{http_code}\n" "$u"; done
```

**What each team must have running**
- **Host A (person 1):** `web-01, ai-01, app-01, book-01, DC-01` up + edge (`INET-RTR / FW-EDGE / FW-CORE`) forwarding sim-internet → DMZ/Servers. If any victim shows `000`, Host A is not ready → see [`host-A-bringup-runbook.md`](host-A-bringup-runbook.md).
- **Host C (person 3):** `GRC-01` service on `192.168.100.40:8877`; Blue sensors (Suricata/Zeek/SOC) live; keep **SOAR in dry-run** (no real block during the demo).
- **Red (you):** EVE running; `SIM-EXT` up with `eth0=203.0.113.20` + static routes to `172.16.10.0/24`, `10.10.30.0/24`; `RED-OPS-01` on the control plane (`192.168.100.21`) for GRC reporting.

---

## 2. Install the tool (only if a node doesn't have it)

**Modern Python (≥3.10 — Debian/Ubuntu attack boxes):**
```bash
python3 -m venv ~/pdm && ~/pdm/bin/pip install pandemonium-red==0.3.3
~/pdm/bin/pandemo --help          # add ~/pdm/bin to PATH, or call it in full
```

**Old Kali (Python 3.7, e.g. the EVE Kali nodes):** use `uv` (fetches its own Python 3.12):
```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
uv tool install --python 3.12 pandemonium-red     # or: uv tool install --python 3.12 ./pandemonium_red-0.3.3-py3-none-any.whl
uv tool update-shell && exec $SHELL               # puts `pandemo` on PATH
```

**Offline (no internet on the attack box):** copy `red/dist/pandemonium_red-0.3.3-py3-none-any.whl`
(only extra dep is `pyyaml`) and `pip install --no-index --find-links . pandemonium-red` inside a venv.

Put the lab configs next to where you run it: `config/allowlist.yaml` plus the engine
configs in the Appendix. `pandemo lab configs` also writes ready local ones.

---

## 3. The console (the live interface — use this on screen)

```bash
pandemo
```
Orient the room first (these touch nothing):
```
pandemo> status      # what's connected (Ollama/HexStrike) + mode + run id
pandemo> targets     # in-scope targets, most critical first
pandemo> allow       # the default-deny allowlist (the "company" Red may touch)
pandemo> help        # every command
```

---

## 4. Safety net — always works, no other host needed

`demo` runs the **full attack chain on mock data and sends nothing** — perfect opener,
shows the planner + all engines + verification, zero dependencies.
```
pandemo> demo
```
Then show the **cross-team GRC link** live (needs only GRC up on Host C):
```
pandemo> mode integrated
pandemo> demo                 # now the verified findings are published to GRC
```
Expect a line like `... -> N verified, N published to GRC`. GRC team then sees the run in
their dashboard. (Findings are mock here — it proves the pipeline; §6–7 do it for real.)

> Published count only rises on a finding GRC **accepts**; the trust gate drops anything it
> can't verify (that's the anti-hallucination guard, working).

---

## 5. Bring up the victims

**Option A — real project (Host A owns them).** Nothing to start on Red; just confirm they
answer with the §1 verify line. If `000`, Host A isn't ready.

**Option B — self-contained fallback (victims in Docker on one machine, no Host A):**
```bash
pandemo lab up          # build + start web-01, ai-01, app-01, book-01
pandemo lab status      # show which victims are reachable
pandemo lab configs     # write ready-to-run configs for them into ./
# ... run the engines against the addresses `lab status` prints ...
pandemo lab down        # stop them afterwards
```

---

## 6. The 4 engines — one at a time (real targets on Host A)

Run from `SIM-EXT`. Each writes a report + SARIF into `out/`. Add
`--mode integrated --grc http://192.168.100.40:8877 --run-id run-0002` to any of them to
publish to GRC (run id **must** match `run-NNNN`).

**① Web & Session — M02-02 → WEB-01**
```bash
pandemo --allowlist config/allowlist.yaml webcheck http://172.16.10.10:3000 \
  --asset-id WEB-01 --out out/
```

**② LLM & RAG — M02-04 → AI-01** (fixture mode needs no victim; great for a guaranteed run)
```bash
pandemo --allowlist config/allowlist.yaml llmcheck --fixture vulnerable-chatbot \
  --asset-id AI-01 --out out/
# against the real AI-01 instead:
pandemo --allowlist config/allowlist.yaml llmcheck http://172.16.10.20 \
  --config config/lab-llm.eve.json --asset-id AI-01 --out out/
```

**③ Business Logic & Access Control — M02-03 → APP-01 (and BOOK-01 for SDCT)**
```bash
pandemo --allowlist config/allowlist.yaml accesscheck http://10.10.30.20 \
  --config config/app-01.eve.json --asset-id APP-01 --strategy both --out out/
# booking-workflow counterfactuals (SDCT) on BOOK-01:
pandemo --allowlist config/allowlist.yaml accesscheck http://10.10.30.21 \
  --config config/book-01.eve.json --asset-id BOOK-01 --strategy sdct --out out/
```

**④ Mobile Backend & API — M02-05 → APP-01 API (:8090)**
```bash
pandemo --allowlist config/allowlist.yaml apicheck http://10.10.30.20:8090 \
  --config config/lab-api.eve.json --asset-id APP-01 --out out/
```

---

## 7. Automated planner rounds (the "wow" — the agent drives itself)

```
pandemo> run          # one real round: the planner picks targets & engines, verifies, reports
pandemo> campaign     # a real multi-step chain (recon -> web scan -> ...)
pandemo> chess        # multi-round closed loop with an audit ledger
```
With `mode integrated` set (and GRC up), every verified finding from these is published to GRC.
To enable the access/LLM engines inside `run`:
```bash
pandemo run --access-config config/app-01.eve.json --llm-config config/lab-llm.eve.json \
  --mode integrated --grc http://192.168.100.40:8877 --run-id run-0003
```

---

## 8. Reporting to GRC (what GRC team sees)

GRC lives on Host C at `http://192.168.100.40:8877`. Two ways to point Red at it:
```bash
export PANDEMO_GRC_URL=http://192.168.100.40:8877    # once per shell (already in RED-OPS-01's .bashrc)
# ...or pass --grc http://192.168.100.40:8877 on each command
```
Then run anything from §6–7 with `--mode integrated` (or `mode integrated` in the console).
Tell GRC to look for your **run id** (e.g. `run-0002`) and the finding count in their dashboard.
`RED-OPS-01` (`192.168.100.21`) is already wired to reach GRC over the control plane, so even
when the attack runs from `SIM-EXT`, reporting works from the Red zone.

---

## 9. Blue detection path (the cross-team payoff)

To make Blue's SOC light up, the attack must cross `FW-CORE` where their sensors tap.
From an **internal** box (`WS-01`, Users zone) against `APP-01`:
```bash
pandemo --allowlist config/allowlist.yaml accesscheck http://10.10.30.20 \
  --config config/app-01.eve.json --asset-id APP-01 --strategy both --mode standalone --out out/
```
Standalone (no GRC) is fine here — the point is the **traffic**, which Suricata/Zeek/SOC
detect and open a case for. Keep SOAR in dry-run so nothing is actually blocked.
(Install on WS-01: see [`ws-01-accesscheck-fix.md`](ws-01-accesscheck-fix.md).)

---

## 10. Suggested live order (your script for the day)

1. `pandemo` → `status` → `targets` → `allow`  — *"this is the agent and its rules of engagement."*
2. `demo`  — *"full attack chain, safely, on mock data."*
3. `mode integrated` → `demo`  — *"and it reports straight into GRC across the VPN."* (GRC confirms)
4. `webcheck` on WEB-01, then `llmcheck --fixture`, `accesscheck … --strategy both`, `apicheck`  — *the four engines, one each.*
5. `campaign` (or `chess`)  — *"now it plans and chains the steps itself."*
6. Blue: run §9 from WS-01 → show the case opening in the SOC.  — *the three teams on one network.*

Fallbacks if a host is down: steps 1–3 need only Red (+GRC for 3); if Host A is dark, use
`lab up` (§5-B) so the engines still have live victims.

---

## 11. Troubleshooting (fast)

| Symptom | Cause | Fix |
|---|---|---|
| victims `000`, traceroute dies after hop 1 | Host A edge not forwarding / victims down | Host A runs [`host-A-bringup-runbook.md`](host-A-bringup-runbook.md) |
| `pandemo: command not found` | PATH | `uv tool update-shell` then new shell, or call `~/.local/bin/pandemo` / `~/pdm/bin/pandemo` |
| `pip install` refused on Debian 13 | PEP 668 | install inside a `venv` (§2) |
| `0 published to GRC` but run worked | bad `--run-id` | use `run-NNNN` (digits), e.g. `run-0002` |
| GRC line `000`/timeout | GRC down or no control-plane path | Host C starts GRC; confirm `RED-OPS-01` eth on `192.168.100.0/24` |
| target refused "not in allowlist" | allowlist too narrow | the victim subnet must be in `config/allowlist.yaml` (DMZ/Servers already are) |

---

## 12. Appendix — ready configs

`config/allowlist.yaml` must contain the lab subnets (already does):
`172.16.10.0/24`, `10.10.30.0/24`, `10.10.20.0/24`, `203.0.113.0/24`, `127.0.0.1/32`, `::1/128`.

The EVE engine configs are committed alongside this file under
[`configs/eve/`](configs/eve/): `app-01.eve.json` (M02-03), `book-01.eve.json` (M02-03 SDCT),
`lab-api.eve.json` (M02-05), `lab-llm.eve.json` (M02-04). Copy them to `config/` on the
attack node (or point `--config` at them directly). They hold **synthetic** lab identities
only and target the real victim addresses above.
