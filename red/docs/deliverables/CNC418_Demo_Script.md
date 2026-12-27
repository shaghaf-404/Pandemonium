# CNC 418 — Red Team Demo Video Script (≈4 minutes)

**How to record:** open any screen recorder (OBS / built-in screen capture), make the
terminal font large, read the **SAY** column slowly in your own voice while you do the
**ON SCREEN** action. Target length **3–5 min** (aim ~4). Breathe between sections.

**Pre-flight (do this BEFORE you hit record):**
- `pandemo lab up` already run — the 5 victims are **Running** (so the video doesn't wait on container pulls).
- RED-OPS reachable and `PANDEMO_GRC_URL` set, GRC live on `:8765` (for the handoff shot).
- Terminal cleared, font size up, one terminal tab + the SARIF/report file ready to open.
- Have `pandemo run --demo --mode integrated ... --run-id run-0002` ready to paste.

---

| Time | SAY (your narration) | ON SCREEN (what you do) |
|---|---|---|
| **0:00–0:25** · Intro | "Hi, this is the Red Team side of Pandemonium — CNC 418. Our Red component is an autonomous offensive agent called `pandemo`. It's one of three brains: GRC tells us which assets matter, we attack and *verify*, and we hand verified findings to Blue and GRC over a shared run ID. The key idea is simple — we never report a vulnerability we can't prove." | Show the architecture diagram / the topology image (or the report's section 1). |
| **0:25–0:55** · Initialization | "First, the target lab. One command brings up our self-contained range — five containerised victims: a web app, an API backend, an access-control app, an LLM chatbot, and a booking app. Here they are, up and reachable on localhost." | Run `pandemo lab status` — show the 5 containers **Running** and the reachability list (web / api / access / llm / book = up). |
| **0:55–1:20** · Console + guardrail | "Everything runs through one console. On startup you can see the agent loads a **default-deny allowlist** — six in-scope networks. Anything outside them is refused *in code*, before a single packet leaves. That's our primary safety guardrail." | Run `pandemo` → type `status`. Point at `allowlist loaded (6 networks)` and the brain/mode line. Keep the console open. |
| **1:20–2:25** · Live engines | "Now the four attack engines, each covering an SRS module. Web and Session — M02-02. The Mobile and API engine — M02-05 — ingests the OpenAPI spec and tests authorization. Business Logic and Access Control — M02-03 — including counterfactual SDCT checks. And the LLM and RAG engine — M02-04 — prompt injection and output-handling against the chatbot. These run against the live victims, not mock data." | In another terminal run, one after another: `pandemo webcheck http://127.0.0.1:3000/` · `pandemo apicheck http://127.0.0.1:8090/ --config lab-api.json` · `pandemo accesscheck http://127.0.0.1:8080/ --config lab-identities.json --strategy both` · `pandemo llmcheck --fixture vulnerable-chatbot`. Let each finish; don't read every line. |
| **2:25–3:05** · Verification / anti-hallucination | "This is the part CNC 418 cares about most. Every candidate finding goes through a **deterministic oracle** — we re-run the check and record the proof. Here in the SARIF output you can see the `verified_poc` field: the agent re-ran recon and confirmed the open service. If the proof doesn't re-derive, the trust gate drops the finding. No hallucinated vulnerabilities." | Open the SARIF file (or the ledger) and scroll to a result's `verified_poc` + `verification_state: verified`. Show the `chain` array for the multi-step trace. |
| **3:05–3:50** · Cross-course handoff | "Finally, the live hand-off. In integrated mode the agent publishes each verified finding to GRC over the control-plane VPN — JSON plus SARIF, tagged with the shared run ID. Watch the last line: four findings verified, four published to GRC. That's the Red-to-GRC edge of the closed loop, live." | Run `pandemo run --demo --mode integrated --grc http://192.168.100.40:8765 --run-id run-0002`. Point at `4 published to GRC`. |
| **3:50–4:05** · Close | "And that whole cycle repeats as a multi-round campaign with a full audit ledger. That's Red: plan, execute, prove, and report — safely and without guessing. Thanks." | Optionally run `pandemo chess --demo --rounds 2` for one second, then `pandemo lab down`. End on the summary line. |

---

## Checklist of the required elements (so you don't miss a grade)
- ✅ **System initialization** → `lab status` (0:25)
- ✅ **Live execution across core modules** → the 4 engines (1:20)
- ✅ **Verification / safety guardrails** → allowlist (0:55) + anti-hallucination `verified_poc` (2:25)
- ✅ **Live cross-course JSON handoff** → integrated run → GRC (3:05)

## Recording tips
- Read ~140 words/min — slower than feels natural. Pause at each `|` section.
- If an engine run is slow on camera, you can pre-run it once, clear, then re-run for the take.
- Keep it one continuous take if you can; small stumbles are fine and read as authentic.
- Export as MP4, name it `Team_<NameOrID>_CNC418_Demo.mp4`, upload unlisted to YouTube or attach.
- The video is a **backup** — the real defense is live, so this same flow is your run-of-show on the day.
