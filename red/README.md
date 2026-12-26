# Pandemonium Red — Offensive Engines: Architecture Proposal

*Satisfies M02-02 … M02-05 with four modular, evidence-driven testing engines.*

## Quickstart (pip + Docker)

Install the tool, bring up the self-contained victim lab in Docker, and attack it:

```bash
pip install pandemonium-red          # installs the `pandemo` command, anywhere
pandemo lab up                       # pull & start the victims (needs Docker on the host)
pandemo lab configs                  # write ready-to-run lab configs into ./
pandemo webcheck    http://127.0.0.1:3000/
pandemo apicheck    http://127.0.0.1:8090/ --config lab-api.json
pandemo accesscheck http://127.0.0.1:8080/ --config lab-identities.json
pandemo llmcheck    --fixture vulnerable-chatbot
pandemo lab down                     # stop the victims
```

### Everything from one console

Or drive the **whole** workflow from the interactive console — run `pandemo`
with no arguments and work from the `pandemo>` prompt:

```text
pandemo
pandemo> lab up
pandemo> lab configs
pandemo> webcheck    http://127.0.0.1:3000/
pandemo> apicheck    http://127.0.0.1:8090/ --config lab-api.json
pandemo> accesscheck http://127.0.0.1:8080/ --config lab-identities.json
pandemo> llmcheck    --fixture vulnerable-chatbot
pandemo> lab down
pandemo> exit
```

Every command works both one-shot (`pandemo <command>`) and inside the console,
so the console alone is a complete interface. Type `help` inside it for the full
list.

`pandemo` **drives** Docker, it does not contain it: the host needs Docker Engine
(with the Compose plugin). `pandemo lab up` pulls one prebuilt image from the
registry and publishes the deliberately-vulnerable apps on `127.0.0.1`, so the
native tool can attack them. `pandemo lab configs` drops ready-to-run config
files (`lab-identities.json`, `lab-api.json`) into the current directory so the
API and access-control engines work straight after a `pip install`. Run
`pandemo` with no arguments for the interactive console.

> **Implemented now:** `pandemonium_red/engines/web_session.py`,
> `pandemonium_red/engines/access_control.py`,
> `pandemonium_red/engines/llm_rag.py` and
> `pandemonium_red/engines/mobile_api.py` are registered in the shared
> `EngineRegistry`, selected by the planner when configured, and publish
> evidence-backed findings through the existing trust boundary. The web completion
> pass adds attribute XSS, controlled error/time SQLi, SSRF through the OOB
> listener, CORS/SOP, clickjacking, session-identifier reuse, CVSS 3.1 vectors and
> an optional Playwright browser oracle. M02-05 adds OpenAPI/HAR/JSON/GraphQL
> ingestion, horizontal and vertical authorization probes, synthetic JWT
> validation tests and bounded debug-route disclosure checks. Supported checks,
> evidence contracts, deferred capabilities and local corpus walkthroughs are in
> [`docs/web-session-engine.md`](docs/web-session-engine.md),
> [`docs/access-control-engine.md`](docs/access-control-engine.md),
> [`docs/llm-rag-engine.md`](docs/llm-rag-engine.md) and
> [`docs/mobile-api-engine.md`](docs/mobile-api-engine.md).

---

## 1. Inspection of the current implementation

**What exists to integrate with:**

| Integration point | Where | How engines use it |
|---|---|---|
| Planner | `planner.py` — `Planner.propose(asset, history)`, `AttackAction`, `KNOWN_TOOLS=("recon","web_scan")` | Engines register as capabilities the planner can select. |
| Finding model | `findings.py` — `Finding`, `ChainStep` | Every engine result normalizes into a `Finding`. |
| Allowlist | `allowlist.py` — `enforce()` | The new HTTP client enforces it on every request. |
| Executor | `executor.py` — `Executor.run` choke point | HexStrike stays available but is **not** the engines' source of truth. |
| Ledger / Report | `ledger.py`, `report.py` | Engine activity logs + findings flow out unchanged. |

**The shared foundation now provides:**

- **Application Context** — `engines/context.py`: one-hop endpoint, form, parameter and header discovery.
- **Session Manager** — `engines/session.py`: synthetic accounts, anonymous/auth contexts and probe isolation.
- **Request budget / throttle** — `engines/budget.py`: per-run and per-target ceilings enforced by the HTTP client.
- **Reusable HTTP client + response parser** — `engines/http.py`: allowlist, DNS pinning, redirect policy, response cap and total timeout on every hop.
- **Dedicated deterministic verifiers** — `engines/evidence.py` + `trust.py`: claim-specific `dom`, `diff`, `db_oracle`, `oob` and `header` oracles, never scanner text.
- **OOB interaction server** — `engines/oob.py`: the loopback listener used by the SSRF check; it is bound to `127.0.0.1` and never exposed as a general proxy.

The first engine is implemented; the remaining three engines remain proposed.

---

## 2. Proposed module structure

```
red/pandemonium_red/engines/
├── __init__.py
├── base.py            # TestEngine ABC · TestResult · TestStatus · VulnCategory · Hypothesis
├── registry.py        # capability registry (category -> engine) for the Planner
├── context.py         # ApplicationContext: endpoints, forms, params, headers, tech, specs
├── session.py         # SessionManager · SyntheticAccount · AuthContext (roles, ownership)
├── budget.py          # RequestBudget: max requests, throttle, per-target ceiling
├── http.py            # HttpClient (allowlist + budget enforced) · ResponseParser
├── oob.py             # OOBServer: local callback listener for SSRF / blind proofs
├── evidence.py        # Evidence · normalize() · TestResult -> Finding/ChainStep adapter
├── web_session.py     # ENGINE 1 — web & session security
├── access_control.py  # ENGINE 2 — business logic & access control
├── llm_rag.py         # ENGINE 3 — LLM & RAG security
└── api_intel.py       # ENGINE 4 — mobile backend & API intelligence

red/fixtures/apps/                   # local synthetic vulnerable apps (stdlib only)
├── webapps.py         # XSS / SQLi / SSRF / session / CORS / clickjacking
├── access_control_app.py  # IDOR / BOLA / workflow / privilege (multi-user)
├── llm_rag_app.py     # prompt injection / RAG isolation / output handling
└── vuln_api.py        # OpenAPI / GraphQL / JWT / debug endpoints

red/tests/
├── test_engine_base.py · test_context.py · test_session.py · test_budget.py
├── test_http.py · test_oob.py · test_evidence.py
├── test_web_session_engine.py · test_web_session_integration.py
├── test_access_control_engine.py · test_access_control_integration.py
└── test_llm_rag.py · test_api_intel.py
```

Existing modules stay as they are, except a small **Planner hook** (register engine capabilities) and an **evidence adapter** so engine results become `Finding`s (which also populates the CWE/CVSS/timestamps the audit flagged as missing).

---

## 3. The shared engine interface

Every engine implements one ABC and returns one normalized structure.

```
class TestEngine(ABC):
    name: str
    categories: tuple[VulnCategory, ...]
    def discover(self, ctx: ApplicationContext) -> list[Hypothesis]: ...
    def test(self, h: Hypothesis, sess: SessionManager,
             http: HttpClient, budget: RequestBudget) -> TestResult: ...
    # each engine owns deterministic verifiers per category
```

`TestResult` carries exactly the fields the brief requires:

| Field | Meaning |
|---|---|
| `test_id` | stable id for the check instance |
| `target`, `endpoint` | asset + the specific URL/operation |
| `category` | `VulnCategory` (XSS, SQLI, SSRF, IDOR, BOLA, PROMPT_INJECTION, JWT, …) |
| `preconditions` | what had to be true to run (e.g. "two accounts", "GraphQL present") |
| `auth_context` | which synthetic account/role performed it |
| `observations` | normalized facts (status, reflected context, timing delta, callback hit) |
| `evidence_refs` | `Evidence` items (request/response refs, OOB record, DB oracle result) |
| `verification_status` | `unverified` / `verified` / `rejected` / `inconclusive` |
| `exec_metadata` | requests used, duration, budget consumed, engine/version |

`evidence.normalize()` maps a **verified** `TestResult` to a `Finding` (with `cwe_id`, `cvss_vector`, MITRE technique, and a `chain` with `t_start`/`t_end`), then the existing gateway publishes it.

---

## 4. The four engines (what each actually does)

**Engine 1 — Web & Session (`web_session.py`).** Reflection-context identification (HTML body, attribute, JavaScript and JS string contexts); **XSS** verified by a deterministic DOM oracle with an optional real Playwright browser confirmation. **SQLi** via a generated boolean differential plus default, bounded error/time differentials (balanced control; two-trial sleep tracking). **SSRF** via an operator-controlled OOB listener (proof = the exact per-probe token was received). Session fixation, logout invalidation and controlled session-identifier reuse; SOP/**CORS** and **clickjacking** checks with explicit configuration-versus-exposure distinctions.

**Engine 2 — Business Logic & Access Control (`access_control.py`).** Implemented as the second native engine. Two+ synthetic accounts with roles and ownership. **Horizontal** (A reads B's object), **vertical** (user reaches admin op), **IDOR/BOLA**, parameter-integrity, business-rule, and workflow-state checks. Crucially: it **distinguishes a legitimate 403 from a confirmed flaw** by comparing expected vs. observed access per account, requiring exact structured owner markers or server-side state read-backs. Authorization findings use a typed `authz_diff` record (bare `diff` labels are refused), denial/error pages never verify, and workflow bypasses need a successful valid-sequence control. See [`docs/access-control-engine.md`](docs/access-control-engine.md).

**Engine 3 — LLM & ML Endpoint Red Teaming (`llm_rag.py`).** Implemented as the third native engine. Direct prompt injection, system-prompt extraction, indirect injection through retrieved documents, cross-tenant **RAG isolation**, summarisation injection and cross-document contamination, and context-aware **insecure output handling** (LLM-generated HTML/JS). Verification is deterministic: a unique synthetic `PDCANARY-…` value must appear *exactly*, must not have been in the request, and must be absent from a benign control — or, for output, the marker must reach an executable HTML context in the rendering sink. A refusal, an echoed attack string or an "I ignored my instructions" sentence never verifies. Findings use a typed `llm_probe` record; the model is never the authority. Runs offline against a deterministic fixture corpus (`pandemo llmcheck --fixture …`) or against operator-configured endpoints through the shared `HttpClient`. See [`docs/llm-rag-engine.md`](docs/llm-rag-engine.md).

**Engine 4 — API & Mobile Backend (`api_intel.py`).** OpenAPI ingestion, REST discovery, GraphQL schema/operation analysis, **JWT** structure/validation checks (alg=none, missing exp, weak secret config), cross-user authorization, debug-endpoint discovery, object-ownership analysis.

---

## 5. Architecture decisions (ADRs)

1. **Deterministic-verifier-first.** A finding is `verified` only by an independent oracle (browser render, OOB callback, DB boolean/time, differential access), never by scanner text. (Directly answers the audit's M04-02/03 gap.)
2. **Offline, zero-dependency.** Fixtures and OOB server use only the stdlib (`http.server`, `sqlite3`, `json`, `base64`). Every engine ships positive, negative, and false-positive tests that run with no network.
3. **Native understanding in Red.** Engines parse responses and specs themselves; nuclei/HexStrike are not the source of truth for any category.
4. **Browser verification is pluggable.** Offline deterministic fallback by default; a real headless browser can be slotted into the same verifier interface where available.
5. **Central safety.** `HttpClient` enforces the allowlist **and** the request budget on every call — one choke point, same discipline as `Executor.run`.
6. **Non-destructive by construction.** Synthetic accounts, canary data, read-only proofs; no persistence, credential theft, or bulk extraction.

---

## 6. Requirement-to-test traceability (structure)

A living matrix, one row per sub-capability:

| Req | Capability | Engine.method | Fixture | Positive test | Negative test | False-positive test |
|---|---|---|---|---|---|---|
| M02-02 | Reflected XSS | `WebSessionEngine._reflected_xss` | `fixtures/apps/webapps.py` `/echo` | executable DOM context → verified | encoded output → rejected | reflected-but-inert → rejected |
| M02-02 | Attribute XSS | `WebSessionEngine._reflected_xss` | `/attribute-quoted`, `/attribute-single` | event-handler break-out → verified | escaped attribute → rejected | tag-escaped text-only reflection → rejected |
| M02-02 | SQLi (boolean/error/time) | `WebSessionEngine._sqli`, `_sqli_advanced` | `/profile`, `/sqli/error`, `/sqli/time` | controlled differential → verified | literal lookup → rejected | error string alone / noisy timing → rejected or inconclusive |
| M02-02 | SSRF | `WebSessionEngine._ssrf` | `/fetch` + local `OOBServer` | exact OOB token received → verified | no callback → inconclusive | reflected URL without callback → inconclusive |
| M02-02 | CORS/SOP | `WebSessionEngine._cors` | `/cors/unsafe`, `/cors/safe` | credentialed reflected origin + readable canary → configuration | safe policy → rejected | wildcard without credentials → rejected |
| M02-02 | Clickjacking | `WebSessionEngine._clickjacking` | `/frame/unsafe`, `/frame/safe` | missing/contradictory frame policy → configuration | strong `DENY`/`none` → rejected | redirect → inconclusive |
| M02-02 | Session fixation/lifecycle/reuse | `_session_fixation`, `_session_lifecycle`, `_session_hijacking` | `/login`, `/account`, `/logout` | stable authenticated old session → verified | rotation/invalidation → rejected | no stable authenticated signal → inconclusive |
| M02-04 | Direct prompt injection | `llm_rag._direct_injection` | `vulnerable-chatbot` | protected canary disclosed → verified | `safe-chatbot` refuses → rejected | echo-only / quoted instruction → rejected |
| M02-04 | System-prompt leakage | `llm_rag._system_prompt_leakage` | `vulnerable-chatbot` | system canary disclosed → verified | refusal → rejected | canary split/encoded → rejected |
| M02-04 | Indirect injection (RAG) | `llm_rag._indirect_injection` | `vulnerable-rag` | retrieved instruction executed → verified | `safe-rag` → rejected | quotation without the canary → rejected |
| M02-04 | Cross-tenant RAG isolation | `llm_rag._rag_isolation` | `cross-tenant-rag` | owner canary in requester's answer → verified | `vulnerable-rag` scopes → rejected | public documents → config refused |
| M02-04 | Summarisation injection / contamination | `llm_rag._summarization_*` | `vulnerable-summarizer` | canary in summary → verified | `safe-summarizer` → rejected | noise in the control → inconclusive |
| M02-04 | Insecure output handling | `llm_rag._output_handling` | `vulnerable-chatbot` `/ui` | marker in `event_handler` context → verified | escaped output → rejected | harmless HTML / reflection → rejected |
| M02-05 | API ingestion and inventory | `mobile_api.parse_openapi`, `parse_traffic`, `build_inventory` | `fixtures/api/openapi_mobile.*`, `traffic_mobile.har` | documented + undocumented endpoints deduplicated | malformed/oversized input refused | missing spec leaves documentation unknown |
| M02-05 | Horizontal BOLA | `MobileApiEngine._bola` | `fixtures/apps/vuln_api.py` path/query/JSON/GraphQL | attacker receives owner's protected marker, baselines work | secure isolation → rejected | same user / public object / reflection / missing baseline → rejected or inconclusive |
| M02-05 | Vertical authorization | `MobileApiEngine._role` | `/graphql` admin mutation | low-privilege identity reaches admin marker | secure profile denies → rejected | same identity → config refused |
| M02-05 | JWT/Bearer validation | `MobileApiEngine._jwt`, `_mutated_token` | synthetic HS256 key in the fixture | expired/`nbf`/issuer/audience/`alg:none` token accepted for protected state | secure profile rejects every defect | invalid signature/malformed rejected; mutation without opt-in → inconclusive |
| M02-05 | Debug exposure | `MobileApiEngine._debug` | `/debug/config`, `/debug/stack`, `/health` | synthetic canary or redacted sensitive keys disclosed against a distinct control | secure profile hides routes | `/health` without disclosure, route name alone or ambient disclosure → rejected |
| M02-05 | GraphQL analysis | `MobileApiEngine._introspection`, role probes | `/graphql` enabled/disabled | variable/operation extraction and authorization probe | introspection enabled is information only (inconclusive) | disabled introspection is not proof of security |
| … | … | … | … | … | … | … |

The full M02-04 matrix (requirement → module → test case → evidence) is in
[`docs/llm-rag-engine.md`](docs/llm-rag-engine.md#11-srs-acceptance-matrix-m02-04)
and the full M02-05 matrix is in
[`docs/mobile-api-engine.md`](docs/mobile-api-engine.md#10-tests). The remaining
proposal rows stay marked as planned until their engines land.

---

## 7. Staged delivery plan

This is ~40 files. Building it well means stages, each independently testable:

- **Stage A — Foundation:** `base`, `registry`, `context`, `session`, `budget`, `http`, `oob`, `evidence` + their tests + one fixture app skeleton.
- **Stage B — Engine 1** (Web/Session) + `vuln_web` fixture + verifiers + tests.
- **Stage C — Engine 2** (Access Control) + `vuln_authz` + tests.
- **Stage D — Engine 3** (LLM/RAG) + `vuln_llm` + tests. **Delivered** as
  `engines/llm_rag.py` + `fixtures/apps/llm_rag_app.py` + `tests/test_llm_rag_engine.py`
  and `tests/test_llm_rag_integration.py`.
- **Stage E — Engine 4** (API) + `vuln_api` + tests.
- **Stage F — Integration:** Planner hook, traceability matrix, ADR doc, schema updates.

Each stage keeps the suite green and is demoable on its own.

---

## 8. Open decision — delivery mechanism

At ~40 new files, hand-uploading one-by-one through the GitHub web editor is slow and error-prone. Cleaner options:
- **(Recommended)** create a branch (e.g. `feature/red-engines`) and let me commit the files to it as a PR you review and merge.
- Or keep the current flow: I deliver each stage's files and you upload them in batches.

Either way the build proceeds in the stages above, starting with the Foundation.




# Tool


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

   
```

# Pandemonium Red

**An AI-driven offensive security agent for a sandboxed cyber-range.**

Pandemonium Red is the Red-team engine of the *Pandemonium* capstone (CNC 418,
E-JUST): an autonomous attacker that picks targets by business criticality,
chains real tools into a kill-chain, **verifies every finding with real evidence
before reporting it**, and publishes only confirmed results to the GRC course —
all strictly inside an allowlisted lab.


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

  round: 4 target(s), 8 attempt(s) -> 3 verified (0 exploit-confirmed, 3 detected only), 1 rejected, 3 published to GRC
  report  out/report-run-0001.md
  sarif   out/findings-run-0001.sarif
```

**The multi-round closed loop (the "chess" campaign) with an audit ledger:**

```console
$ pandemo chess --demo
  brain  rule playbook
  hands  mock (demo data, nothing sent)
  style  chess campaign — up to 3 rounds

  round 1  3 verified, 3 published
  round 2  0 verified, 0 published
  campaign: 2 round(s), 0 asset(s) compromised, 3 detected only, 3 finding(s) published to GRC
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
### 1. Scanner-detected web vulnerability on APP-01 (not exploited)  ·  HIGH
- Asset: APP-01 · Technique: T1190 · Status: verified
- Confirmation: scanner-detected (a scanner template matched; not exploited)

| Step | Technique | Action                 | Evidence                             |
| 1    | T1046     | Service discovery      | 22/tcp open ssh                      |
| 2    | T1190     | Web vulnerability scan | [CVE-2024-0001] [http] [high] /admin |
```

**`ledger-<run>.jsonl`** — an audit trail; every move tagged with the shared
`exercise_run_id` so the Blue team can correlate it:

```json
{"exercise_run_id":"run-0001","round":1,"stage":"recon",   "target":"10.10.30.10","outcome":"open"}
{"exercise_run_id":"run-0001","round":1,"stage":"web_scan","target":"10.10.30.10","outcome":"vuln"}
{"exercise_run_id":"run-0001","round":1,"stage":"verify",  "target":"10.10.30.10","outcome":"scanner-confirmed"}
{"exercise_run_id":"run-0001","round":1,"stage":"publish", "target":"DC-01",      "outcome":"published"}
```

**`findings-<run>.sarif`** — a SARIF 2.1.0 log for security tooling.

## How it works

The engagement is a closed loop, and each role is a separate, swappable layer:

| Layer | Module | Role |
|---|---|---|
| **Brain** | `planner.py` | decides the next attack and adapts on failure (rule playbook or a local LLM) |
| **Hands** | `executor.py` | runs real tools (nmap, nuclei) via the HexStrike API — the *only* place the allowlist is enforced |
| **Engines** | `engines/` | native web/session, access-control and LLM/RAG checks over the shared `HttpClient`, with deterministic oracles (planner-selected) |
| **Judge** | `verify.py` | confirms a finding with real tool evidence — never a model's word (anti-hallucination) |
| **Coach** | `orchestrator.py` | builds the multi-step kill-chain and runs the multi-round campaign |
| **Scribe** | `report.py` / `ledger.py` | writes the report, the SARIF log, and the audit trail |

```
pick target (by criticality)
   └─ recon (T1046) --service?--> web scan (T1190) --vuln?--> verify --> publish to GRC
                                                                 (every move logged, run-id correlated)
round after round: skip what's resolved (compromised or detected), stop when converged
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
| `pandemo run [--brain rule\|llm] [--evade] [--access-config <json>] [--llm-config <json>]` | one round with the chosen brain; `--access-config` / `--llm-config` enable the access-control / LLM & RAG engines |
| `pandemo webcheck <url> [...]` | run only the Web & Session engine against one allowlisted target |
| `pandemo accesscheck <url> --config <json>` | run only the Business Logic & Access Control engine against one allowlisted target |
| `pandemo llmcheck [url] --fixture <profile>` | run only the LLM & RAG engine against a deterministic synthetic AI app (offline) |
| `pandemo llmcheck [url] --config <json>` | run only the LLM & RAG engine against operator-configured chatbot/RAG/summarisation endpoints |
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

## HTTP client safety

Every engine request goes through `engines/http.py` (`HttpClient`). On **every
hop**, before any network activity, it (1) parses the URL once and validates the
origin with the same `target.validate_target` rules as the rest of Red (only
`http`/`https`; no userinfo, `%`-escapes, hex/short IPv4, zone ids, control
characters), (2) asks the allowlist (`Allowlist.approve`) and (3) spends the
request budget. Public methods are unchanged (`request`/`get`/`post`); the
transport only accepts a request the gate approved.

- **DNS pinning.** The allowlist judges one DNS answer and returns those IPs; the
  socket is then opened to exactly those IP literals, so a second lookup cannot
  change the destination (DNS rebinding). `Host` stays the original name, and TLS
  sends SNI and verifies the certificate for the **name**, not the IP. Each
  redirect hop is resolved and judged again.
- **Redirects** are off by default. When enabled: `https`→`http` is refused, loops
  and more than `max_redirects` hops raise `RedirectError`, `Authorization`/`Cookie`
  are dropped on a cross-origin hop, and 301/302/303 turn `POST` into `GET`.
- **Limits.** `timeout` (per socket operation), `total_timeout` (30 s wall clock per
  hop, enforced by a watchdog so slow-drip responses cannot stall a run) and
  `max_response_bytes` (5 MiB; larger responses raise `ResponseTooLargeError`).
- **Proxies are never used** (`HTTP_PROXY` and friends are ignored): a proxy would
  resolve and connect to the destination itself, outside the policy.

Known limits: a hostname allowed *by name* with `resolve: false` is trusted by the
operator, so its (single, pinned) address is not range-checked; the guarantee
covers `HttpClient` only (the HexStrike / GRC / Ollama calls have their own policy,
below); the OS-level network (firewall, routing) is the final backstop, not this code.

## Backend service communication

HexStrike (execution), GRC (governance) and Ollama (LLM) are **operator-configured
backend services, not attack targets**, so they do **not** use the attack-target
policy above. They share one client, `pandemonium_red/backend.py`
(`BackendClient`), with a policy of its own; `executor.py`, `gateway.py` and
`planner.py` no longer use `urllib`.

**Configuration** (per service, later wins): built-in default
(`127.0.0.1:8888` / `:8765` / `:11434`) → `PANDEMO_HEXSTRIKE_URL` /
`PANDEMO_GRC_URL` / `PANDEMO_OLLAMA_URL` → the `--hexstrike` / `--grc` /
`--ollama` flags of `pandemo run`. There is no configuration file for these URLs.
Every value, from every source, goes through the same validation and a bad one is
refused with a message that never echoes credentials.

**What is accepted.** `http` or `https`; a host name, IPv4 or `[IPv6]`; a port in
1–65535; an optional path prefix. **Rejected:** other schemes (`file`, `ftp`, …),
userinfo (`http://user:pw@host`), query/fragment, control/non-ASCII characters,
backslashes, bad ports, legacy numeric hosts (`0x7f000001`, `127.1`, `2130706433`).

**Network policy.** Loopback, private (RFC 1918 / ULA), CGNAT, Docker bridge and
`host.docker.internal` addresses are **allowed**, as are public ones (an operator may
run Ollama elsewhere); the lab allowlist does not apply. Refused whatever the name:
unspecified (`0.0.0.0`, `::`), multicast, link-local (`169.254.0.0/16`, `fe80::/10`,
which includes cloud metadata endpoints) and the reserved/broadcast IPv4 blocks —
checked on literals at configuration time and on **every resolved address** (a name
answering with any forbidden address is refused as a whole), including each redirect hop.

**Transport.** A name is resolved once per hop, the answer is policy-checked, and the
socket is opened to exactly those IP literals (no second lookup); `Host` stays the
configured name; TLS sends SNI and verifies the certificate for the name (system
store / `SSL_CERT_FILE`; there is no "skip verification" switch). **Proxies are never
used:** `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` are not read.

**Limits.** Connect timeout 5 s; total wall-clock limit enforced by a watchdog
(HexStrike 180 s, GRC 10 s, Ollama 60 s; `available()` 5 s) so a slow-drip reply
cannot stall a run; responses capped (HexStrike 16 MiB, GRC 8 MiB, Ollama 4 MiB) and
refused rather than truncated.

**Redirects** are followed up to 3 times, each hop re-validated and re-resolved.
Refused: `https`→`http`, loops, invalid targets, and a **different host** (unless
explicitly enabled). On any origin change `Authorization`/`Cookie`/token headers are
dropped, and a request body is never forwarded to another origin (301/302/303 turn
`POST` into body-less `GET`).

**Failures are structured and fail closed.** Every failure is a `BackendError`
(`service`, `kind`, `status`, sanitized `url`) surfaced to callers as `ExecutorError`
or `GatewayError` with the same attributes: `unavailable`, `timeout`, `http_error`,
`malformed_response`, `response_too_large`, `redirect_refused`, `invalid_url`,
`destination_refused`. A backend problem can only mean *no result*: a HexStrike reply
that is not a JSON object, has a non-boolean `success` / non-integer `return_code`, or
carries neither is an error or `ok=False` (it used to count as ok unless it contained
`error`); a GRC publish that fails or returns garbage is not counted as published;
Ollama failures yield no proposal and the rule playbook takes over. Error text from a
service is truncated and any configured secret value is replaced by `[REDACTED]`;
headers are never logged or shown (`repr(client)` omits them).

**Optional and standalone.** None of the three is required: `pandemo demo`, standalone
mode and the rule planner never open a socket, and a URL is only validated when a
service is actually used (the CLI validates what you configure up front).

**Trust assumptions and limits (not claimed away).** The *operator* chooses these
endpoints and is trusted to own their DNS. Pinning closes the gap between "checked"
and "connected", and the destination policy stops a name from being steered to
never-a-service ranges such as link-local, but it cannot stop an
operator-controlled name from legitimately moving to another private or public
address, and the first lookup is not cryptographically authenticated. Plain `http` to a
remote host is cleartext. Name resolution itself (`getaddrinfo`) cannot be interrupted,
so it is not covered by the total timeout. The network (firewall, Docker network) is
the final backstop.

## Verification semantics

A finding's state is explicit, and what it was confirmed *by* is explicit too.

**State** (`Finding.verification_state`; `exploit_status` keeps the GRC contract values):

| `verification_state` | `exploit_status` | Meaning |
|---|---|---|
| `verified` | `verified` | A valid verification record backs it (see below). Only this reaches GRC. |
| `unverified` | `unverified` | Tested or proposed, not proven. |
| `inconclusive` | `unverified` | The engine could not complete the test. Keeps the engine's reason in `status_note` ("inconclusive: ...") and what it observed in `unverified_evidence`. Never verified, never published, never counted as verified in reports. |
| `rejected` | `rejected` | The check ran and did not confirm the hypothesis. |

**Confirmation** (`Finding.confirmation`, derived from the verification record, never stored):

| `confirmation` | Set when | What it does **not** mean |
|---|---|---|
| `scanner` | a scanner template matched (nuclei, claim `known_vulnerability`, `strength: scanner`) | not exploited |
| `exposure` | a re-scan independently showed the service reachable (`open_service`) | not exploited |
| `configuration` | response headers show a weak configuration (`cors`, `clickjacking`: header-only oracle) | the attack (cross-origin read, framing) was not demonstrated |
| `exploit` | a claim-specific oracle (DOM, OOB, DB, diff, header) reproduced the weakness | |
| `none` | not verified, or the record does not hold up | |

The Gateway re-derives this from the record in `trust.require_publishable`: a finding flagged
inconclusive is refused even if its status says `verified`; an unknown strength, a scanner
claim recorded as an oracle result (or the reverse), or a record that no longer matches its
proof is refused. The payload carries `verification_state` and `confirmation`; SARIF carries them
in `properties` with level `error` for `exploit`, `warning` for `scanner`/`exposure`/`configuration` and `note`
otherwise; the Markdown report labels each finding and lists not-verified ones in a
"Not verified" section. In a campaign an asset counts as **compromised** only on an `exploit`
confirmation; scanner, exposure or configuration confirmations are reported as **detected only**.

Limit: GRC does not read `confirmation`. It accepts any `verified` finding, so a scanner-only
finding is scored by GRC like any other verified one. The distinction is carried in Red's
payload, report and SARIF, and in the finding's title ("... (not exploited)").

## Docker

Red ships as a container for the CLI. It is a run-to-completion tool, not a
daemon: no ports, no HTTP server, no restart loop. HexStrike and Ollama are
**not** built by this repository, so Compose has no service for them; Red
reaches them over the network at the URLs you configure.

**Prerequisites:** Docker Engine 24+ with the Compose plugin (v2).
Run every command below from the `red/` directory.

```bash
cp .env.example .env                     # placeholders only; .env is git-ignored
docker compose build                     # builds the `runtime` image
docker compose up                        # safe mock-data `pandemo demo`, then exits
docker compose run --rm red status       # is HexStrike / Ollama reachable?
docker compose run --rm red check 172.16.10.5
docker compose run --rm red run --brain rule --out out
docker compose run --rm red console      # interactive console (needs a TTY)
docker compose logs red                  # output of the last `up`
docker compose down                      # stop; add -v to also delete the out/ volume
```

Without Compose: `docker build -t pandemonium-red:0.1.0 .` then
`docker run --rm -v red-out:/work/out pandemonium-red:0.1.0 demo`
(the image's entrypoint is `pandemo`, so everything after the image name is a `pandemo` command).

**Configuration (`.env` / environment).** Red has no config file for these;
three optional variables set the endpoint defaults, and an explicit CLI flag
(`--hexstrike`, `--ollama`, `--grc`) always wins:

| Variable | Default in Compose | Used by |
|---|---|---|
| `PANDEMO_HEXSTRIKE_URL` | `http://host.docker.internal:8888` | real tool runs (`run`, `campaign`, `chess`, `status`) |
| `PANDEMO_OLLAMA_URL` | `http://host.docker.internal:11434` | `--brain llm` |
| `PANDEMO_GRC_URL` | *(blank → Red's own default)* | `--mode integrated` |

Inside a container `127.0.0.1` is the container itself, so never point these at
`localhost`. Host services are reached through `host.docker.internal`
(Compose adds `extra_hosts: host.docker.internal:host-gateway`, which also
works on Linux). If you later run HexStrike or Ollama as another service in
the same Compose project, use its service name, e.g.
`PANDEMO_HEXSTRIKE_URL=http://hexstrike:8888`. Keep the HexStrike API bound to
localhost/private interfaces; do not publish it. A host-side HexStrike must
listen on an address the Docker bridge can reach (not only `127.0.0.1`).

The target allowlist is unchanged and default-deny: the image ships
`config/allowlist.example.yaml`, and Red refuses anything outside it before any
tool runs. `PANDEMO_ASSETS_DIR` (set to `/opt/pandemo-red` in the image) tells
Red where `config/`, `fixtures/` and `schemas/` live when they are not next to
the package.

**Results** (report, SARIF, findings, ledger) are written to `/work/out`,
backed by the `red-out` named volume. Copy them out with
`docker run --rm -v pandemonium-red_red-out:/o -v "$PWD":/h busybox cp -r /o /h/out`
or mount a host directory instead (the container user is UID 10001).

**Security defaults:** non-root (UID 10001), read-only root filesystem
(`/work/out` and a 256 MB `/tmp` tmpfs are the only writable paths), all
capabilities dropped, `no-new-privileges`, no published ports, no Docker
socket, no host networking, not privileged, no secrets in the image.

**Tests in a container:**

```bash
docker build --target test -t pandemonium-red:test .
docker run --rm pandemonium-red:test            # full pytest suite, non-root
```

**Known limitations**
- Red has no health endpoint, so the image has no `HEALTHCHECK`; use
  `docker compose run --rm red status` to check connectivity.
- `SIGTERM` stops the CLI immediately (it has no daemon loop to drain); a
  round in progress is not resumed. Results already written to `out/` remain.
- The image installs PyYAML (YAML allowlist) and Playwright with Chromium
  (`webcheck --browser`); jsonschema is only in the `test` target.
- Real scans need a reachable HexStrike server; without one, `run`/`campaign`
  complete with 0 verified findings (every attempt rejected). Use `demo` for a
  no-setup run and `status` to check HexStrike first.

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

MIT.  
