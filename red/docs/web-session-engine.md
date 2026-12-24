# Web & Session Engine

The first implemented offensive engine in the Red subsystem. It performs
structured web-application and session-security testing through the existing
Pandemonium architecture — it is not a standalone script and does not own a
parallel registry, planner, HTTP transport or reporting path.

## Integration path

```
Planner (RulePlanner)
  └─ selects AttackAction(engine="web-session")
      └─ Campaign._run_engine
          ├─ EngineRegistry.by_name("web-session")
          ├─ Allowlist check (gateway / executor allowlist)
          ├─ ApplicationContext.crawl(HttpClient)        # one bounded hop
          ├─ WebSessionEngine.run(ctx, SessionManager, HttpClient, RequestBudget)
          │    └─ Discover → TestResult (evidence, oracle)
          ├─ engines.evidence.to_finding(...)             # trust contract
          └─ Gateway.publish_finding(...)                 # verified only
```

`Campaign.run_round()` is the flow that selects engines. The offline `pandemo demo`
keeps its mock executor and never runs real engine traffic. A dedicated
`pandemo webcheck <url>` command runs only this engine against one allowlisted
target.

Every engine request goes through `engines/http.py` (`HttpClient`). There is no
second transport: the allowlist, DNS pinning, redirect policy, response-size
limit, total timeout and request budget apply to every engine request. Engine
traffic also carries the gateway's `X-Exercise-Run-ID` / `X-Attack-Stage`
correlation headers.

## Supported checks

| Check | Category | Verified only by | Confirmation on a positive | Negative | Inconclusive |
|---|---|---|---|---|---|
| Reflected XSS | `xss` | `dom` oracle: an injected `<script>` element that survives HTML parsing (or an unescaped JS string break-out inside a real `<script>`) | `exploit` | encoded / inert reflection, or no reflection | timeout, allowlist refusal, budget |
| Stored XSS | `xss` | `dom` oracle on a read-back GET at an **operator-configured** writable location | `exploit` | stored but encoded/inert | write endpoint error, transport failure |
| SQL injection (boolean differential) | `sqli` | `diff` oracle: TRUE payload keeps the baseline content words, FALSE payload loses them; reflected payload text is stripped first | `exploit` | no differential, or an error string alone | transport failure |
| Security headers | `security_headers` | `header` oracle: a recommended security header is absent | `configuration` | recommended headers present | — |
| Cookie attributes | `cookie_configuration` | `header` oracle: a session-cookie attribute is missing (`Secure` is not required over plain HTTP) | `configuration` | no attribute weakness | no cookies observed |
| HTTP method behaviour | `security_headers` | — (never verified) | `none` (unverified exposure observation) | only safe methods advertised | no `Allow` header |
| Session fixation | `session_fixation` | `diff` oracle: an attacker-chosen session id grants authenticated access after login | `exploit` | the id rotates / is not adopted | login endpoint unreachable or rejects |
| Logout invalidation | `session_lifecycle` | `diff` oracle: the same session id stays authenticated after logout | `exploit` | session is invalidated | no authenticated baseline |

### Why the distinctions matter

* A missing header or cookie flag is **configuration**, not a demonstrated
  compromise. It verifies only as `confirmation = configuration`; it is never
  `exploit`-confirmed. HTTP-method exposure remains unverified.
* A reflected string is not XSS. Only an executable DOM construct verifies.
* A database error message is not SQL injection. Only a controlled TRUE/FALSE
  differential verifies.
* A 200 response is not proof of authentication. Session checks compare against
  an anonymous baseline.

## Evidence and verification contract

Each `TestResult` carries `test_id`, `target` (asset), `endpoint`, `engine`,
`category`, `preconditions`, `auth_context`, `observations`, `evidence`,
`status`, `requests_used` and timing. The adapter derives the baseline
`Finding.verification_state` and `Finding.confirmation` from the evidence and
the claim-specific oracle table; there is no separate classification field.

Verified results add oracle evidence with:

* `kind` / `oracle` in `{dom, diff, header}` as mapped by
  `trust.CLAIM_ORACLES` (`xss → dom`, `sqli → diff`,
  `session_fixation → diff`, `session_lifecycle → diff`,
  `security_headers → header`, `cookie_configuration → header`);
* `source = "web-session"` (a trusted source);
* `claim` equal to the category;
* a target on the same host/port as the tested endpoint;
* `independently_validated = True`.

Raw `request` / `response` metadata is recorded for reproducibility but is never
an oracle. `engines.evidence.to_finding` re-checks the contract; `Gateway`
re-checks the resulting `VerificationRecord` and refuses anything that does not
hold up. `exercise_run_id` is supplied by the caller and never invented.

Secrets are redacted: session identifiers appear only as
`<redacted:sha256-prefix>`, and passwords never leave the probe object.

**Metadata gap (documented, not worked around).** Oracle evidence renders the
observed status, endpoint and reflection/rotation context into `verified_poc`,
while the fuller redacted request/response summaries stay on
`TestResult.evidence` (and are visible in `Campaign` logs/tests). The shared
`Finding` schema has no dedicated request/response field, and the trust boundary
deliberately refuses to render non-oracle `response` evidence into a proof
(`tests/test_trust_boundary.py` enforces this). Adding such a field would be a
cross-course schema change, so this engine does not weaken the boundary to carry
it.

## Safety boundaries

* Every target passes `target.validate_target` and the default-deny `Allowlist`
  inside `HttpClient`; the orchestrator additionally checks the allowlist before
  starting an engine.
* Bounded requests: `RequestBudget` (run + per-target), per-operation timeout,
  total timeout and a 5 MiB response cap.
* No shell execution and no new transport.
* Stored-XSS writes happen only at an explicitly configured `StoredXSSSink`.
  The engine never guesses at a write endpoint.
* Session checks run only with explicitly supplied disposable lab credentials.
* Tests use local loopback fixtures only; no public target is contacted.
* No real credentials, tokens or session ids are stored in fixtures or logs.

## Configuration

Programmatic:

```python
from pandemonium_red.engines import SessionProbe, StoredXSSSink, default_engines

engines = default_engines(
    stored_xss_sinks=[StoredXSSSink("http://127.0.0.1:8080/comment",
                                    "http://127.0.0.1:8080/comments", "comment")],
    session_probes=[SessionProbe("http://127.0.0.1:8080/login",
                                 "http://127.0.0.1:8080/account",
                                 "http://127.0.0.1:8080/logout",
                                 "alice", "disposable-lab-password")],
)
```

`SessionProbe` also supports `user_field`, `pass_field`, `login_method` and
`session_cookie`.

## Manual run against the local corpus

From `red/`:

```bash
# terminal 1 — deliberately vulnerable fixture
python fixtures/apps/webapps.py vuln --port 8080

# terminal 2 — run the engine through the real allowlist + HttpClient + gateway
python -m pandemonium_red.cli webcheck http://127.0.0.1:8080 \
  --asset-id WEB-01 --run-id run-0001 --out out \
  --login-url http://127.0.0.1:8080/login \
  --protected-url http://127.0.0.1:8080/account \
  --logout-url http://127.0.0.1:8080/logout \
  --session-user alice --session-pass disposable-lab-password \
  --stored-write http://127.0.0.1:8080/comment \
  --stored-read http://127.0.0.1:8080/comments
```

The clean control app is the same command with `clean --port 8081` and the
matching URLs; it should report only rejected results and publish nothing.

The engine can also be selected through the normal round flow:

```bash
pandemo run --mode standalone --out out
```

## Tests

```bash
python -m pytest -q tests/test_web_session_engine.py
python -m pytest -q tests/test_web_session_integration.py
python -m pytest -q                       # full Red suite
```

The corpus (`fixtures/apps/webapps.py`) provides:

* a vulnerable app (raw reflection, string SQL simulation, weak cookies,
  non-rotating sessions, non-invalidating logout, missing headers, advertised
  dangerous methods);
* a clean control app (encoded output, literal lookups, safe rotation and
  invalidation, security headers, safe `Allow`);
* false-positive regressions: reflected-but-inert output, error-message-only SQL
  and a reflected parameter that must not look like SQL injection;
* inconclusive cases: unreachable targets, timeouts, exhausted budget and a
  login endpoint that does not work.

## Deferred capabilities

Not implemented in this first version (documented rather than silently omitted):

* advanced authentication bypass and credential attacks;
* business-logic and workflow testing;
* advanced SSRF exploitation (the OOB server remains available to future engines);
* race conditions;
* sophisticated SQLi exploitation (UNION, stacked queries, time-based extraction);
* a real headless-browser DOM oracle (the offline oracle is deterministic and
  conservative; it verifies only constructs the stdlib parser can prove);
* CSRF-token-aware form submission, multi-step forms and authenticated crawling;
* CORS, JWT, GraphQL and API-specific checks (reserved for the other engines).

## Known limitations

* POST tests send only the parameter under test; forms requiring CSRF tokens or
  multiple mandatory fields will be rejected or inconclusive, never falsely
  verified.
* The SQLi differential can be influenced by input filtering that changes only
  one of the two payloads; the conservative content-word threshold and the
  reflected-payload stripping reduce, but do not eliminate, that risk. A
  scanner-style error signature is never used as proof.
* Crawl depth is one hop. Endpoints behind authenticated navigation or
  JavaScript are not discovered.
* Cookie checks inspect the `Set-Cookie` headers of the probed responses; a
  session cookie set only after a multi-step login may be missed.
* SQLi checks run on GET parameters only; POST bodies are used for XSS
  reflection, stored-XSS writes and session login/logout flows.
* Raw request/response metadata is preserved on `TestResult.evidence`, not in
  the published `Finding` (see the metadata gap above).
