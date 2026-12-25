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
second HTTP transport: the allowlist, DNS pinning, redirect policy,
response-size limit, total timeout and request budget apply to every engine
request. Engine traffic also carries the gateway's `X-Exercise-Run-ID` /
`X-Attack-Stage` correlation headers.

The optional browser oracle is a separate, capability-gated Playwright path.
When Playwright and a Chromium binary are available at runtime it is enabled
automatically and preferred for XSS confirmation; when either is missing the
engine silently falls back to the deterministic DOM oracle. It is used only after
the target URL passes the same allowlist, is never a replacement for the HTTP
policy gate, and is not a hard dependency.

## Supported checks

| Check | Category | Verified only by | Confirmation on a positive | Negative | Inconclusive |
|---|---|---|---|---|---|
| Reflected XSS | `xss` | `dom` oracle: an injected `<script>` element or event handler that survives parsing, or a JS string break-out into executable code; optional real-browser dialog confirmation | `exploit` | encoded / inert reflection, or no reflection | timeout, allowlist refusal, budget |
| Stored XSS | `xss` | `dom` oracle on a read-back GET at an **operator-configured** writable location | `exploit` | stored but encoded/inert | write endpoint error, transport failure |
| SQL injection (boolean) | `sqli` | `diff` oracle: TRUE payload keeps the baseline content words, FALSE payload loses them; reflected payload text is stripped first | `exploit` | no differential, or an error string alone | transport failure |
| SQL injection (error) | `sqli` | `db_oracle`: a syntax-breaking payload produces a repeated database error while the baseline and a matched balanced control stay clean and successful | `exploit` | no controlled error differential, or the error string is present in the baseline/control | transport failure / malformed response |
| SQL injection (time) | `sqli` | `db_oracle`: two different short `SLEEP(...)` trials track the injected delays against a measured baseline, including the required spread | `exploit` | no tracking differential, including a fixed server delay that does not scale with the injected sleep | noisy timing or timeout |
| SSRF | `ssrf` | `oob`: the exact per-probe token arrives at the operator-controlled OOB listener | `exploit` | no callback (reported inconclusive, never a finding) | listener unavailable, reflected URL only |
| Security headers | `security_headers` | `header` oracle: a recommended security header is absent | `configuration` | recommended headers present | — |
| Cookie attributes | `cookie_configuration` | `header` oracle: a session-cookie attribute is missing (`Secure` is not required over plain HTTP) | `configuration` | no attribute weakness | no cookies observed |
| HTTP method behaviour | `security_headers` | — (never verified) | `none` (unverified exposure observation) | only safe methods advertised | no `Allow` header |
| Session fixation | `session_fixation` | `diff` oracle: an attacker-chosen session id grants authenticated access after login | `exploit` | the id rotates / is not adopted | login endpoint unreachable or rejects |
| Logout invalidation | `session_lifecycle` | `diff` oracle: the same session id stays authenticated after logout | `exploit` | session is invalidated | no authenticated baseline |
| Session identifier reuse | `session_hijack` | `diff` oracle: an explicitly controlled pre-auth session remains authenticated after login | `exploit` | the old session is invalidated/rotated | no stable authenticated signal |
| CORS / SOP | `cors` | `header` oracle: an untrusted `Origin` is reflected/allowed **with credentials** and a synthetic sensitive canary is readable | `configuration` | safe policy, or wildcard without credentials | request failure; unsafe policy without readable canary stays unverified |
| Clickjacking | `clickjacking` | `header` oracle: absent, malformed or contradictory `X-Frame-Options` / CSP `frame-ancestors`; optional browser frameability observation | `configuration` | strong `DENY`/`SAMEORIGIN` or `'none'`/`'self'` policy | redirect prevents establishing policy |

### Why the distinctions matter

* A missing header or cookie flag is **configuration**, not a demonstrated
  compromise. It verifies only as `confirmation = configuration`; it is never
  `exploit`-confirmed. HTTP-method exposure remains unverified.
* A reflected string is not XSS. Only an executable DOM construct verifies.
* A database error message is not SQL injection. Error-based verification
  requires a clean baseline, a matched balanced/escaped control and a repeated
  probe-only error. Time-based verification requires the measured delay to track
  two different injected sleep values, so a fixed delay or jitter cannot pass.
* A token-protected form is not skipped. Form discovery keeps hidden inputs
  (including `csrf`, `csrf_token`, `_token`, `authenticity_token`,
  `__RequestVerificationToken`, `_csrf`, `xsrf` and other hidden state); before
  every submission the engine re-fetches the form page through
  `SessionManager.refresh_form_tokens` and carries the fresh values.
* A callback URL appearing in a response is not SSRF. The OOB listener must
  receive the exact per-probe token. A missing callback is **inconclusive**, not
  a safe negative, because the target may simply not be able to reach the lab
  listener.
* A wildcard CORS header alone is not exploitable. The engine only verifies
  when credentials are permitted and a synthetic sensitive canary is readable;
  otherwise the result is rejected or explicitly unverified.
* A 200 response is not proof of authentication. Session checks compare against
  an anonymous baseline and require a stable authenticated signal.
* Session-token length/entropy is recorded as an observation, never used alone
  to claim a vulnerability.

## Evidence and verification contract

Each `TestResult` carries `test_id`, `target` (asset), `endpoint`, `engine`,
`category`, `preconditions`, `auth_context`, `observations`, `evidence`,
`status`, `requests_used` and timing. The adapter derives the baseline
`Finding.verification_state` and `Finding.confirmation` from the evidence and
the claim-specific oracle table; there is no separate classification field.

Verified results add oracle evidence with:

* `kind` / `oracle` in `{dom, diff, db_oracle, oob, header}` as mapped by
  `trust.CLAIM_ORACLES` (`xss → dom`, `sqli → diff/db_oracle`,
  `ssrf → oob`, `session_fixation/session_lifecycle/session_hijack → diff`,
  `cors/clickjacking/security_headers/cookie_configuration → header`);
* `source = "web-session"` (a trusted source);
* `claim` equal to the category;
* a target on the same host/port as the tested endpoint;
* `independently_validated = True`.

Raw `request` / `response` metadata is recorded for reproducibility but is never
an oracle. `engines.evidence.to_finding` re-checks the contract; `Gateway`
re-checks the resulting `VerificationRecord` and refuses anything that does not
hold up. `exercise_run_id` is supplied by the caller and never invented.

Verified exploit-class results carry a CVSS 3.1 vector from
`pandemonium_red.cvss`. Configuration-only classes are intentionally unscored;
CVSS is never invented. The vector is copied through the existing evidence
adapter and appears in the published finding/SARIF payload.

Secrets are redacted: session identifiers and OOB correlation tokens appear only
as `<redacted:sha256-prefix>`, and passwords never leave the probe object.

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
  starting an engine. The browser oracle applies the same allowlist check.
* Bounded requests: `RequestBudget` (run + per-target), per-operation timeout,
  total timeout and a response cap.
* No shell execution and no new HTTP transport.
* Stored-XSS writes happen only at an explicitly configured `StoredXSSSink`.
  The engine never guesses at a write endpoint.
* SSRF sends only a tokenized URL to an **operator-controlled** OOB listener.
  The callback base must be plain HTTP(S), and the engine never asks the target
  to reach an arbitrary destination.
* Session checks run only with explicitly supplied disposable lab credentials.
* Tests use local loopback fixtures only; no public target is contacted.
* No real credentials, tokens or session ids are stored in fixtures or logs.

## Configuration

Programmatic:

```python
from pandemonium_red.engines import (
    CORSProbe, ClickjackingProbe, OOBServer, SessionHijackProbe, SessionProbe,
    SQLiProbe, SSRFProbe, StoredXSSSink, default_engines,
)

with OOBServer() as oob:
    engines = default_engines(
        stored_xss_sinks=[StoredXSSSink(
            "http://127.0.0.1:8080/comment",
            "http://127.0.0.1:8080/comments", "comment")],
        session_probes=[SessionProbe(
            "http://127.0.0.1:8080/login",
            "http://127.0.0.1:8080/account",
            "http://127.0.0.1:8080/logout",
            "alice", "disposable-lab-password")],
        session_hijack_probes=[SessionHijackProbe(
            "http://127.0.0.1:8080/login",
            "http://127.0.0.1:8080/account",
            "http://127.0.0.1:8080/logout",
            "alice", "disposable-lab-password")],
        ssrf_probes=[SSRFProbe(
            "http://127.0.0.1:8080/fetch", "url", oob.base_url)],
        cors_probes=[CORSProbe(
            "http://127.0.0.1:8080/cors/unsafe", canary="CORS-CANARY")],
        clickjacking_probes=[ClickjackingProbe(
            "http://127.0.0.1:8080/frame/unsafe")],
        sqli_probes=[SQLiProbe(
            "http://127.0.0.1:8080/sqli/error", "id", modes=("error",))],
        oob_server=oob,
    )
```

`SessionProbe` also supports `user_field`, `pass_field`, `login_method` and
`session_cookie`. Boolean, error and time SQLi checks are all generated by
default for discovered GET and POST parameters; `SQLiProbe` remains available
for an operator targeting a specific endpoint. `CORSProbe` defaults to the
origins `https://evil.example` and `null` and sends no credentials to those
origins. `ClickjackingProbe(use_browser=True)` adds a Playwright frameability
observation when that optional capability is installed.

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
  --session-hijack --browser \
  --stored-write http://127.0.0.1:8080/comment \
  --stored-read http://127.0.0.1:8080/comments \
  --cors-url http://127.0.0.1:8080/cors/unsafe --cors-canary CORS-CANARY \
  --clickjacking-url http://127.0.0.1:8080/frame/unsafe \
  --ssrf-url http://127.0.0.1:8080/fetch --ssrf-param url \
  --sqli-url http://127.0.0.1:8080/sqli/error --sqli-param id \
  --sqli-modes error
```

When `--ssrf-callback` is omitted, `webcheck` starts a loopback OOB listener and
uses its base URL. Provide `--ssrf-callback` to use operator-managed callback
infrastructure instead. The clean control app is the same command with
`clean --port 8081` and matching safe URLs; it should report only rejected or
inconclusive results and publish no exploit findings.

The engine can also be selected through the normal round flow:

```bash
pandemo run --mode standalone --out out
```

## Tests

```bash
python -m pytest -q tests/test_web_session_engine.py
python -m pytest -q tests/test_web_session_completion.py
python -m pytest -q tests/test_web_session_integration.py
python -m pytest -q                       # full Red suite
```

The corpus (`fixtures/apps/webapps.py`) provides:

* a vulnerable app (raw reflection including attributes, string SQL simulation,
  controlled error/time endpoints, SSRF fetch, unsafe CORS, missing framing
  protection, weak cookies, non-rotating sessions, non-invalidating logout,
  missing headers, advertised dangerous methods);
* a clean control app (encoded output, literal lookups, no outbound fetch, safe
  CORS, strong framing policy, safe rotation and invalidation, security headers,
  safe `Allow`);
* false-positive regressions: reflected-but-inert output, error-message-only SQL,
  a reflected parameter that must not look like SQL injection, wildcard CORS
  without credentials, and a missing callback URL that is only reflected;
* inconclusive cases: unreachable targets, timeouts, exhausted budget, a login
  endpoint that does not work, an unavailable OOB listener, and a non-repeatable
  timing signal.

## Deferred capabilities

Not implemented in this version (documented rather than silently omitted):

* advanced authentication bypass, credential attacks and MFA bypass;
* business-logic and workflow testing;
* advanced SSRF exploitation beyond the controlled OOB callback proof (for
  example, chaining an internal-service response);
* race conditions and concurrency testing;
* sophisticated SQLi exploitation (UNION, stacked queries, data extraction);
* authenticated crawling beyond the configured session probes;
* JWT, GraphQL and broader API-specific checks (reserved for the other engines);
* a mandatory real-browser dependency. Playwright is an optional capability
  (`pip install -e ".[browser]"` and `playwright install chromium`); without it
  the deterministic offline oracle remains the verifier and browser-backed
  M04-02 confirmation is not claimed.

## Known limitations

* POST tests carry the parameter under test plus hidden form state refreshed
  from the form page. Visible required fields other than the parameter under test
  are not synthesized; a form that requires them can still reject a submission,
  never falsely verify it.
* The SQLi differential can be influenced by input filtering that changes only
  one of the two payloads; the conservative content-word threshold and the
  reflected-payload stripping reduce, but do not eliminate, that risk. A
  scanner-style error signature is never used as proof.
* CORS checks do not send a victim's credentials to an untrusted origin; they
  inspect the policy and a synthetic canary. A credentialed attack against a
  real account remains out of scope.
* Crawl depth is one hop. Endpoints behind authenticated navigation or
  JavaScript are not discovered; configured probes cover the important cases.
* Cookie checks inspect the `Set-Cookie` headers of the probed responses; a
  session cookie set only after a multi-step login may be missed.
* Raw request/response metadata is preserved on `TestResult.evidence`, not in
  the published `Finding` (see the metadata gap above).
