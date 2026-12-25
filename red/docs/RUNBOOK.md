# Pandemonium Red Runbook

AI-driven offensive agent for the Pandemonium cyber-range (CNC 418); lab-only, allowlist-enforced, verify-before-report; exports JSON + SARIF 2.1.0.

## Principles

- **Lab-only and allowlist-enforced.** Every target must be inside the configured allowlist. Out-of-scope hosts are refused before a request is sent.
- **Verify-before-report.** Findings are backed by deterministic oracles: DOM diffing, database-error differentials, timing differentials, out-of-band callbacks, and response-header checks. A reflected string is never proof by itself.
- **Anti-hallucination gate.** The reporting gate drops unverified results; 0% of reported findings are unverified.
- **Provenance for every finding.** Findings carry CWE, STRIDE, MITRE, and CVSS context.
- **Two modes.** `standalone` keeps work local. `integrated` publishes verified findings to GRC.

## Engines

| Engine | Command | Covers |
|---|---|---|
| Web & Session | `pandemo webcheck` | XSS in HTML, attribute, and JavaScript contexts; SQLi boolean/error/time; SSRF; session fixation and hijack; CORS; clickjacking; security headers; cookies |
| Access-Control | `pandemo accesscheck` | IDOR; BOLA; privilege escalation; parameter tampering; workflow bypass |
| LLM & RAG | `pandemo llmcheck` | Direct and indirect prompt injection; prompt leakage; RAG isolation; insecure output handling |
| API & Mobile | `pandemo apicheck` | BOLA; broken object authorization; JWT `alg=none`, expired, and bad-signature cases; debug endpoints; GraphQL |

## Install

```bash
pipx install pandemonium-red
pandemo status
```

Or use the published container image:

```bash
docker run --rm ghcr.io/shaghaf-404/pandemonium-red:latest status
```

## Run one engine from the shell

`webcheck` takes a target URL:

```bash
pandemo webcheck http://127.0.0.1:8080 \
  --asset-id WEB-01 \
  --mode standalone \
  --out out/
```

Key Web & Session flags include `--login-url`, `--protected-url`, `--logout-url`, `--session-user`, `--session-pass`, `--session-cookie`, `--session-hijack`, `--browser`, `--stored-write`, `--stored-read`, `--stored-field`, `--ssrf-url`, `--ssrf-param`, `--ssrf-callback`, `--cors-url`, `--cors-canary`, `--clickjacking-url`, `--sqli-url`, `--sqli-param`, `--sqli-modes`, and `--sqli-delay`.

`accesscheck` requires an access-control config:

```bash
pandemo accesscheck http://127.0.0.1:8090 \
  --config <access-control-config.json> \
  --asset-id APP-01 \
  --mode standalone
```

`apicheck` accepts optional inventory sources; `--openapi` and `--traffic` may be repeated:

```bash
pandemo apicheck http://127.0.0.1:8091 \
  --config <api-config.json> \
  --openapi <openapi.yaml> \
  --traffic <captured-traffic.har> \
  --graphql-endpoint http://127.0.0.1:8091/graphql \
  --asset-id API-01 \
  --mode standalone
```

`llmcheck` can use a built-in fixture or explicit AI endpoint config:

```bash
pandemo llmcheck --fixture vulnerable-chatbot --asset-id AI-01
pandemo llmcheck http://127.0.0.1:8092 --config <llm-config.json> --asset-id AI-01
```

Every engine also supports `--run-id`, `--out`, `--mode {standalone,integrated}`, and `--grc`. To publish instead of staying local, add:

```bash
--mode integrated --grc http://127.0.0.1:8765
```

## Interactive console

Launch it with:

```bash
pandemo console
```

The console commands are:

```text
status
demo
run
accesscheck <url> --config <json>
llmcheck [url] --fixture <profile>
llmcheck [url] --config <json>
campaign
chess
targets
brain [rule|llm]
model <name>
mode [standalone|integrated]
evade [on|off]
check <target>
allow
clear
help
exit
```

Start with `demo`: it runs a complete multi-step attack chain on built-in mock data and sends nothing over the network.

## Run the whole platform with Docker Compose

From the repository root:

```bash
docker compose up --build
docker compose run --rm red run --mode integrated
```

Blue is a separate Compose stack on the same network. Generate the Wazuh certificates once:

```bash
docker compose -f blue/docker-compose.yml --profile certs up wazuh-certs
```

Then bring Blue up with the shared-network overlay:

```bash
docker compose -f blue/docker-compose.yml -f blue/compose.pandemonium.yml up
```

EVE-NG is only the network/victim lab. Everything else runs through the repository's `docker-compose.yml`.

## How it works

The planner (rule-based, or LLM via `brain llm`) ranks targets by criticality and generates hypotheses. Each engine turns a hypothesis into bounded probes sent through the allowlist and verifies the result with a deterministic oracle. The anti-hallucination gate drops unverified results.

Blind classes use the out-of-band server for SSRF and blind SQLi, and an optional real Playwright browser for XSS. In integrated mode the gateway consumes `GET /api/v1/assets/profile` (API-01) and posts `POST /api/v1/findings` (API-03) to GRC.

## Viva demo

```bash
docker compose up --build -d
docker compose run --rm red demo
docker compose run --rm red run --mode integrated
```

Then open <http://127.0.0.1:8765/> to show the findings landing in the GRC dashboard.
