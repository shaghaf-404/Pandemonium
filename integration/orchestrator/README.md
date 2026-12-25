# E08 Orchestrator

`pandemo-orchestrate` is the closed-loop conductor for an authorized Pandemonium
exercise round. It drives the existing peers through the shared contracts; it
does not reimplement Red, Blue or GRC.

```
run_window -> GRC asset profiles
    -> Red findings -> POST /api/v1/findings -> GRC risk
    -> Blue incidents -> POST /api/v1/incidents -> SOAR containment evidence
    -> GET /api/v1/risk -> residual risk
    -> GET /api/v1/after-action, /traceability, /audit-log
    -> round 2 evasion/adaptation -> same loop -> risk delta
```

Round 1 is the normal detect-and-contain loop. Round 2 is the evasion round:
Red uses its evasion profile (or the operator's round-2 fixture), Blue's
incidents are reconciled again, and GRC recomputes residual risk. The JSON
report records both deltas and the adaptation difference.

## What is in the package

| File | Purpose |
|---|---|
| `pandemonium_orchestrator/orchestrator.py` | round conductor and degradation handling |
| `pandemonium_orchestrator/client.py` | bounded retry/backoff, idempotency header, circuit breaker |
| `pandemonium_orchestrator/events.py` | out-of-order, duplicate and run-id reconciliation |
| `pandemonium_orchestrator/contracts.py` | loads and validates `contracts/schemas` and Red's finding schema |
| `pandemonium_orchestrator/ledger.py` | durable append-only JSONL evidence ledger |
| `pandemonium_orchestrator/red.py` | invokes Red's CLI in standalone mode; no shell |
| `pandemonium_orchestrator/cli.py` | `pandemo-orchestrate run` |
| `tests/` | chaos, contract, and real-local-GRC closed-loop tests |

The only added runtime dependency is `jsonschema>=4.0`; the HTTP client uses the
Python standard library. The container installs Red and the orchestrator from
the checkout so the same contracts and Red CLI are used locally and in Docker.

## Run standalone

Start a local GRC first (synthetic data only):

```bash
cd /path/to/Pandemonium
python grc/server.py --db /tmp/pandemonium-e08.sqlite3 --port 8765 --no-seed
```

In another terminal, install and run the orchestrator. The checked-in demo
fixture is synthetic and has two rounds: round 1 is contained, round 2 is only
partially contained to demonstrate evasion.

```bash
cd integration/orchestrator
python -m pip install -e .
pandemo-orchestrate run \
  --grc-url http://127.0.0.1:8765 \
  --asset-id WEB-01 \
  --rounds 2 \
  --out out \
  --red-findings-file tests/fixtures/demo-rounds.json \
  --incidents-file tests/fixtures/demo-rounds.json
```

The command prints the risk before/after, findings, incidents, containment and
degraded-round count. It writes:

- `out/report.json` — machine-readable round report;
- `out/after-action.md` — short after-action review;
- `out/ledger.jsonl` — every step, including the idempotency key of each POST;
- `out/run-windows.jsonl` — the `run_window` records.

The demo does not need internet access. It uses only local loopback GRC and
synthetic `PDCANARY`/`SYNTHETIC-KEY` style values; no real credentials or tokens
are present.

### Run real Red

When a local allowlisted vulnerable fixture is running, omit the finding
fixture and give Red a target:

```bash
pandemo-orchestrate run \
  --grc-url http://127.0.0.1:8765 \
  --asset-id WEB-01 \
  --rounds 2 \
  --red-target http://127.0.0.1:8080 \
  --incidents-file tests/fixtures/demo-rounds.json
```

The orchestrator invokes `python -m pandemonium_red.cli webcheck ... --mode
standalone` (or the prefix passed with `--red-command`). Red writes finding JSON
to the orchestrator's `out/red` directory; the orchestrator validates it and
owns the GRC POST so it can attach an idempotency key. `--red-arg` passes
extra Red flags; `--red-evasion-arg` passes flags only in round 2.

Blue is consumed through the existing contract boundary: provide
`--incidents-file` (JSON/JSONL) or `--incidents-url` returning a JSON incident
array. No Blue source is modified.

## Run with Docker Compose

From the repository root:

```bash
docker compose config
docker compose --profile integration up --build orchestrator
```

The `integration` service joins the shared `pandemonium` network, depends on
`grc` being healthy, and mounts the `orchestrator-out` volume at `/work/out`.
The image command runs the two-round demo fixture against `http://grc:8765`.
Read the results with:

```bash
docker compose --profile integration run --rm orchestrator \
  run --grc-url http://grc:8765 --rounds 2 --out /work/out \
  --red-findings-file /app/demo/demo-rounds.json \
  --incidents-file /app/demo/demo-rounds.json
```

or copy them from the volume:

```bash
docker run --rm -v pandemonium_orchestrator-out:/work/out alpine \
  cat /work/out/report.json
```

`docker compose --profile integration down` removes the services; add `-v` only
when you intentionally want to remove the output volume.

## Chaos properties and how they are proven

| Property | Implementation | Test |
|---|---|---|
| Idempotency | Every POST has `Idempotency-Key`; a retry reuses the same key; GRC's record-id dedupe returns 200 for a replay | `test_every_post_carries_an_idempotency_key_and_retry_reuses_it`, `test_retried_post_does_not_double_apply_in_real_grc` |
| Out-of-order delivery | `EventBuffer` stamps the run id, deduplicates by event id, and sorts incidents by `t_detect` (findings by `created_at`/first chain step) | `test_events_are_reconciled_by_run_and_timestamp_regardless_of_arrival_order`, `test_duplicate_incident_is_not_double_counted_and_conflicts_are_recorded` |
| Malformed payload / 422 | Non-retryable 4xx becomes `PeerRejected`; the round records `incidents_rejected` or `findings_rejected` and closes | `test_422_is_surfaced_without_retry_or_opening_the_breaker`, `test_server_422_is_recorded_and_the_round_still_closes` |
| Peer outage / circuit breaker | Bounded attempts, exponential backoff, circuit opens after a threshold and half-opens after cooldown; the round degrades and does not hang | `test_outage_is_bounded_and_circuit_breaker_short_circuits_then_recovers`, `test_peer_outage_degrades_round_without_hanging` |
| Closed loop and evasion | Round 1 contains; round 2 re-runs with adapted Red and Blue evidence; JSON/Markdown report records the before/after risk delta | `test_closed_loop_round_one_and_evasion_round_two` |

Run the suite:

```bash
cd integration/orchestrator
python -m pytest -q tests
```

The integration test starts a real local `grc/server.py` on an ephemeral
loopback port and a temporary SQLite database. No public target is contacted.

## Viva demo script (about 6 minutes)

1. **Show the contract boundary.** Open `contracts/schemas/incident.schema.json`
   and `pandemonium_orchestrator/contracts.py`. Say: every crossing record is
   validated against the shared schema; malformed evidence is rejected.
2. **Start GRC.** Run the local server command above and show
   `curl http://127.0.0.1:8765/api/v1/health` and
   `curl http://127.0.0.1:8765/api/v1/assets/profile`.
3. **Run round 1 + evasion round 2.** Run the two-round standalone command.
   Expected output:
   `risk 20.0 -> 20.0`, round 1 `20.0 -> 8.0 (delta -12.0)`, round 2
   `20.0 -> 20.0 (delta 0.0)`, adaptation `12.0`.
   Explain: round 1 containment reduced residual risk; in round 2 Red adapted
   and Blue's partial containment did not reduce it.
4. **Show the evidence.** Open `out/after-action.md` and
   `out/report.json`. In `out/ledger.jsonl`, point at `finding`/`incident`
   lines and their `idempotency_key` fields.
5. **Prove idempotency.** Repeat the same `pandemo-orchestrate` command with
   `--run-id run-9001 --run-id run-9002` (or rerun the direct test) and show
   that the replay returns duplicate acceptance and the risk does not double.
   The unit test `test_retried_post_does_not_double_apply_in_real_grc` is the
   short version.
6. **Prove graceful degradation.** Stop GRC, or run the same command with
   `--grc-url http://127.0.0.1:1 --rounds 1`; show that the command still exits
   0, the round is marked `degraded`, and the report and ledger are written.
   Start GRC again and rerun; the next round resumes.
7. **Prove 422 handling.** Run the 422 test or POST a contract-valid incident
   with an unknown asset; GRC returns 422, the orchestrator records
   `incidents_rejected` and still writes the round report.
8. **Show Docker.** Run `docker compose config` and then
   `docker compose --profile integration up --build orchestrator`; show the
   service on the `pandemonium` network with `grc` healthy and the
   `orchestrator-out` volume.

## Design limits

- The orchestrator does not apply GRC treatments itself; it reads
  `/api/v1/treatments` and records incident containment evidence supplied by
  Blue. Treatment application remains Blue/SOAR's responsibility.
- Blue is a contract peer, not imported code. In a live range it can publish
  incident JSON to a file or a local HTTP endpoint; no Blue source changes are
  required or made.
- The GRC REST API does not expose a run-window POST endpoint. The orchestrator
  validates and stores `run_window` locally, and Blue can consume the same
  records from the ledger/output file.
- A 422 is surfaced and counted, never retried blindly. A circuit-open peer is
  short-circuited; the round closes with explicit degradation rather than
  fabricating evidence.
- No real credentials, session tokens or secrets belong in this directory or
  its fixtures. Synthetic markers only.
