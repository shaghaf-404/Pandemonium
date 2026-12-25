# Mock peer payloads

Synthetic examples of what Red and GRC send to Blue, and of what Blue sends to
GRC, so Blue can be run and graded without the other two systems. No value here
comes from a real run. `tests/test_examples.py` checks every file against the
shared schemas.

| File | From, to | Schema |
|------|----------|--------|
| `grc-assets-profile.json` | GRC to Blue, the answer of `GET /api/v1/assets/profile` | `contracts/schemas/asset_profile.schema.json` |
| `red-finding.json` | Red, for the virtual-patch re-test | `red/schemas/finding.schema.json` |
| `red-finding-dockerlab.json` | stand-in finding on the Docker lab's WEB-01, for `soar drill chain-network --retest` | `red/schemas/finding.schema.json` |
| `red-steps.jsonl` | Red to Blue, the step log used for labels and MTTD | `contracts/schemas/red_step.schema.json` |
| `run-windows.jsonl` | orchestrator to Blue, when the round was open | `contracts/schemas/run_window.schema.json` |
| `blue-incident.json` | Blue to GRC, the body of `POST /api/v1/incidents` | `contracts/schemas/incident.schema.json` |

The finding, the step log and the run window describe the same attack as the
recorded sensor output in `tests/fixtures/smoke/`, so the whole offline path
runs from a fresh clone, without Docker or a dataset:

```bash
cd blue
python -m pip install -e ".[dev]"
pandemonium-blue normalize tests/fixtures/smoke --out var/normalized/smoke --strict
pandemonium-blue label var/normalized/smoke/events.jsonl --steplog examples/peers/red-steps.jsonl --runs examples/peers/run-windows.jsonl
pandemonium-blue detect var/normalized/smoke/labeled.jsonl
```

Expected: 15 events, 8 labeled malicious, 5 benign and 2 unlabeled, and 2 detections.

With GRC running (`docker compose -f grc/docker-compose.yml up --build` from the
repository root), the incident can be posted by hand; GRC answers 201, then 200
if the same record is sent again:

```bash
curl -i -H "Content-Type: application/json" --data @examples/peers/blue-incident.json http://127.0.0.1:8765/api/v1/incidents
```
