"""Show that the AI quality gates, the metering and the budget really work, using the real application.

    python grc/tools/verify_ai_controls.py            gates and reference checks; no model is used
    python grc/tools/verify_ai_controls.py --model    also asks the model set in GRC_LLM_MODEL (about 1 to 3 minutes)

In the container:

    docker compose -p grc -f grc/docker-compose.yml -f grc/compose.rbac.yml -f grc/compose.ai.yml \\
      exec -T grc python grc/tools/verify_ai_controls.py --model

A second GRC server starts on a free loopback port with an empty database in a temporary folder and is removed at
the end. The running deployment and its database are never opened, so its counters do not change: the figures of a real
deployment come only from real use. The evidence is the synthetic example of grc/examples.
"""

import argparse
import copy
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

GRC = Path(__file__).resolve().parents[1]
RUN, ASSET, INCIDENT = "run-0042", "WEB-01", "inc-0042"
QUESTION = "How should an organization protect personally identifiable information under ISO 27001 Annex A.5.34?"


def example(name):
    return json.loads((GRC / "examples" / name).read_text(encoding="utf-8"))


@contextmanager
def application(database, **settings):
    """The real server on a free port. Settings of the deployment that would change the check are replaced."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {**os.environ, "GRC_INGEST_AUTH": "open", "GRC_SERVICES_FILE": "", "GRC_ASSET_INVENTORY": "demo",
           "GRC_LLM_MONTHLY_TOKEN_BUDGET": "", "GRC_LLM_MONTHLY_COST_LIMIT": "", **settings}
    server = subprocess.Popen([sys.executable, str(GRC / "server.py"), "--db", str(database), "--port", str(port)],
                              env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def call(path, body=None):
        request = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/{path}", headers={"Content-Type": "application/json"},
                                         data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(request, timeout=400) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as exc:
            return exc.code, json.load(exc)
    try:
        for _ in range(100):
            try:
                call("health")
                break
            except OSError:
                if server.poll() is not None:
                    raise SystemExit("The temporary GRC server did not start.")
                time.sleep(0.2)
        yield call
    finally:
        server.terminate()
        server.wait(timeout=10)


class Report:
    def __init__(self):
        self.failed = 0

    def check(self, text, good, detail=""):
        self.failed += not good
        print(f"{'OK    ' if good else 'FAILED'} {text}" + (f"  [{detail}]" if detail else ""), flush=True)


def gate(call, name):
    return call("ai/quality-gates")[1]["by_gate"][name]


def verify_gates(call, report):
    report.check("A new database has no gate checks", call("ai/quality-gates")[1]["status"] == "no_data")
    call("findings", example("finding.json"))
    incident = example("incident.json")

    def send(number, explanation):
        record = {**copy.deepcopy(incident), "incident_id": f"inc-{number}"}
        record.pop("xai_explanation")
        if explanation:
            record["xai_explanation"] = explanation
        status, body = call("incidents", record)
        report.check(f"Incident inc-{number} accepted", status == 201, body.get("error", ""))
        return gate(call, "xai_completeness")
    full = incident["xai_explanation"]
    seen = send(INCIDENT.removeprefix("inc-"), full)
    report.check("A complete explanation is checked and passes", (seen["checks"], seen["failed"]) == (1, 0), f"measured {seen['last_observed']}")
    seen = send("0043", {"summary": "Synthetic text without details.", "kind": "ml", "confidence": "high"})
    report.check("An incomplete explanation is checked and fails", (seen["checks"], seen["failed"]) == (2, 1), f"measured {seen['last_observed']}")
    seen = send("0044", None)
    report.check("An incident without an explanation adds no check", seen["checks"] == 2)


def verify_references(call, report):
    for question, status, reason in [
            ("What are the requirements of ISO 27001 Annex A.5.34?", "answered", None),
            ("What does GDPR Article 33 require?", "answered", None),
            ("What does GDPR Article 150 require?", "insufficient_evidence", "reference_not_found"),
            ("What does ISO 27001 A.5.99 require?", "insufficient_evidence", "reference_not_found"),
            ("What does GDPR Article 13 require?", "insufficient_evidence", "reference_not_in_catalog"),
            ("What is the fine in euros under GDPR Article 33?", "insufficient_evidence", "insufficient_control_detail")]:
        answer = call("compliance/ask", {"question": question})[1]
        report.check(question, (answer["status"], answer["reason"]) == (status, reason), f"{answer['status']}, {answer['reason'] or answer['method']}")
    report.check("None of these questions needed the model", call("finops")[1]["calls"] == 0)


def verify_model(database, report):
    with application(database) as call:
        answer = call("compliance/ask", {"question": QUESTION, "exercise_run_id": RUN, "incident_id": INCIDENT})[1]
        run = answer.get("inference") or {}
        report.check("The model was asked", bool(run), f"{run.get('model')}, {run.get('latency_ms')} ms" if run else answer["status_note"])
        print(f"       Result: {answer['status']} {answer['reason'] or ''}")
        for claim in answer["claims"]:
            print(f"       - {claim['text']} {claim['citations']}")
        review = call(f"after-action?asset_id={ASSET}&exercise_run_id={RUN}&narrate=1")[1]
        print(f"       After-action summary: {review['narrative_status']}")
        usage = call("finops")[1]
        report.check("Usage is recorded for the exercise run", usage["by_run"].get(RUN, {}).get("calls", 0) >= 1, str(usage["by_run"].get(RUN)))
        report.check("Usage is recorded for the incident", INCIDENT in usage["by_incident"], str(usage["by_incident"].get(INCIDENT)))
        outcome = usage["outcomes"]
        report.check("Calls that ran and supported answers are counted apart", outcome["replies"] <= usage["successful_calls"] + usage["cached_calls"],
                     f"{usage['successful_calls']} ran, {outcome['supported']} supported, {outcome['abstained']} abstained, {outcome['rejected']} rejected")
        report.check("Every token belongs to one recorded call", usage["total_tokens"] == sum(h["input_tokens"] + h["output_tokens"] for h in usage["history"]),
                     f"{usage['total_tokens']} tokens")
    with application(database, GRC_LLM_MONTHLY_TOKEN_BUDGET="1") as call:
        answer = call("compliance/ask", {"question": QUESTION})[1]
        last = call("finops")[1]["history"][-1]
        report.check("With the token budget used up the model is not called", last["status"] == "blocked_budget" and not answer.get("inference"), answer["method"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", action="store_true", help="also use the configured local model")
    args = parser.parse_args()
    report = Report()
    with tempfile.TemporaryDirectory(prefix="grc-verify-") as folder:
        database = Path(folder) / "grc.sqlite3"
        with application(database) as call:
            verify_gates(call, report)
            verify_references(call, report)
        if args.model:
            verify_model(database, report)
    print("All checks passed." if not report.failed else f"{report.failed} check(s) failed.")
    if not args.model:
        print("The model was not used. Add --model to check it, the metering and the budget.")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())
