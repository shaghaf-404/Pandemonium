"""Safe demonstration environment for GRC. Synthetic data only; nothing is ever deleted.

    python grc/tools/demo.py serve            start GRC with a new demonstration database
    python grc/tools/demo.py serve --resume   start again with the newest demonstration database
    python grc/tools/demo.py load             in a second terminal: load the synthetic evidence
    python grc/tools/demo.py check            rehearse the whole demonstration in a temporary folder

Everything is kept in grc/var/demo/, apart from the normal database and users file. The demonstration
users and the two service identities (svc-red, svc-blue) are created once. Their tokens are saved in
grc/var/demo/tokens.json, which Git ignores, so the PowerShell commands of the demo script can read them.
Never copy these users to a real deployment.
"""

import argparse
import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

GRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_services import create as create_services  # noqa: E402
from make_users import add_users  # noqa: E402

FOLDER = GRC / "var" / "demo"
USERS = ["ciso-01:ciso", "compliance-01:compliance_officer", "owner-01:risk_owner:WEB-01",
         "admin-01:administrator", "auditor-01:auditor"]
RUN = "asset_id=WEB-01&exercise_run_id=run-0042"


def prepare(folder):
    """Create the folder, users and services that do not exist yet. Existing ones keep their tokens."""
    users, saved = folder / "users.json", folder / "tokens.json"
    tokens = json.loads(saved.read_text(encoding="utf-8")) if saved.exists() else {}
    new = {**add_users(users, USERS), **create_services(folder / "services.json")}
    if new:
        saved.write_text(json.dumps({**tokens, **new}, indent=2) + "\n", encoding="utf-8")
        saved.chmod(0o600)
    return users


def server_command(folder, database, port):
    return [sys.executable, str(GRC / "server.py"), "--db", str(database), "--users", str(folder / "users.json"),
            "--services", str(folder / "services.json"), "--port", str(port)]


def serve(folder, port, resume):
    prepare(folder)
    existing = sorted(folder.glob("demo-*.sqlite3"))
    if resume and existing:
        database = existing[-1]
    else:
        database = folder / f"demo-{datetime.now():%Y%m%d-%H%M%S}.sqlite3"
    print(f"Database: {database}\nTokens:   {folder / 'tokens.json'}\nOpen http://127.0.0.1:{port}/ and stop with Ctrl+C.",
          flush=True)
    try:
        return subprocess.call(server_command(folder, database, port))
    except KeyboardInterrupt:
        return 0


class Client:
    def __init__(self, base, folder):
        self.base = base
        self.tokens = json.loads((folder / "tokens.json").read_text(encoding="utf-8"))

    def __call__(self, path, body=None, user=None):
        headers = {"Content-Type": "application/json"}
        if user:
            headers["Authorization"] = "Bearer " + self.tokens[user]
        request = urllib.request.Request(self.base + "/api/v1/" + path, headers=headers,
                                         data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=300) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())


def example(name):
    return json.loads((GRC / "examples" / name).read_text(encoding="utf-8"))


def recent_incident(finished=None):
    """The example incident moved to the last minutes, so the breach clock has most of its 72 hours left."""
    incident = example("incident.json")
    keys = [key for key in incident if key.startswith("t_")]
    times = {key: datetime.fromisoformat(incident[key].replace("Z", "+00:00")) for key in keys}
    shift = (finished or datetime.now(timezone.utc).replace(microsecond=0)) - max(times.values())
    return {**incident, **{key: (value + shift).strftime("%Y-%m-%dT%H:%M:%SZ") for key, value in times.items()}}


def acceptance():
    return {**example("treatment.json"), "treatment_id": "trt-0043", "risk_id": "RISK-WEB-01-find-0042",
            "decision": "accept", "action": "none", "parameters": {}, "provenance": "human_approved",
            "rationale": "Synthetic: the residual risk is within appetite until the planned fix."}


def pdf(path):
    return base64.b64encode((GRC / path).read_bytes()).decode()


def load(client):
    """What the audience does not need to watch: one exercise, a pending acceptance, a conflicting directive."""
    steps = [
        ("Red finding find-0042", "findings", example("finding.json"), "svc-red"),
        ("Blue incident inc-0042 with its explanation", "incidents", recent_incident(), "svc-blue"),
        ("Risk acceptance trt-0043 requested by owner-01", "treatments", acceptance(), "owner-01"),
        ("Synthetic directive mapped by compliance-01", "compliance/map",
         {**example("compliance_map.json"), "synthetic": True}, "compliance-01"),
    ]
    failed = False
    for label, path, body, user in steps:
        status, reply = client(path, body, user)
        failed = failed or status not in (200, 201, 409)
        print(f"  {'loaded' if status == 201 else 'already there' if status in (200, 409) else 'FAILED'}: {label}"
              + (f" ({reply.get('error')})" if status not in (200, 201, 409) else ""))
    return 1 if failed else 0


def lifecycle(client):
    """Every step of the demonstration as (step, expectation met, what was seen)."""
    def posture():
        report = client("risk?" + RUN)[1]
        return report["posture"]["inherent"], report["posture"]["residual"]

    status, assets = client("assets/profile")
    yield "GRC publishes asset profiles", status == 200 and any(a["asset_id"] == "WEB-01" for a in assets), f"{len(assets)} assets"
    start = posture()
    status, _ = client("findings", {**example("finding.json"), "exploit_status": "unverified"}, "svc-red")
    yield "Unverified finding is refused", status == 422, status
    seen = [client("findings", example("finding.json"), user)[0] for user in (None, "svc-blue", "auditor-01")]
    yield "Evidence without the Red service token is refused", seen == [401, 403, 403], seen
    status, _ = client("findings", example("finding.json"), "svc-red")
    before = posture()
    yield "Verified finding raises inherent risk", status == 201 and before[0] > start[0], f"{start[0]} -> {before[0]}"
    incident = recent_incident()
    status, _ = client("incidents", incident, "svc-blue")
    after = posture()
    yield "Blue containment lowers residual risk only", status == 201 and after[1] < before[1] and after[0] == before[0], \
        f"residual {before[1]} -> {after[1]}"
    status, _ = client("incidents", incident, "svc-blue")
    yield "Repeated delivery changes nothing", status == 200 and posture() == after, status
    risks = client("risk-register")[1]["risks"]
    yield "Risk register is updated", [r["residual_score"] for r in risks] == [after[1]], f"{len(risks)} risk"
    history = client("risk-history?asset_id=WEB-01")[1]
    yield "History shows before and after", [h["residual"] for h in history] == [before[1], after[1]], f"{len(history)} points"
    shown = client("incidents?" + RUN)[1][0]["explanation"]
    yield "Incident details show Blue's explanation", shown["available"], shown["text"][:60]

    regulation = {"source": "Synthetic Data Protection Regulation", "synthetic": True,
                  "pdf_base64": pdf("tests/fixtures/synthetic_regulation_en.pdf")}
    contract = {"source": "Northwind Hosting SLA", "synthetic": True, "asset_id": "WEB-01",
                "pdf_base64": pdf("examples/vendor_sla.pdf")}
    for label, path, body in (("Regulation upload", "compliance/map", regulation), ("SLA upload", "sla/audit", contract)):
        seen = [client(path, body, user)[0] for user in (None, "owner-01", "compliance-01")]
        yield f"{label}: anonymous and risk owner refused, compliance officer allowed", seen == [403, 403, 201], seen

    status, report = client("compliance/map", {**example("compliance_map.json"), "synthetic": True}, "compliance-01")
    conflicts = report.get("conflicts", [])
    decision = {"report_id": report.get("report_id"), "conflict_id": conflicts[0]["conflict_id"] if conflicts else "",
                "decision": "escalated_to_legal", "rationale": "Synthetic: two retention duties overlap."}
    refused, accepted = client("compliance/conflicts/review", decision)[0], client("compliance/conflicts/review", decision, "compliance-01")[0]
    yield "Conflict is reviewed by an authorized person", (refused, accepted) == (403, 201), f"{len(conflicts)} conflicts"

    request = acceptance()
    status, reply = client("treatments", request, "owner-01")
    yield "Risk owner requests an acceptance", reply.get("workflow_state") == "PENDING_CISO_APPROVAL", reply.get("workflow_state")
    approve = {**request, "status": "approved", "approval_reason": "Synthetic: accepted until the planned fix."}
    status, reply = client("treatments", approve, "owner-01")
    yield "Self-approval is refused", status == 403 and "Separation of duties" in reply["error"], status
    status, reply = client("treatments", approve, "ciso-01")
    yield "CISO approves with a signed reason", status == 201 and reply["workflow_state"] == "APPROVED", reply.get("workflow_state")

    asset = next(a for a in assets if a["asset_id"] == "WEB-01")
    status, _ = client("assets/profile", {**{k: v for k, v in asset.items() if k not in ("criticality_level", "profile_version")},
                                          "rto_minutes": asset["mtd_minutes"], "wrt_minutes": 30}, "admin-01")
    yield "RTO + WRT above MTD is refused", status == 422, status
    status, portfolio = client("treatments/optimize", example("treatment_options.json"))
    yield "Optimizer stays within the budget", status == 200 and portfolio["total_cost"] <= portfolio["budget"], \
        f"{portfolio.get('total_cost')} of {portfolio.get('budget')}"
    clocks = client("breach-clocks")[1]["clocks"]
    yield "Breach clocks run with draft notices", {c["regime"] for c in clocks} >= {"GDPR", "PDPL"}, f"{len(clocks)} clocks"

    item = client("traceability?" + RUN)[1]["items"][0]
    events = " ".join(e["event"] + e.get("explanation", "") for e in item["timeline"])
    yield "Timeline links evidence, explanation, risk and decision", \
        all(word in events for word in ("Blue detected", shown["text"], "contained", "GRC risk update", "approved by ciso-01")), \
        f"{len(item['timeline'])} events"
    review = client("after-action?" + RUN)[1]
    yield "After-action review compares with the supplier SLA", \
        review["detection_explanations"][0]["available"] and review["supplier_sla_comparison"]["status"] == "compared", \
        review["status"]
    refused = client("audit-log", user="compliance-01")[0]
    status, log = client("audit-log", user="auditor-01")
    yield "Auditor reads an intact audit log", refused == 403 and status == 200 and log["chain_valid"], f"{len(log['entries'])} entries"


def check():
    """Run the whole demonstration against a clean temporary database, then restart the server."""
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as probe:
        folder = Path(tmp) / "demo"
        prepare(folder)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        client = Client(f"http://127.0.0.1:{port}", folder)
        failed = 0

        def start():
            process = subprocess.Popen(server_command(folder, folder / "demo.sqlite3", port),
                                       env={**os.environ, "GRC_LLM_PROVIDER": "none"},
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(100):
                try:
                    client("health")
                    return process
                except OSError:
                    time.sleep(0.2)
            process.kill()
            raise SystemExit("The server did not start")

        process = start()
        try:
            for step, good, seen in lifecycle(client):
                failed += not good
                print(f"{'ok    ' if good else 'FAILED'} {step} [{seen}]")
            before = [client(path)[1] for path in ("risk-register", "sla/audits", "incidents")]
            process.terminate()
            process.wait()
            process = start()
            same = [client(path)[1] for path in ("risk-register", "sla/audits", "incidents")]
            for value in (before[0], same[0]):
                value.pop("generated_at", None)
            failed += before != same
            print(f"{'ok    ' if before == same else 'FAILED'} Data is unchanged after a restart")
        finally:
            process.terminate()
            process.wait()
    print("The demonstration works." if not failed else f"{failed} step(s) failed.")
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("serve", "load", "check"))
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--resume", action="store_true", help="serve: use the newest demonstration database again")
    parser.add_argument("--folder", type=Path, default=FOLDER, help="demonstration folder (default grc/var/demo)")
    args = parser.parse_args()
    if args.command == "check":
        return check()
    if args.command == "serve":
        return serve(args.folder, args.port, args.resume)
    try:
        return load(Client(f"http://127.0.0.1:{args.port}", args.folder))
    except OSError as exc:
        raise SystemExit(f"Start the demonstration server first (demo.py serve): {exc}") from exc


if __name__ == "__main__":
    raise SystemExit(main())
