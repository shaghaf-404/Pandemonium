"""Local GRC API for exchanging defensive exercise records."""

import argparse
import json
import sqlite3
from contextlib import closing
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from jsonschema import Draft7Validator, ValidationError
from referencing import Registry, Resource

from governance import bia, incident_metrics, nonnegative_number, risk_report

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "contracts" / "schemas"


def validator(path, registry):
    return Draft7Validator(json.loads(path.read_text()), registry=registry)


COMMON = json.loads((SCHEMAS / "common.schema.json").read_text())
REGISTRY = Registry().with_resource(COMMON["$id"], Resource.from_contents(COMMON))
RUN = Draft7Validator(COMMON["definitions"]["exercise_run_id"])
ASSET = validator(SCHEMAS / "asset_profile.schema.json", REGISTRY)
FINDING = validator(ROOT / "red/schemas/finding.schema.json", REGISTRY)
INCIDENT = validator(SCHEMAS / "incident.schema.json", REGISTRY)
TREATMENT = validator(SCHEMAS / "treatment.schema.json", REGISTRY)

# Allowed status changes for a treatment. Each status is stored once, so the
# table doubles as the audit trail of who moved it and when.
TRANSITIONS = {
    None: {"proposed"},
    "proposed": {"approved"},
    "approved": {"applied", "failed"},
    "applied": {"rolled_back"},
    "failed": set(),
    "rolled_back": set(),
}
# Fields a treatment keeps for its whole life.
TREATMENT_FIXED = ("exercise_run_id", "asset_id", "decision", "action", "parameters", "risk_id")


def reject_constant(value):
    raise ValueError(f"Invalid JSON number {value}")


def normalize_incident(record):
    """Accept the handout's field names (p. 9, p. 13) alongside the repository's.

    The PDF names the asset `target_asset` and the technique `mitre_technique_id`;
    the shared incident schema uses `asset_id` and a `mitre_techniques` list.
    """
    record = dict(record)
    if "target_asset" in record:
        alias = record.pop("target_asset")
        if record.setdefault("asset_id", alias) != alias:
            raise ValueError("asset_id and target_asset disagree")
    if "mitre_technique_id" in record:
        technique = record.pop("mitre_technique_id")
        if technique is not None:
            techniques = record.setdefault("mitre_techniques", [])
            if not isinstance(techniques, list):
                raise ValueError("mitre_techniques must be a list")
            if technique not in techniques:
                record["mitre_techniques"] = [technique, *techniques]
    return record


class Handler(BaseHTTPRequestHandler):
    def __init__(self, *args, assets, database, **kwargs):
        self.assets = assets
        self.database = database
        super().__init__(*args, **kwargs)

    def respond(self, status, value):
        payload = json.dumps(value, allow_nan=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        request = urlsplit(self.path)
        params = parse_qs(request.query, keep_blank_values=True)
        try:
            if request.path == "/api/v1/assets/profile":
                asset_id = params.get("asset_id", [None])[0]
                if asset_id is None:
                    self.respond(200, list(self.assets.values()))
                else:
                    self.respond(200, self.assets[asset_id])
                return
            if request.path == "/api/v1/risk":
                profile = self.assets[params.get("asset_id", [""])[0]]
                run_id = params.get("exercise_run_id", [""])[0]
                RUN.validate(run_id)
                with closing(sqlite3.connect(self.database)) as db, db:
                    records = db.execute(
                        """SELECT kind, payload FROM evidence
                           WHERE run_id = ? AND asset_id = ? ORDER BY kind, record_id""",
                        (run_id, profile["asset_id"]),
                    ).fetchall()
                findings = [json.loads(payload) for kind, payload in records if kind == "findings"]
                incidents = [json.loads(payload) for kind, payload in records if kind == "incidents"]
                self.respond(200, {
                    "exercise_run_id": run_id,
                    "asset_id": profile["asset_id"],
                    **risk_report(profile, findings, incidents),
                })
                return
            if request.path == "/api/v1/treatments":
                run_id = params.get("exercise_run_id", [""])[0]
                RUN.validate(run_id)
                self.respond(200, self.list_treatments(run_id, params.get("asset_id", [None])[0]))
                return
            self.respond(404, {"error": "Unknown endpoint"})
        except KeyError:
            self.respond(404, {"error": "Unknown asset"})
        except ValidationError as exc:
            self.respond(400, {"error": exc.message})

    def do_POST(self):
        path = urlsplit(self.path).path
        routes = {"/api/v1/findings", "/api/v1/incidents", "/api/v1/bia", "/api/v1/treatments"}
        if path not in routes:
            self.respond(404, {"error": "Unknown endpoint"})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 1_048_576:
                raise ValueError("Expected a JSON object of at most 1 MiB")
            record = json.loads(self.rfile.read(size), parse_constant=reject_constant)
            if not isinstance(record, dict):
                raise ValueError("Expected a JSON object")
            if path == "/api/v1/bia":
                profile = self.assets.get(record.get("asset_id"))
                if profile is None:
                    raise ValueError("Unknown asset_id")
                self.respond(200, bia(profile, record.get("observed_data_loss_minutes")))
                return
            if path == "/api/v1/treatments":
                self.store_treatment(record)
                return
            self.store_evidence(path.rsplit("/", 1)[-1], record)
        except ValidationError as exc:
            self.respond(400, {"error": exc.message})
        except (ValueError, TypeError) as exc:
            self.respond(400, {"error": str(exc)})

    def store_evidence(self, kind, record):
        if kind == "findings":
            FINDING.validate(record)
            asset_id = record["target_asset"]
            record_id = record["finding_id"]
            if not record_id.strip():
                raise ValueError("finding_id must be nonempty")
            if record.get("provenance", "verified") not in COMMON["definitions"]["provenance"]["enum"]:
                raise ValueError("Invalid finding provenance")
        else:
            record = normalize_incident(record)
            INCIDENT.validate(record)
            asset_id = record["asset_id"]
            record_id = record["incident_id"]
            for key in ("mttd_sec", "mttc_sec", "mttr_sec"):
                if record.get(key) is not None and not nonnegative_number(record[key]):
                    raise ValueError(f"{key} must be finite and nonnegative")
            incident_metrics(record)
        run_id = record["exercise_run_id"]
        RUN.validate(run_id)
        if asset_id not in self.assets:
            raise ValueError(f"Unknown asset {asset_id}")

        # Keep traceability fields, including every chain step, and discard
        # executable artifacts (verified_poc) from Red.
        if kind == "findings":
            chain = record.get("chain")
            record = {
                key: record[key] for key in (
                    "finding_id", "exercise_run_id", "target_asset", "title", "exploit_status",
                    "cwe_id", "stride_category", "mitre_technique_id", "cvss_vector", "provenance",
                    "created_at",
                ) if key in record
            }
            if chain:
                orders = [step["order"] for step in chain]
                if len(set(orders)) != len(orders):
                    raise ValueError("Chain step order values must be unique")
                record["chain"] = [
                    {key: step[key] for key in (
                        "order", "target", "technique", "description", "evidence", "t_start", "t_end",
                    ) if key in step}
                    for step in sorted(chain, key=lambda step: step["order"])
                ]
        payload = json.dumps(record, sort_keys=True, allow_nan=False)
        with closing(sqlite3.connect(self.database)) as db, db:
            inserted = db.execute(
                "INSERT OR IGNORE INTO evidence VALUES (?, ?, ?, ?, ?)",
                (kind, run_id, record_id, asset_id, payload),
            ).rowcount
            if not inserted:
                saved, = db.execute(
                    "SELECT payload FROM evidence WHERE kind = ? AND run_id = ? AND record_id = ?",
                    (kind, run_id, record_id),
                ).fetchone()
        if not inserted and saved != payload:
            self.respond(409, {"error": "Record ID already exists with different evidence"})
        else:
            self.respond(201 if inserted else 200, {"record_id": record_id, "exercise_run_id": run_id})

    def store_treatment(self, record):
        TREATMENT.validate(record)
        RUN.validate(record["exercise_run_id"])
        if record["asset_id"] not in self.assets:
            raise ValueError(f"Unknown asset {record['asset_id']}")
        status = record["status"]
        if record.get("decision") in {"accept", "transfer"} and record["action"] != "none":
            raise ValueError("accept and transfer decisions must use action none")
        if status == "approved" and record["provenance"] != "human_approved":
            raise ValueError("Only a human_approved record can approve a treatment")
        if status == "applied" and not (record.get("applied_at") and record.get("verification")):
            raise ValueError("An applied treatment needs applied_at and verification")

        treatment_id = record["treatment_id"]
        payload = json.dumps(record, sort_keys=True, allow_nan=False)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            history = db.execute(
                "SELECT status, payload FROM treatments WHERE treatment_id = ? ORDER BY seq",
                (treatment_id,),
            ).fetchall()
            for saved_status, saved_payload in history:
                if saved_status == status:
                    if saved_payload != payload:
                        self.respond(409, {"error": f"Treatment already {status} with different content"})
                    else:
                        self.respond(200, {"treatment_id": treatment_id, "status": status})
                    return
            if history:
                first = json.loads(history[0][1])
                changed = [key for key in TREATMENT_FIXED if first.get(key) != record.get(key)]
                if changed:
                    raise ValueError(f"Treatment fields cannot change: {', '.join(changed)}")
            current = history[-1][0] if history else None
            if status not in TRANSITIONS[current]:
                self.respond(409, {"error": f"Cannot move treatment from {current} to {status}"})
                return
            db.execute(
                "INSERT INTO treatments (treatment_id, status, run_id, asset_id, payload) VALUES (?, ?, ?, ?, ?)",
                (treatment_id, status, record["exercise_run_id"], record["asset_id"], payload),
            )
        self.respond(201, {"treatment_id": treatment_id, "status": status})

    def list_treatments(self, run_id, asset_id):
        query = "SELECT treatment_id, payload FROM treatments WHERE run_id = ?"
        args = [run_id]
        if asset_id is not None:
            query += " AND asset_id = ?"
            args.append(asset_id)
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute(query + " ORDER BY treatment_id, seq", args).fetchall()
        treatments = {}
        for treatment_id, payload in rows:
            treatments.setdefault(treatment_id, []).append(json.loads(payload))
        return [
            {"treatment_id": key, "current": history[-1], "history": history}
            for key, history in treatments.items()
        ]


def load_assets(path):
    assets = {}
    for profile in json.loads(path.read_text()):
        ASSET.validate(profile)
        for key in ("rto_minutes", "wrt_minutes", "mtd_minutes", "rpo_minutes"):
            if not nonnegative_number(profile.get(key)):
                raise ValueError(f"{key} must be a finite nonnegative number")
        asset_id = profile["asset_id"]
        if asset_id in assets:
            raise ValueError(f"Duplicate asset_id {asset_id}")
        assets[asset_id] = profile
    return assets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=Path, default=Path(__file__).parent / "examples/assets.json")
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    assets = load_assets(args.assets)
    init_db(args.db)
    handler = partial(Handler, assets=assets, database=args.db)
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler) as server:
        print(f"GRC listening on 127.0.0.1:{server.server_port}", flush=True)
        server.serve_forever()


def init_db(path):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                kind TEXT, run_id TEXT, record_id TEXT, asset_id TEXT, payload TEXT,
                PRIMARY KEY (kind, run_id, record_id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS treatments (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                treatment_id TEXT NOT NULL, status TEXT NOT NULL,
                run_id TEXT NOT NULL, asset_id TEXT NOT NULL, payload TEXT NOT NULL,
                recorded_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                UNIQUE (treatment_id, status)
            )
        """)


if __name__ == "__main__":
    main()
