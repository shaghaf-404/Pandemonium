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


def reject_constant(value):
    raise ValueError(f"Invalid JSON number {value}")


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
            self.respond(404, {"error": "Unknown endpoint"})
        except KeyError:
            self.respond(404, {"error": "Unknown asset"})
        except ValidationError as exc:
            self.respond(400, {"error": exc.message})

    def do_POST(self):
        path = urlsplit(self.path).path
        routes = {"/api/v1/findings", "/api/v1/incidents", "/api/v1/bia"}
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

        # Keep traceability fields and discard executable artifacts from Red.
        if kind == "findings":
            record = {
                key: record[key] for key in (
                    "finding_id", "exercise_run_id", "target_asset", "title", "exploit_status",
                    "cwe_id", "stride_category", "mitre_technique_id", "cvss_vector", "provenance",
                ) if key in record
            }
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
    with closing(sqlite3.connect(args.db)) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                kind TEXT, run_id TEXT, record_id TEXT, asset_id TEXT, payload TEXT,
                PRIMARY KEY (kind, run_id, record_id)
            )
        """)
    handler = partial(Handler, assets=assets, database=args.db)
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler) as server:
        print(f"GRC listening on 127.0.0.1:{server.server_port}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
