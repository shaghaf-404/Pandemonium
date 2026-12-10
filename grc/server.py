"""Local GRC API for exchanging defensive exercise records."""

import argparse
import hashlib
import hmac
import json
import re
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from jsonschema import Draft7Validator, ValidationError
from referencing import Registry, Resource

import llm
from compliance import assess_compliance, extract_document, objects, text_field
from governance import after_action, bia, incident_metrics, nonnegative_number, recovery_options, risk_report
from optimizer import select_treatments
from policies import assess_ai_systems, generate_policy
from resilience import continuity_review, dependency_review
from standards_engine import RELATIONSHIPS, Corpus, gap_analysis, map_document

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "contracts" / "schemas"
DASHBOARD = Path(__file__).resolve().parent / "dashboard.html"
# Decisions that change who carries the risk need a named, authenticated reviewer.
REVIEWED_DECISIONS = {"accept", "transfer", "avoid"}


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
TREATMENT_FIXED = ("exercise_run_id", "asset_id", "decision", "action", "parameters", "risk_id", "policy_exception")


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


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def narrate(review):
    """Optional plain-language AAR summary from the LLM. Never replaces the evidence."""
    if not llm.configured():
        return None
    try:
        reply = llm.complete_json(
            "Summarize this after-action review for executives in at most 120 words. Use only facts in the JSON. "
            'Reply as JSON: {"summary": str}.', json.dumps(review))
    except llm.LLMError:
        return None
    summary = reply.get("summary")
    return summary.strip()[:1500] if isinstance(summary, str) and summary.strip() else None


class Handler(BaseHTTPRequestHandler):
    def __init__(self, *args, assets, database, reviewers=None, corpus=None, lock=None, **kwargs):
        self.assets = assets
        self.database = database
        self.reviewers = reviewers or {}
        self.corpus = corpus if corpus is not None else shared_corpus()
        self.lock = lock or ASSET_LOCK
        super().__init__(*args, **kwargs)

    def reviewer(self, required):
        """Return the authenticated reviewer, or None when not required and none configured."""
        if not required:
            return None
        authorization = self.headers.get("Authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise PermissionError("Approval requires an authorized reviewer")
        digest = hashlib.sha256(token.encode()).hexdigest()
        name = next((name for name, saved in self.reviewers.items() if hmac.compare_digest(digest, saved)), None)
        if name is None:
            raise PermissionError("Approval requires an authorized reviewer")
        return name

    def evidence(self, run_id, asset_id):
        with closing(sqlite3.connect(self.database)) as db:
            records = db.execute(
                """SELECT kind, payload FROM evidence
                   WHERE run_id = ? AND asset_id = ? ORDER BY kind, record_id""",
                (run_id, asset_id),
            ).fetchall()
        findings = [json.loads(payload) for kind, payload in records if kind == "findings"]
        incidents = [json.loads(payload) for kind, payload in records if kind == "incidents"]
        return findings, incidents

    def report(self, asset_id, run_id, method="product", options=None):
        profile = self.assets[asset_id]
        findings, incidents = self.evidence(run_id, asset_id)
        return {
            "exercise_run_id": run_id,
            "asset_id": asset_id,
            "profile_version": profile.get("profile_version", 1),
            **risk_report(profile, findings, incidents, method, options, self.corpus),
        }

    def snapshot(self, asset_id, run_id, trigger):
        report = self.report(asset_id, run_id)
        inherent = max((f["inherent_score"] for f in report["findings"]), default=report["baseline_score"])
        residual = max((f["residual_score"] for f in report["findings"]), default=report["baseline_score"])
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute(
                "INSERT INTO risk_history (asset_id, run_id, trigger, inherent, residual, recorded_at) VALUES (?, ?, ?, ?, ?, ?)",
                (asset_id, run_id, trigger, inherent, residual, now()),
            )

    def risk_register(self):
        with closing(sqlite3.connect(self.database)) as db:
            pairs = db.execute("SELECT DISTINCT asset_id, run_id FROM evidence ORDER BY asset_id, run_id").fetchall()
        treatments = {}
        for run in sorted({run for _, run in pairs}):
            for item in self.list_treatments(run, None):
                treatments.setdefault((item["current"]["asset_id"], run), []).append(item)
        rows = []
        for asset_id, run_id in pairs:
            if asset_id not in self.assets:
                continue
            report = self.report(asset_id, run_id)
            for finding in report["findings"]:
                linked = [t for t in treatments.get((asset_id, run_id), [])
                          if t["current"].get("risk_id") in (finding["risk_id"], finding["finding_id"], None)]
                status = "open"
                for t in linked:
                    current = t["current"]
                    if current["status"] == "applied":
                        status = "treated"
                    elif current["status"] == "approved" and current.get("decision") in REVIEWED_DECISIONS:
                        status = {"accept": "accepted", "transfer": "transferred", "avoid": "avoided"}[current["decision"]]
                if finding["verified_containment"] and status == "open":
                    status = "contained"
                rows.append({
                    "risk_id": finding["risk_id"], "asset_id": asset_id, "exercise_run_id": run_id,
                    "owner": self.assets[asset_id].get("owner"),
                    "criticality_tier": self.assets[asset_id]["criticality_tier"],
                    "finding_id": finding["finding_id"], "likelihood_basis": finding["likelihood_basis"],
                    "inherent_score": finding["inherent_score"], "residual_score": finding["residual_score"],
                    "level": finding["residual"]["level"], "status": status,
                    "compliance_drift": [c["control_id"] for c in finding["compliance_drift"]["controls"]],
                    "notification_review": bool(finding["compliance_drift"]["notification_review"]),
                    "treatments": [{"treatment_id": t["treatment_id"], "status": t["current"]["status"],
                                    "decision": t["current"].get("decision")} for t in linked],
                })
        rows.sort(key=lambda row: (-row["residual_score"], row["risk_id"]))
        return {"risks": rows, "count": len(rows), "generated_at": now()}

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
            if request.path in ("/", "/dashboard"):
                payload = DASHBOARD.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
                self.end_headers()
                self.wfile.write(payload)
                return
            if request.path == "/api/v1/engine":
                self.respond(200, {"llm": llm.describe(), "frameworks": list(self.corpus.frameworks),
                                   "risk_methods": ["product", "qualitative", "iso27005", "octave_allegro"]})
                return
            if request.path == "/api/v1/frameworks":
                self.respond(200, list(self.corpus.frameworks.values()))
                return
            if request.path == "/api/v1/frameworks/controls":
                framework = params.get("framework", [""])[0]
                if framework not in self.corpus.frameworks:
                    raise KeyError(framework)
                self.respond(200, [c for c in self.corpus.controls.values() if c["framework_id"] == framework])
                return
            if request.path == "/api/v1/crosswalk":
                control = params.get("control_id", [None])[0]
                framework = params.get("framework", [None])[0]
                links = [
                    link for link in self.corpus.links
                    if (control is None or control in (link["source"], link["target"]))
                    and (framework is None or framework in (link["source"].split(":")[0], link["target"].split(":")[0]))
                ]
                self.respond(200, links)
                return
            if request.path == "/api/v1/risk-register":
                self.respond(200, self.risk_register())
                return
            if request.path == "/api/v1/risk-history":
                query = "SELECT asset_id, run_id, trigger, inherent, residual, recorded_at FROM risk_history"
                args = []
                if params.get("asset_id"):
                    query += " WHERE asset_id = ?"
                    args.append(params["asset_id"][0])
                with closing(sqlite3.connect(self.database)) as db:
                    rows = db.execute(query + " ORDER BY seq", args).fetchall()
                keys = ("asset_id", "exercise_run_id", "trigger", "inherent", "residual", "recorded_at")
                self.respond(200, [dict(zip(keys, row)) for row in rows])
                return
            if request.path == "/api/v1/compliance/reports":
                report_id = params.get("report_id", [None])[0]
                with closing(sqlite3.connect(self.database)) as db:
                    if report_id is None:
                        rows = db.execute("SELECT report_id, source, created_at, summary FROM compliance_reports ORDER BY created_at").fetchall()
                        self.respond(200, [{"report_id": r[0], "source": r[1], "created_at": r[2], "summary": json.loads(r[3])} for r in rows])
                        return
                    row = db.execute("SELECT payload FROM compliance_reports WHERE report_id = ?", (report_id,)).fetchone()
                    reviews = db.execute(
                        "SELECT clause_id, control_id, decision, relationship, rationale, reviewer, recorded_at FROM mapping_reviews WHERE report_id = ? ORDER BY seq",
                        (report_id,)).fetchall()
                if row is None:
                    raise KeyError(report_id)
                keys = ("clause_id", "control_id", "decision", "relationship", "rationale", "reviewed_by", "recorded_at")
                self.respond(200, {**json.loads(row[0]), "reviews": [dict(zip(keys, r)) for r in reviews]})
                return
            if request.path == "/api/v1/assets/profile":
                asset_id = params.get("asset_id", [None])[0]
                if asset_id is None:
                    self.respond(200, list(self.assets.values()))
                else:
                    self.respond(200, self.assets[asset_id])
                return
            if request.path in {"/api/v1/risk", "/api/v1/after-action"}:
                asset_id = params.get("asset_id", [""])[0]
                self.assets[asset_id]
                run_id = params.get("exercise_run_id", [""])[0]
                RUN.validate(run_id)
                options = {}
                if "acceptance_threshold" in params:
                    options["acceptance_threshold"] = int(params["acceptance_threshold"][0])
                report = self.report(asset_id, run_id, params.get("method", ["product"])[0], options)
                if request.path.endswith("/after-action"):
                    targets = {key: float(params[key][0]) for key in ("mttd_sec", "mttc_sec", "mttr_sec") if key in params}
                    report = after_action(report, targets, narrate if params.get("narrate") == ["1"] else None)
                self.respond(200, report)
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
        except ValueError as exc:
            self.respond(400, {"error": str(exc)})

    def do_POST(self):
        path = urlsplit(self.path).path
        calculations = {
            "/api/v1/treatments/optimize": lambda data: select_treatments(data.get("options"), data.get("budget")),
            "/api/v1/compliance/extract": extract_document,
            "/api/v1/compliance/assess": assess_compliance,
            "/api/v1/threat-model": dependency_review,
            "/api/v1/compliance/gaps": lambda data: gap_analysis(
                self.corpus, objects(data.get("org_controls"), "org_controls"), data.get("frameworks")),
            "/api/v1/policies/generate": lambda data: generate_policy(self.corpus, data),
            "/api/v1/ai-systems/assess": lambda data: assess_ai_systems(data, self.assets),
        }
        asset_calculations = {
            "/api/v1/bia": lambda profile, data: bia(profile, data.get("observed_data_loss_minutes")),
            "/api/v1/recovery": lambda profile, data: recovery_options(profile, data.get("options"), data.get("budget")),
            "/api/v1/continuity": continuity_review,
        }
        stored = {"/api/v1/findings", "/api/v1/incidents", "/api/v1/treatments", "/api/v1/compliance/map",
                  "/api/v1/compliance/reviews", "/api/v1/assets/profile"}
        routes = stored | calculations.keys() | asset_calculations.keys()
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
            if path in calculations:
                self.respond(200, calculations[path](record))
                return
            if path in asset_calculations:
                profile = self.assets.get(record.get("asset_id"))
                if profile is None:
                    raise ValueError("Unknown asset_id")
                self.respond(200, asset_calculations[path](profile, record))
                return
            if path == "/api/v1/treatments":
                self.store_treatment(record)
                return
            if path == "/api/v1/compliance/map":
                self.map_compliance(record)
                return
            if path == "/api/v1/compliance/reviews":
                self.store_review(record)
                return
            if path == "/api/v1/assets/profile":
                self.update_asset(record)
                return
            self.store_evidence(path.rsplit("/", 1)[-1], record)
        except ValidationError as exc:
            self.respond(400, {"error": exc.message})
        except PermissionError as exc:
            self.respond(403, {"error": str(exc)})
        except (ValueError, TypeError, OverflowError) as exc:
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
            return
        if inserted:
            self.snapshot(asset_id, run_id, f"{kind[:-1]} {record_id}")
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
        if type(record.get("policy_exception", False)) is not bool:
            raise ValueError("policy_exception must be a boolean")
        if status == "approved" and (
            self.reviewers or record.get("decision") in REVIEWED_DECISIONS or record.get("policy_exception")
        ):
            record = {**record, "approved_by": self.reviewer(True)}
            record["approval_reason"] = text_field(record.get("approval_reason"), "approval_reason")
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
        self.snapshot(record["asset_id"], record["exercise_run_id"], f"treatment {treatment_id} {status}")
        self.respond(201, {"treatment_id": treatment_id, "status": status})

    def map_compliance(self, record):
        source = text_field(record.get("source"), "source")
        if "clauses" in record:
            clauses = objects(record["clauses"], "clauses")
            for clause in clauses:
                text_field(clause.get("clause_id"), "clause_id")
                text_field(clause.get("text"), "text")
        else:
            clauses = extract_document({key: record[key] for key in ("source", "text", "pdf_base64") if key in record})["clauses"]
        frameworks = record.get("frameworks")
        if frameworks is not None and not isinstance(frameworks, list):
            raise ValueError("frameworks must be a list of framework IDs")
        result = map_document(self.corpus, clauses, source, frameworks, record.get("top_k", 5))
        digest = hashlib.sha256(json.dumps([source, clauses, result["frameworks"]], sort_keys=True).encode()).hexdigest()
        report_id = "map-" + digest[:12]
        result = {"report_id": report_id, **result}
        with closing(sqlite3.connect(self.database)) as db, db:
            inserted = db.execute(
                "INSERT OR IGNORE INTO compliance_reports VALUES (?, ?, ?, ?, ?)",
                (report_id, source, now(), json.dumps(result["summary"]), json.dumps(result)),
            ).rowcount
            if not inserted:
                result = json.loads(db.execute(
                    "SELECT payload FROM compliance_reports WHERE report_id = ?", (report_id,)).fetchone()[0])
        self.respond(201 if inserted else 200, result)

    def store_review(self, record):
        """A human decision on a proposed mapping, or a new reviewed crosswalk link."""
        decision = record.get("decision")
        if decision not in ("accept", "reject", "modify"):
            raise ValueError("decision must be accept, reject or modify")
        if record.get("provenance") != "human_approved":
            raise ValueError("A mapping review must carry provenance human_approved")
        reviewer = self.reviewer(bool(self.reviewers)) or text_field(record.get("reviewer"), "reviewer")
        rationale = text_field(record.get("rationale"), "rationale")
        relationship = record.get("relationship")
        if decision != "reject" and relationship not in RELATIONSHIPS:
            raise ValueError("relationship must be equivalent, overlapping, partial or framework_specific")
        if "report_id" in record:
            report_id = text_field(record["report_id"], "report_id")
            clause_id = text_field(record.get("clause_id"), "clause_id")
            control_id = text_field(record.get("control_id"), "control_id")
            if control_id not in self.corpus.controls:
                raise ValueError("Unknown control_id")
            with closing(sqlite3.connect(self.database)) as db, db:
                row = db.execute("SELECT payload FROM compliance_reports WHERE report_id = ?", (report_id,)).fetchone()
                if row is None:
                    raise ValueError("Unknown report_id")
                clause_ids = {item["clause"]["clause_id"] for item in json.loads(row[0])["requirements"]}
                if clause_id not in clause_ids:
                    raise ValueError("Unknown clause_id for this report")
                db.execute(
                    "INSERT INTO mapping_reviews (report_id, clause_id, control_id, decision, relationship, rationale, reviewer, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (report_id, clause_id, control_id, decision, relationship, rationale, reviewer, now()),
                )
            self.respond(201, {"report_id": report_id, "clause_id": clause_id, "control_id": control_id,
                               "decision": decision, "reviewed_by": reviewer})
            return
        source = text_field(record.get("source_control"), "source_control")
        target = text_field(record.get("target_control"), "target_control")
        if decision == "reject":
            self.corpus.links = [l for l in self.corpus.links if {l["source"], l["target"]} != {source, target}]
            link = {"source": source, "target": target, "removed": True}
        else:
            link = self.corpus.add_link(source, target, relationship, rationale, "human_approved", reviewer)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute(
                "INSERT INTO crosswalk_reviews (source, target, decision, relationship, rationale, reviewer, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (source, target, decision, relationship, rationale, reviewer, now()),
            )
        self.respond(201, link)

    def update_asset(self, record):
        """Publish a new version of an asset profile so Red and Blue see changed criticality."""
        record = {key: value for key, value in record.items() if key not in ("profile_version", "updated_at", "updated_by")}
        ASSET.validate(record)
        for key in ("rto_minutes", "wrt_minutes", "mtd_minutes", "rpo_minutes"):
            if not nonnegative_number(record.get(key)):
                raise ValueError(f"{key} must be a finite nonnegative number")
        reviewer = self.reviewer(bool(self.reviewers))
        with self.lock:
            current = self.assets.get(record["asset_id"])
            version = (current or {}).get("profile_version", 1 if current else 0) + 1
            profile = {**record, "profile_version": version, "updated_at": now()}
            if reviewer:
                profile["updated_by"] = reviewer
            with closing(sqlite3.connect(self.database)) as db, db:
                db.execute("INSERT INTO asset_versions VALUES (?, ?, ?)",
                           (record["asset_id"], version, json.dumps(profile)))
            self.assets[record["asset_id"]] = profile
        self.respond(201 if current is None else 200, profile)

    def list_treatments(self, run_id, asset_id):
        query = "SELECT treatment_id, payload, recorded_at FROM treatments WHERE run_id = ?"
        args = [run_id]
        if asset_id is not None:
            query += " AND asset_id = ?"
            args.append(asset_id)
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute(query + " ORDER BY treatment_id, seq", args).fetchall()
        treatments = {}
        for treatment_id, payload, recorded_at in rows:
            treatments.setdefault(treatment_id, []).append({**json.loads(payload), "recorded_at": recorded_at})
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
    parser.add_argument("--host", default="127.0.0.1", help="Bind address. Keep loopback outside a container.")
    parser.add_argument("--reviewers", type=Path, help="JSON object mapping risk owner IDs to SHA-256 token digests")
    args = parser.parse_args()
    reviewers = json.loads(args.reviewers.read_text()) if args.reviewers else {}
    if not isinstance(reviewers, dict) or any(
        not name.strip() or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
        for name, digest in reviewers.items()
    ) or len(set(reviewers.values())) != len(reviewers):
        parser.error("Reviewers must have unique SHA-256 token digests and nonempty IDs")
    assets = load_assets(args.assets)
    init_db(args.db)
    corpus = Corpus()
    restore_state(args.db, assets, corpus)
    handler = partial(Handler, assets=assets, database=args.db, reviewers=reviewers, corpus=corpus)
    with ThreadingHTTPServer((args.host, args.port), handler) as server:
        print(f"GRC listening on {args.host}:{server.server_port} ({llm.describe()['mode']} mapping)", flush=True)
        server.serve_forever()


ASSET_LOCK = threading.Lock()
_CORPUS = []


def shared_corpus():
    if not _CORPUS:
        _CORPUS.append(Corpus())
    return _CORPUS[0]


def restore_state(path, assets, corpus):
    """Apply stored asset versions and reviewed crosswalk decisions after a restart."""
    with closing(sqlite3.connect(path)) as db:
        for asset_id, payload in db.execute(
            "SELECT asset_id, payload FROM asset_versions a WHERE version = (SELECT MAX(version) FROM asset_versions b WHERE b.asset_id = a.asset_id)"
        ):
            assets[asset_id] = json.loads(payload)
        for source, target, decision, relationship, rationale, reviewer in db.execute(
            "SELECT source, target, decision, relationship, rationale, reviewer FROM crosswalk_reviews ORDER BY seq"
        ):
            if decision == "reject":
                corpus.links = [l for l in corpus.links if {l["source"], l["target"]} != {source, target}]
            else:
                corpus.add_link(source, target, relationship, rationale, "human_approved", reviewer)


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
        db.execute("""
            CREATE TABLE IF NOT EXISTS risk_history (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, asset_id TEXT, run_id TEXT, trigger TEXT,
                inherent INTEGER, residual INTEGER, recorded_at TEXT
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS compliance_reports (
                report_id TEXT PRIMARY KEY, source TEXT, created_at TEXT, summary TEXT, payload TEXT
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS mapping_reviews (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, report_id TEXT, clause_id TEXT, control_id TEXT,
                decision TEXT, relationship TEXT, rationale TEXT, reviewer TEXT, recorded_at TEXT
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS crosswalk_reviews (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, target TEXT, decision TEXT,
                relationship TEXT, rationale TEXT, reviewer TEXT, recorded_at TEXT
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS asset_versions (
                asset_id TEXT, version INTEGER, payload TEXT, PRIMARY KEY (asset_id, version)
            )
        """)


if __name__ == "__main__":
    main()
