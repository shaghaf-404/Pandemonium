"""Local GRC API for exchanging defensive exercise records."""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from jsonschema import Draft7Validator, ValidationError
from referencing import Registry, Resource

from common import load_env, now, objects, text_field

if __name__ == "__main__":
    load_env()  # before the modules below read their limits from the environment

import llm
from auth import Directory, Unauthenticated, services_from_env
import recovery
import assets as asset_rules
import audit_chain
import diagnostics
import finops
import openapi
import quality
import sla
import timeline as timeline_view
import xai
from recovery import RecoveryValidationError, validate_plan
from finops import UsageMeter
from governance import IMPACTS, after_action, bia, describe_methods, incident_metrics, nonnegative_number, recovery_options, risk_report
from optimizer import select_treatments
from policies import assess_ai_systems, generate_policy
from resilience import NOTIFICATION_PRESETS, add_working_days, continuity_review, dependency_review, utc_timestamp
import rag
from ingest import IngestError, ingest, require_english
from storage import claim_inventory, init_db, load_assets, restore_state, seed
from obligations import RULES_VERSION
from standards_engine import RELATIONSHIPS, Corpus, gap_analysis, map_document

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "contracts" / "schemas"
DASHBOARD = Path(__file__).resolve().parent / "dashboard.html"
# Decisions that change who carries the risk need a named, authenticated reviewer.
REVIEWED_DECISIONS = {"accept", "transfer", "avoid"}
# SRS M01-01: tier 1 is the most critical. The string tier stays the contract field.
CRITICALITY_LEVEL = {"critical": 1, "high": 2, "medium": 3, "low": 4}
# Request size limits (configurable): ordinary JSON bodies and base64 regulatory PDF uploads.
BODY_LIMIT = int(float(os.environ.get("GRC_MAX_BODY_MB", "1")) * 1_048_576)
MAX_CLAUSE_CHARS = 4000     # one clause sent as text; uploaded documents are cut into shorter pieces by ingest.py
UPLOAD_LIMIT = int(float(os.environ.get("GRC_MAX_UPLOAD_MB", "40")) * 1_048_576)


def sarif_findings(log):
    """Convert a SARIF 2.1.0 log from Red into finding records (one per result)."""
    if log.get("version") != "2.1.0" or not isinstance(log.get("runs"), list) or not log["runs"]:
        raise ValueError("Expected a SARIF 2.1.0 log with at least one run")
    findings = []
    for run in log["runs"]:
        if not isinstance(run, dict) or not isinstance(run.get("results"), list):
            raise ValueError("Each SARIF run needs a results list")
        run_id = (run.get("automationDetails") or {}).get("id")
        for result in run["results"]:
            if not isinstance(result, dict) or not isinstance(result.get("properties"), dict):
                raise ValueError("Each SARIF result needs a properties object with the finding fields")
            props = result["properties"]
            location = ((result.get("locations") or [{}])[0].get("physicalLocation") or {}).get("artifactLocation") or {}
            rule = result.get("ruleId")
            finding = {
                "finding_id": props.get("finding_id"),
                "exercise_run_id": props.get("exercise_run_id") or run_id,
                "target_asset": props.get("target_asset") or location.get("uri"),
                "title": (result.get("message") or {}).get("text"),
                "exploit_status": props.get("exploit_status"),
            }
            for key in ("cwe_id", "stride_category", "cvss_vector", "provenance", "created_at", "chain", "mitre_technique_id"):
                if props.get(key) not in (None, "", []):
                    finding[key] = props[key]
            if "mitre_technique_id" not in finding and isinstance(rule, str) and re.fullmatch(r"T\d{4}(\.\d{3})?", rule):
                finding["mitre_technique_id"] = rule
            findings.append({key: value for key, value in finding.items() if value is not None})
    return findings


def treatment_state(record):
    """SRS M11-03 workflow state, derived from the stored status."""
    status = record["status"]
    reviewed = record.get("decision") in REVIEWED_DECISIONS or record.get("policy_exception")
    if status == "proposed":
        return "PENDING_CISO_APPROVAL" if reviewed else "PROPOSED"
    return status.upper()


def publish(profile):
    """Asset profile as Red and Blue read it, with the numeric tier the SRS names."""
    return {"profile_version": 1, **profile, "criticality_level": CRITICALITY_LEVEL[profile["criticality_tier"]]}


def validator(path, registry):
    return Draft7Validator(json.loads(path.read_text(encoding="utf-8")), registry=registry)


COMMON = json.loads((SCHEMAS / "common.schema.json").read_text(encoding="utf-8"))
REGISTRY = Registry().with_resource(COMMON["$id"], Resource.from_contents(COMMON))
RUN = Draft7Validator(COMMON["definitions"]["exercise_run_id"])
FINDING = validator(ROOT / "red/schemas/finding.schema.json", REGISTRY)
INCIDENT = validator(SCHEMAS / "incident.schema.json", REGISTRY)
TREATMENT = validator(SCHEMAS / "treatment.schema.json", REGISTRY)

# Allowed status changes for a treatment. Each status is stored once, so the
# table doubles as the audit trail of who moved it and when.
TRANSITIONS = {
    None: {"proposed"},
    "proposed": {"approved", "rejected"},
    "rejected": set(),
    "approved": {"applied", "failed"},
    "applied": {"rolled_back"},
    "failed": set(),
    "rolled_back": set(),
}
# Fields only the server sets. A client copy is dropped, so approvals cannot be forged.
SERVER_FIELDS = ("reported_by", "approved_by", "approved_at", "approval_signature", "approver_roles", "requested_by",
                 "requested_by_authenticated", "rejected_by", "rejected_at", "rejection_signature")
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


def downtime_sentence(incidents):
    """Downtime in words: a small model confuses the measured minutes with the limit when it sees bare numbers."""
    return " ".join(f"In {d['incident_id']} the service was down for {d['observed_minutes']:g} minutes; the maximum tolerable downtime "
                    f"is {d['mtd_minutes']:g} minutes." for d in incidents) or "Service downtime was not measured."


def summary_problem(text, facts, incidents):
    """Why an AI summary contradicts the records, or None: an unknown figure, or the wrong downtime."""
    invented = rag.numbers(text) - rag.numbers(json.dumps(facts))
    if invented:
        return f"the summary states a figure that is not in the records: {', '.join(sorted(invented))}"
    stated = re.findall(r"down for (\d+(?:\.\d+)?) min|(\d+(?:\.\d+)?)[ -]minutes? (?:of |observed |service |total )*downtime|"
                        r"(?<!tolerable )downtime (?:was|of|lasted|totall?ed) (\d+(?:\.\d+)?) min", text, re.I)
    if any(float("".join(groups)) not in [d["observed_minutes"] for d in incidents] for groups in stated):
        return "the summary states a downtime that differs from the records"
    return None


def narrate(review):
    """Optional plain-language AAR summary from the LLM. Never replaces the evidence."""
    if not llm.configured():
        return {"status": "not_configured"}
    # Only what an executive summary needs: a shorter prompt is answered much sooner on a small local model.
    facts = {**{key: review[key] for key in ("exercise_run_id", "asset_id", "summary", "containment_outcome",
                                             "lessons_learned")},
             "downtime": downtime_sentence(review["observed_downtime"]),
             "response_times": review["sla_comparison"],
             "supplier_sla": review["supplier_sla_comparison"]["comparisons"],
             "corrective_actions": [c["action"] for c in review["corrective_actions"][:5]],
             "policies_to_review": [p["policy"] for p in review["policy_update_proposals"]]}
    refs = {"exercise_run_id": review.get("exercise_run_id"),
            "incident": ",".join(i["incident_id"] for i in review.get("incidents", [])) or None}
    try:
        reply = llm.complete_json(
            "Summarize this after-action review for executives in at most 120 words. Use only facts in the JSON. "
            "MTD means maximum tolerable downtime, MTTD mean time to detect, MTTC to contain, MTTR to recover. "
            'Reply as JSON: {"summary": str}.', json.dumps(facts), operation="after_action_summary", refs=refs, max_tokens=320)
    except llm.LLMError as exc:
        return {"status": f"unavailable: {exc}"}
    summary = reply.get("summary")
    empty = not isinstance(summary, str) or not summary.strip()
    problem = None if empty else summary_problem(summary, facts, review["observed_downtime"])
    llm.record_outcome("after_action_summary", "abstained" if empty else "rejected" if problem else "supported", problem,
                       refs=refs, reused=bool(reply.run and reply.run["cached"]))
    if empty:
        return {"status": "the model returned no summary"}
    if problem:
        return {"status": f"rejected: {problem}"}
    return {"status": "ok", "text": summary.strip()[:1500], "provenance": "ai_inferred", "inference": reply.run}


class Handler(BaseHTTPRequestHandler):
    timeout = 30  # seconds a client may stay silent, so a stalled peer cannot hold a connection open

    def __init__(self, *args, assets, database, reviewers=None, users=None, corpus=None, lock=None,
                 quarantine=None, services=None, ingest_auth=None, inventory="demo", **kwargs):
        self.assets = assets
        self.quarantine = quarantine if quarantine is not None else {}
        self.database = database
        self.reviewers = reviewers if reviewers is not None else {}
        self.users = users if users is not None else {}
        self.services = services if services is not None else {}
        self.ingest_auth = ingest_auth
        self.inventory = inventory
        llm.DEFAULT_METER = UsageMeter(database)
        self.corpus = corpus if corpus is not None else shared_corpus()
        self.lock = lock or ASSET_LOCK
        super().__init__(*args, **kwargs)

    def directory(self):
        return Directory(self.users, self.reviewers, self.services, self.ingest_auth)

    def authorize(self, action, asset_id=None):
        """The acting user for an action (None for an anonymous action allowed in open lab mode)."""
        return self.directory().authorize(self.headers.get("Authorization"), action, asset_id)

    def reviewer(self, required):
        """Authenticated identity behind the request, or None when not required."""
        if not required:
            return None
        identity = self.directory().identify(self.headers.get("Authorization"))
        if identity is None:
            raise PermissionError("Approval requires an authorized reviewer")
        return identity[0]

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
                    "impact": IMPACTS[self.assets[asset_id]["criticality_tier"]],
                    "likelihood_inherent": finding["likelihood"]["inherent"],
                    "likelihood_residual": finding["likelihood"]["residual"],
                    "risk_reduction": finding["risk_reduction"],
                    "level": finding["residual"]["level"], "status": status,
                    "compliance_drift": [c["control_id"] for c in finding["compliance_drift"]["controls"]],
                    "notification_review": bool(finding["compliance_drift"]["notification_review"]),
                    "treatments": [{"treatment_id": t["treatment_id"], "status": t["current"]["status"],
                                    "decision": t["current"].get("decision")} for t in linked],
                })
        rows.sort(key=lambda row: (-row["residual_score"], row["risk_id"]))
        return {"risks": rows, "count": len(rows), "generated_at": now()}

    def respond(self, status, value):
        self.last_status, self.last_value = status, value
        target = getattr(self, "audit_target", None)
        if target and status in (200, 201):
            # Append to the audit chain before the client sees success.
            self.audit_target = None
            try:
                self.audit(*target)
            except sqlite3.Error as exc:
                print(f"error: audit log write failed for {target[0]}: {exc}", file=sys.stderr, flush=True)
                if isinstance(value, dict):
                    value = {**value, "audit": "write_failed"}
        payload = json.dumps(value, allow_nan=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="grc-evidence"')
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self.safely(self.handle_get)

    def do_POST(self):
        self.safely(self.handle_post)

    def safely(self, handler):
        """Never leak internals: storage faults answer 503, anything unexpected 500 with a reference."""
        try:
            handler()
        except sqlite3.Error as exc:
            reference = hashlib.sha256(f"{now()}{exc}".encode()).hexdigest()[:12]
            print(f"error [{reference}]: storage failure on {self.command} {self.path}: {exc}", file=sys.stderr, flush=True)
            self.safe_reply(503, {"error": "Storage temporarily unavailable; retry later", "reference": reference})
        except Exception as exc:  # noqa: BLE001 - last-resort guard
            reference = hashlib.sha256(f"{now()}{exc}".encode()).hexdigest()[:12]
            print(f"error [{reference}]: unhandled {type(exc).__name__} on {self.command} {self.path}: {exc}",
                  file=sys.stderr, flush=True)
            self.safe_reply(500, {"error": "Internal error", "reference": reference})

    def safe_reply(self, status, value):
        try:
            self.audit_target = None
            self.respond(status, value)
        except OSError:
            pass  # client already gone

    # Routing ----------------------------------------------------------------
    # Read endpoints: each method takes the query parameters and returns the JSON body.
    GET_ROUTES = {
        "/api/v1/openapi.json": "get_openapi",
        "/api/v1/health": "health",
        "/api/v1/diagnostics": "get_diagnostics",
        "/api/v1/ai/status": "get_ai_status",
        "/api/v1/ai/quality-gates": "get_quality_gates",
        "/api/v1/finops": "get_finops",
        "/api/v1/whoami": "get_whoami",
        "/api/v1/audit-log": "get_audit_log",
        "/api/v1/audit-log/verify": "get_audit_log_verify",
        "/api/v1/assets/profile": "get_assets",
        "/api/v1/frameworks": "get_frameworks",
        "/api/v1/frameworks/controls": "get_controls",
        "/api/v1/crosswalk": "get_crosswalk",
        "/api/v1/documents": "get_documents",
        "/api/v1/compliance/reports": "get_reports",
        "/api/v1/org-controls": "get_org_controls",
        "/api/v1/policies": "get_policies",
        "/api/v1/ai-systems": "get_ai_systems",
        "/api/v1/risk-methods": "get_risk_methods",
        "/api/v1/incidents": "get_incidents",
        "/api/v1/risk-register": "get_risk_register",
        "/api/v1/risk-history": "get_risk_history",
        "/api/v1/risk": "get_risk",
        "/api/v1/after-action": "get_after_action",
        "/api/v1/traceability": "get_traceability",
        "/api/v1/timeline": "get_timeline",
        "/api/v1/treatments": "get_treatments",
        "/api/v1/optimizer-runs": "get_optimizer_runs",
        "/api/v1/recovery-plans": "get_recovery_plans",
        "/api/v1/sla/audits": "get_sla_audits",
        "/api/v1/breach-clocks": "get_breach_clocks",
    }
    # Calculations: nothing authoritative is stored, so they are not audited.
    CALCULATIONS = {
        "/api/v1/treatments/optimize": "optimize",
        "/api/v1/threat-model": "threat_model",
        "/api/v1/compliance/gaps": "compliance_gaps",
        "/api/v1/compliance/ask": "ask",
        "/api/v1/ai-systems/assess": "assess_ai_register",
        "/api/v1/bia": "business_impact",
        "/api/v1/recovery": "compare_recovery",
        "/api/v1/continuity": "continuity",
    }
    # Writes: each method stores a record and answers; a success is added to the audit chain.
    WRITES = {
        "/api/v1/findings": "receive_finding",
        "/api/v1/incidents": "receive_incident",
        "/api/v1/assets/profile": "update_asset",
        "/api/v1/assets/import": "import_assets",
        "/api/v1/treatments": "store_treatment",
        "/api/v1/compliance/map": "map_compliance",
        "/api/v1/compliance/reviews": "store_review",
        "/api/v1/compliance/conflicts/review": "review_conflict",
        "/api/v1/org-controls": "store_org_controls",
        "/api/v1/threat-model/review": "review_threat",
        "/api/v1/policies/generate": "store_policy",
        "/api/v1/policies/approve": "approve_policy",
        "/api/v1/ai-systems": "store_ai_systems",
        "/api/v1/ai-systems/review": "review_ai_system",
        "/api/v1/recovery-plans": "store_recovery_plan",
        "/api/v1/sla/audit": "audit_sla",
        "/api/v1/sla/review": "review_sla",
        "/api/v1/breach-clocks": "update_clock",
    }
    UPLOADS = {"/api/v1/compliance/map", "/api/v1/sla/audit"}  # base64 PDF bodies get the larger limit

    def handle_get(self):
        request = urlsplit(self.path)
        params = {key: values[0] for key, values in parse_qs(request.query, keep_blank_values=True).items()}
        if request.path in ("/", "/dashboard"):
            self.send_dashboard()
            return
        if request.path == "/timeline":
            self.send_timeline(params)
            return
        if request.path == "/finops":
            self.send_finops()
            return
        name = self.GET_ROUTES.get(request.path)
        if name is None:
            self.respond(404, {"error": "Unknown endpoint"})
            return
        try:
            self.respond(200, getattr(self, name)(params))
        except asset_rules.QuarantinedAsset as exc:
            self.respond(409, {"error": str(exc), "violations": exc.violations})
        except KeyError as exc:
            self.respond(404, {"error": f"Unknown {'asset' if 'asset_id' in params else 'record'}: {exc.args[0]}"})
        except PermissionError as exc:
            self.respond(403, {"error": str(exc)})
        except ValidationError as exc:
            self.respond(400, {"error": exc.message})
        except ValueError as exc:
            self.respond(400, {"error": str(exc)})

    def handle_post(self):
        path = urlsplit(self.path).path
        if path not in self.CALCULATIONS and path not in self.WRITES:
            self.respond(404, {"error": "Unknown endpoint"})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            limit = UPLOAD_LIMIT if path in self.UPLOADS else BODY_LIMIT
            if not 0 < size <= limit:
                raise ValueError(f"Expected a JSON object of at most {limit // 1_048_576} MiB")
            body = self.rfile.read(size)
            self.refuse_other_sites()
            if path in self.INGEST:  # decided before the body is parsed or validated
                self.directory().authorize_ingest(self.headers.get("Authorization"), self.INGEST[path])
            record = json.loads(body, parse_constant=reject_constant)
            if not isinstance(record, dict):
                raise ValueError("Expected a JSON object")
            if path in self.CALCULATIONS:
                self.respond(200, getattr(self, self.CALCULATIONS[path])(record))
                return
            self.audit_target = (path, record)
            getattr(self, self.WRITES[path])(record)
        except TimeoutError:
            self.close_connection = True
            self.respond(408, {"error": "The request body did not arrive in time; send it again"})
        except IngestError as exc:
            self.respond(422, {"error": str(exc), "code": exc.code})
        except ValidationError as exc:
            self.respond(422, {"error": exc.message})
        except RecoveryValidationError as exc:
            self.respond(422, exc.body())
        except PermissionError as exc:
            self.deny(path, exc)
        except (ValueError, TypeError, OverflowError) as exc:
            self.respond(422, {"error": str(exc)})
        finally:
            self.audit_target = None

    def refuse_other_sites(self):
        """A page of another web site must not write through a visitor's browser (open mode has no token to stop it).

        Browsers name the page in Origin on every such POST. The dashboard's own origin equals the Host header; a DNS name
        that was pointed at this computer would match as well, so the host must be localhost or an IP address. A request with
        an Authorization header passes: a page on another site cannot add one without a permission that GRC never gives."""
        if self.headers.get("Authorization"):
            return
        origin = self.headers.get("Origin")
        same_site = self.headers.get("Sec-Fetch-Site", "same-origin") in ("same-origin", "none")
        if origin is None and same_site:
            return          # a program such as Red's or Blue's client, or curl
        host = self.headers.get("Host", "")
        try:
            name = urlsplit("//" + host).hostname or ""
            if name != "localhost":
                ipaddress.ip_address(name)
        except ValueError:
            name = None
        if not (name and same_site and origin in (None, f"http://{host}", f"https://{host}")):
            raise PermissionError("Requests from other web sites are refused; open the dashboard by localhost or IP address")

    # Evidence endpoints and the service permission each one needs.
    INGEST = {"/api/v1/findings": "submit_findings", "/api/v1/incidents": "submit_incidents"}

    def deny(self, path, exc):
        """401 or 403. A refused known identity goes to the audit chain; an unknown caller only to the server log,
        so that nobody without a token can grow the chain. Neither ever contains the credential."""
        self.audit_target = None
        missing = path in self.INGEST and isinstance(exc, Unauthenticated)
        status, body = 401 if missing else 403, {"error": str(exc)}
        try:
            known = self.directory().identify(self.headers.get("Authorization"))
        except PermissionError:
            known = None
        if known:
            # Append before the client sees the refusal, as respond() does for a success.
            self.last_status, self.last_value = status, body
            try:
                self.audit(path, {})
            except sqlite3.Error as error:  # a refusal stays a refusal
                print(f"error: audit log write failed for {path}: {error}", file=sys.stderr, flush=True)
        self.respond(status, body)
        if not known:
            print(f"denied: POST {path} from {self.client_address[0]}: {exc}", file=sys.stderr, flush=True)

    def send_dashboard(self):
        self.send_html(DASHBOARD.read_bytes())

    def send_timeline(self, params):
        data = self.timeline(params.get("asset_id") or None, params.get("exercise_run_id") or None)
        self.send_html(timeline_view.render_page(data, filters=params).encode())

    def send_finops(self):
        self.send_html(finops.render_page(UsageMeter(self.database).report()).encode())

    def send_html(self, payload):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(payload)

    # Read endpoints ---------------------------------------------------------

    def rows(self, query, args=()):
        with closing(sqlite3.connect(self.database)) as db:
            return db.execute(query, args).fetchall()

    def known_asset(self, asset_id):
        if asset_id not in self.assets:
            raise ValueError("Unknown asset_id")
        return self.assets[asset_id]

    def get_openapi(self, params):
        return openapi.build()

    def get_diagnostics(self, params):
        return diagnostics.report()

    def get_ai_status(self, params):
        return self.ai_status(params.get("probe") == "1")

    def get_finops(self, params):
        return UsageMeter(self.database).report()

    def get_quality_gates(self, params):
        return quality.status(self.database)

    def get_whoami(self, params):
        return self.directory().describe(self.headers.get("Authorization"))

    def get_audit_log(self, params):
        if self.directory().enforced:
            self.authorize("read_audit")
        return self.audit_log()

    def get_audit_log_verify(self, params):
        if self.directory().enforced:
            self.authorize("read_audit")
        anchor = (params.get("anchor") or "").strip().lower() or None
        if anchor and not re.fullmatch(r"[0-9a-f]{64}", anchor):
            raise ValueError("anchor must be a SHA-256 head hash copied from an earlier check")
        return self.audit_verify(anchor)

    def get_assets(self, params):
        asset_id = params.get("asset_id")
        if asset_id is None:
            return [publish(profile) for profile in list(self.assets.values()) if not asset_rules.violations(profile)]
        if asset_id in self.quarantine:
            raise asset_rules.QuarantinedAsset(asset_id, self.quarantine[asset_id]["violations"])
        return publish(asset_rules.validate(self.assets[asset_id]))

    def get_frameworks(self, params):
        return list(self.corpus.frameworks.values())

    def get_controls(self, params):
        framework = params.get("framework", "")
        self.corpus.frameworks[framework]
        return [c for c in self.corpus.controls.values() if c["framework_id"] == framework]

    def get_crosswalk(self, params):
        control, framework = params.get("control_id"), params.get("framework")
        return [link for link in self.corpus.links
                if (control is None or control in (link["source"], link["target"]))
                and (framework is None or framework in (link["source"].split(":")[0], link["target"].split(":")[0]))]

    def get_documents(self, params):
        keys = ("sha256", "source", "version", "report_id", "status", "pages", "languages", "created_at", "superseded_by")
        rows = self.rows(f"SELECT {', '.join(keys)} FROM documents ORDER BY source, version")
        return [{**dict(zip(keys, row)), "languages": json.loads(row[6] or "[]")} for row in rows]

    def get_reports(self, params):
        report_id = params.get("report_id")
        if report_id is None:
            rows = self.rows("SELECT report_id, source, created_at, summary FROM compliance_reports ORDER BY created_at")
            return [{"report_id": r[0], "source": r[1], "created_at": r[2], "summary": json.loads(r[3])} for r in rows]
        report = self.stored_report(report_id)
        if report is None:
            raise KeyError(report_id)
        keys = ("clause_id", "control_id", "decision", "relationship", "rationale", "reviewer", "recorded_at")
        reviews = self.rows(f"SELECT {', '.join(keys)} FROM mapping_reviews WHERE report_id = ? ORDER BY seq", (report_id,))
        decisions = [json.loads(r[0]) for r in self.rows(
            "SELECT payload FROM conflict_reviews WHERE report_id = ? ORDER BY seq", (report_id,))]
        for conflict in report["conflicts"]:
            history = [d for d in decisions if d["conflict_id"] == conflict["conflict_id"]]
            conflict["review_history"] = history
            conflict["review_status"] = history[-1]["decision"] if history else "pending_human_review"
        names = ["reviewed_by" if key == "reviewer" else key for key in keys]
        return {**report, "reviews": [dict(zip(names, row)) for row in reviews]}

    def get_org_controls(self, params):
        return self.org_controls()

    def get_policies(self, params):
        return self.policies()

    def get_ai_systems(self, params):
        return assess_ai_systems({"systems": self.ai_systems()}, self.assets)

    def get_risk_methods(self, params):
        return describe_methods()

    def get_risk_register(self, params):
        return self.risk_register()

    def get_risk_history(self, params):
        keys = ("asset_id", "exercise_run_id", "trigger", "inherent", "residual", "recorded_at")
        asset_id = params.get("asset_id")
        rows = self.rows("SELECT asset_id, run_id, trigger, inherent, residual, recorded_at FROM risk_history"
                         + (" WHERE asset_id = ?" if asset_id else "") + " ORDER BY seq", (asset_id,) if asset_id else ())
        return [dict(zip(keys, row)) for row in rows]

    def get_risk(self, params):
        asset_id, run_id = params.get("asset_id", ""), params.get("exercise_run_id", "")
        self.assets[asset_id]
        RUN.validate(run_id)
        options = {"acceptance_threshold": int(params["acceptance_threshold"])} if "acceptance_threshold" in params else {}
        return self.report(asset_id, run_id, params.get("method", "product"), options)

    def get_incidents(self, params):
        """Incident details with Blue's explanation, newest detection first."""
        incidents = [json.loads(payload) for (payload,) in self.rows(
            "SELECT payload FROM evidence WHERE kind = 'incidents' AND asset_id = COALESCE(?, asset_id) "
            "AND run_id = COALESCE(?, run_id)", (params.get("asset_id"), params.get("exercise_run_id")))]
        incidents.sort(key=lambda i: datetime.fromisoformat(i["t_detect"].replace("Z", "+00:00")), reverse=True)
        return [{**{k: v for k, v in i.items() if k != "xai_explanation"}, **incident_metrics(i),
                 "explanation": xai.describe(i)} for i in incidents]

    def get_after_action(self, params):
        targets = {key: float(params[key]) for key in ("mttd_sec", "mttc_sec", "mttr_sec") if key in params}
        if not all(nonnegative_number(value) for value in targets.values()):
            raise ValueError("KPI targets must be finite and nonnegative")
        return self.review(self.get_risk(params), targets, narrate if params.get("narrate") == "1" else None)

    def review(self, report, targets=None, narrator=None):
        """After-action review, compared with the supplier SLAs audited for the asset."""
        audits = [a for a in self.get_sla_audits({}) if a["asset_id"] == report["asset_id"]]
        return after_action(report, targets, narrator, self.assets[report["asset_id"]],
                            sla.compare_incidents(audits, report["incidents"]))

    def get_traceability(self, params):
        return self.traceability(params.get("asset_id"), params.get("exercise_run_id"))

    def get_timeline(self, params):
        return self.timeline(params.get("asset_id") or None, params.get("exercise_run_id") or None)

    def get_treatments(self, params):
        run_id = params.get("exercise_run_id", "")
        RUN.validate(run_id)
        return self.list_treatments(run_id, params.get("asset_id"))

    def get_optimizer_runs(self, params):
        return [{"at": at, **json.loads(payload)} for at, payload in
                self.rows("SELECT at, payload FROM optimizer_runs ORDER BY seq DESC LIMIT 20")]

    def get_recovery_plans(self, params):
        return self.recovery_plans(params.get("asset_id"))

    def get_sla_audits(self, params):
        """All stored audits, newest first, each finding with its current review decision."""
        reviews = {}
        for (payload,) in self.rows("SELECT payload FROM sla_reviews ORDER BY seq"):
            entry = json.loads(payload)
            reviews.setdefault(entry["audit_id"], {}).setdefault(entry["finding_id"], []).append(entry)
        audits = [json.loads(r[0]) for r in self.rows("SELECT payload FROM sla_audits ORDER BY created_at DESC, audit_id")]
        for audit in audits:
            for finding in audit["findings"]:
                history = reviews.get(audit["audit_id"], {}).get(finding["finding_id"], [])
                finding["review_history"] = history
                finding["review_status"] = history[-1]["decision"] if history else "pending_human_review"
        return audits

    def get_breach_clocks(self, params):
        return self.breach_clocks()

    # Calculations -----------------------------------------------------------

    def threat_model(self, data):
        return dependency_review(data, self.threat_reviews())

    def compliance_gaps(self, data):
        return gap_analysis(self.corpus, objects(data.get("org_controls"), "org_controls"), data.get("frameworks"))

    def ask(self, data):
        answer = rag.answer(self.corpus, data.get("question"), data.get("frameworks"), data.get("sources"), refs=self.usage_refs(data))
        if answer.get("inference"):
            self.record_quality_gate("refusal" if quality.is_refusal(answer) else "rag", answer, data.get("question"))
        return answer

    def usage_refs(self, data):
        """The exercise run and incident a question belongs to, for metering. Only recorded IDs are accepted."""
        run_id, incident_id = data.get("exercise_run_id"), data.get("incident_id")
        if run_id is not None:
            RUN.validate(run_id)
            if not self.rows("SELECT 1 FROM evidence WHERE run_id = ? LIMIT 1", (run_id,)):
                raise ValueError(f"No evidence is recorded for exercise run {run_id}")
        if incident_id is not None:
            runs = [row[0] for row in self.rows("SELECT run_id FROM evidence WHERE kind = 'incidents' AND record_id = ?",
                                                (text_field(incident_id, "incident_id"),))]
            if not runs or run_id is not None and run_id not in runs:
                raise ValueError(f"Incident {incident_id} is not recorded" + (f" in {run_id}" if run_id else ""))
            run_id = run_id or (runs[0] if len(runs) == 1 else None)
        return {"exercise_run_id": run_id, "incident": incident_id}

    def record_quality_gate(self, kind, payload, subject=None):
        """Gate AI output before release; a storage or schema problem must never fail the request."""
        try:
            quality.record(self.database, quality.evaluate(payload, kind), subject)
        except Exception as exc:  # noqa: BLE001 - the gate is advisory to the request path
            llm.HEALTH["quality_error"] = f"{type(exc).__name__}: {exc}"

    def assess_ai_register(self, data):
        return assess_ai_systems(data, self.assets)

    def business_impact(self, data):
        profile = self.known_asset(data.get("asset_id"))
        overrides = {key: data[key] for key in recovery.OBJECTIVES if key in data} or None
        return bia(profile, data.get("observed_data_loss_minutes"), overrides, data.get("observed_downtime_minutes"))

    def compare_recovery(self, data):
        return recovery_options(self.known_asset(data.get("asset_id")), data.get("options"), data.get("budget"))

    def continuity(self, data):
        return continuity_review(self.known_asset(data.get("asset_id")), data)

    # Evidence from Red and Blue ---------------------------------------------

    def receive_finding(self, record):
        if "runs" in record:  # a SARIF 2.1.0 log
            self.store_sarif(record)
        else:
            self.respond(*self.store_evidence("findings", record))

    def receive_incident(self, record):
        self.respond(*self.store_evidence("incidents", record))

    # Supplier SLA documents (SRS M12-02) -------------------------------------

    def audit_sla(self, record):
        self.authorize("upload_documents")
        profile = self.known_asset(record.get("asset_id"))
        audit = {**sla.audit_document(record, profile), "created_at": now()}
        with closing(sqlite3.connect(self.database)) as db, db:
            inserted = db.execute("INSERT OR IGNORE INTO sla_audits VALUES (?, ?, ?, ?, ?)",
                                  (audit["audit_id"], profile["asset_id"], audit["source"], audit["created_at"],
                                   json.dumps(audit))).rowcount
        self.respond(201 if inserted else 200,
                     next(a for a in self.get_sla_audits({}) if a["audit_id"] == audit["audit_id"]))

    def review_sla(self, record):
        """A human decision on one SLA finding; the original audit is never changed."""
        reviewer = self.authorize("review_compliance") or text_field(record.get("reviewer"), "reviewer")
        if record.get("decision") not in sla.DECISIONS:
            raise ValueError("decision must be one of: " + ", ".join(sla.DECISIONS))
        audit = next((a for a in self.get_sla_audits({}) if a["audit_id"] == record.get("audit_id")), None)
        if audit is None:
            raise ValueError("Unknown audit_id")
        if record.get("finding_id") not in {f["finding_id"] for f in audit["findings"]}:
            raise ValueError("Unknown finding_id for this audit")
        entry = {"audit_id": audit["audit_id"], "finding_id": record["finding_id"], "decision": record["decision"],
                 "rationale": text_field(record.get("rationale"), "rationale"), "reviewer": reviewer, "decided_at": now()}
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO sla_reviews (payload) VALUES (?)", (json.dumps(entry),))
        self.respond(201, entry)

    def store_evidence(self, kind, record):
        if kind == "findings":
            FINDING.validate(record)
            if record["exploit_status"] != "verified":
                raise ValueError(f"Only verified findings are accepted (exploit_status is {record['exploit_status']})")
            if record.get("verification_state") not in (None, "verified"):
                raise ValueError(f"Finding is marked verified but verification_state is {record['verification_state']}")
            if record.get("provenance") == "ai_inferred":
                raise ValueError("AI-inferred findings cannot change authoritative risk records; send verified evidence")
            asset_id = record["target_asset"]
            record_id = record["finding_id"]
            if not record_id.strip():
                raise ValueError("finding_id must be nonempty")
            if record.get("provenance", "verified") not in COMMON["definitions"]["provenance"]["enum"]:
                raise ValueError("Invalid finding provenance")
        else:
            record = normalize_incident(record)
            INCIDENT.validate(record)
            xai.normalize(record)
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
                    "created_at", "confirmation", "verification_state",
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
            return 409, {"error": "Record ID already exists with different evidence"}
        if inserted:
            self.snapshot(asset_id, run_id, f"{kind[:-1]} {record_id}")
            self.sync_clocks(asset_id, run_id)
            if kind == "incidents" and record.get("xai_explanation"):
                self.record_quality_gate("xai", record["xai_explanation"], record_id)
        return 201 if inserted else 200, {"record_id": record_id, "exercise_run_id": run_id}

    def store_sarif(self, log):
        accepted, rejected = [], []
        for finding in sarif_findings(log):
            try:
                status, body = self.store_evidence("findings", finding)
            except ValidationError as exc:
                status, body = 422, {"error": exc.message}
            except ValueError as exc:
                status, body = 422, {"error": str(exc)}
            entry = {"finding_id": finding.get("finding_id"), "status": status, **body}
            (accepted if status in (200, 201) else rejected).append(entry)
        code = 201 if any(a["status"] == 201 for a in accepted) else 200 if accepted else 422
        self.respond(code, {"format": "sarif-2.1.0", "accepted": accepted, "rejected": rejected})

    def store_treatment(self, record):
        TREATMENT.validate(record)
        RUN.validate(record["exercise_run_id"])
        if record["asset_id"] not in self.assets:
            raise ValueError(f"Unknown asset {record['asset_id']}")
        record = {k: v for k, v in record.items() if k not in SERVER_FIELDS}
        client = json.dumps(record, sort_keys=True, allow_nan=False)
        status = record["status"]
        if record.get("decision") in {"accept", "transfer"} and record["action"] != "none":
            raise ValueError("accept and transfer decisions must use action none")
        if status in ("approved", "rejected") and record["provenance"] != "human_approved":
            raise ValueError("Only a human_approved record can approve or reject a treatment; AI cannot decide")
        if type(record.get("policy_exception", False)) is not bool:
            raise ValueError("policy_exception must be a boolean")
        if status == "applied" and not (record.get("applied_at") and record.get("verification")):
            raise ValueError("An applied treatment needs applied_at and verification")
        treatment_id = record["treatment_id"]
        directory = self.directory()
        authorization = self.headers.get("Authorization")
        with closing(sqlite3.connect(self.database)) as db:
            first = db.execute("SELECT payload FROM treatments WHERE treatment_id = ? ORDER BY seq LIMIT 1",
                               (treatment_id,)).fetchone()
        requester = json.loads(first[0]).get("requested_by") if first else None
        reviewed = record.get("decision") in REVIEWED_DECISIONS or record.get("policy_exception")
        if status == "proposed":
            # Proposals have no effect until approved, so services and the AI may propose without a token.
            # A token, when sent, must be valid and its user must be allowed to propose.
            identity = directory.identify(authorization)
            name = directory.authorize(authorization, "propose_treatment", record["asset_id"]) if identity else None
            record["requested_by"] = name or "unauthenticated"
            record["requested_by_authenticated"] = bool(name)
        elif status in ("approved", "rejected") and (reviewed or directory.enforced):
            action = "approve_risk_decision" if reviewed else "approve_treatment"
            name = directory.authorize(authorization, action, record["asset_id"])
            if name and name == requester:
                raise PermissionError(f"Separation of duties: {name} requested this treatment and cannot also decide it")
            prefix = "approval" if status == "approved" else "rejection"
            record[f"{prefix}_reason"] = text_field(record.get(f"{prefix}_reason"), f"{prefix}_reason")
            record["requested_by"] = requester
            record["approved_by" if status == "approved" else "rejected_by"] = name
            record["approver_roles"] = directory.users[name]["roles"]
            record["approved_at" if status == "approved" else "rejected_at"] = now()
            body = json.dumps(record, sort_keys=True)
            record[f"{prefix}_signature"] = directory.sign(name, body)
        elif status in ("applied", "failed", "rolled_back") and directory.enforced:
            # Reporting that a control is in place changes the register, so an unknown caller cannot do it.
            record["reported_by"] = directory.authorize(authorization, "propose_treatment", record["asset_id"])
        elif status == "rejected":
            record["rejection_reason"] = text_field(record.get("rejection_reason"), "rejection_reason")
            record["requested_by"] = requester
        payload = json.dumps(record, sort_keys=True, allow_nan=False)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            history = db.execute(
                "SELECT status, payload FROM treatments WHERE treatment_id = ? ORDER BY seq",
                (treatment_id,),
            ).fetchall()
            for saved_status, saved_payload in history:
                if saved_status == status:
                    saved_client = json.dumps({k: v for k, v in json.loads(saved_payload).items()
                                               if k not in SERVER_FIELDS}, sort_keys=True)
                    if saved_client != client:
                        self.respond(409, {"error": f"Treatment already {status} with different content"})
                    else:
                        # Release the write lock before respond() audits on another connection.
                        db.commit()
                        self.respond(200, {"treatment_id": treatment_id, "status": status,
                                           "workflow_state": treatment_state(record)})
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
        self.respond(201, {"treatment_id": treatment_id, "status": status, "workflow_state": treatment_state(record)})

    def map_compliance(self, record):
        self.authorize("upload_documents")
        source = text_field(record.get("source"), "source")
        frameworks = record.get("frameworks")
        if frameworks is not None and not isinstance(frameworks, list):
            raise ValueError("frameworks must be a list of framework IDs")
        if "clauses" in record:
            clauses = objects(record["clauses"], "clauses", limit=20000)
            for clause in clauses:
                text_field(clause.get("clause_id"), "clause_id")
                text_field(clause.get("text"), "text")
                if len(clause["text"]) > MAX_CLAUSE_CHARS:      # spaces count too
                    raise ValueError(f"A clause may have at most {MAX_CLAUSE_CHARS} characters; send long texts as text or pdf_base64")
            require_english(source, clauses)
            document = {"kind": "clauses", "sha256": hashlib.sha256(json.dumps(clauses, sort_keys=True).encode()).hexdigest(),
                        "pages": len({c.get("page") for c in clauses}), "languages": []}
            extracted = {"clauses": clauses, "warnings": [], "pages": [], "processing": {"stages": []},
                         "injection_suspected": []}
        else:
            extracted = ingest({key: record[key] for key in ("source", "text", "pdf_base64") if key in record})
            document, clauses = extracted["document"], extracted["clauses"]
        for clause in clauses:
            clause.setdefault("source", source)
        with closing(sqlite3.connect(self.database)) as db:
            duplicate = db.execute("SELECT report_id, source, version FROM documents WHERE sha256 = ?",
                                   (document["sha256"],)).fetchone()
            previous = db.execute("SELECT sha256, version, report_id FROM documents WHERE source = ? AND status = 'current'",
                                  (source,)).fetchone()
        current_rules = True
        if duplicate:
            stored = self.stored_report(duplicate[0])
            # A report made with older reading rules is kept, and the document is mapped again under a new report ID.
            current_rules = stored is not None and stored.get("engine", {}).get("obligation_rules") == RULES_VERSION
            if current_rules and (frameworks is None or stored["frameworks"] == frameworks):
                self.respond(200, {**stored, "duplicate": {"of_report": duplicate[0], "source": duplicate[1],
                                                           "version": duplicate[2],
                                                           "note": "Identical content was already ingested; nothing re-indexed"}})
                return
        result = map_document(self.corpus, clauses, source, frameworks, record.get("top_k", 5))
        synthetic = bool(record.get("synthetic", False))
        for conflict in result["conflicts"]:
            parties = [conflict["first"], *conflict["with"]]
            from_document = any(p.get("source") == source for p in parties)
            conflict["hypothetical"] = synthetic and from_document
            conflict["label"] = ("HYPOTHETICAL: involves a synthetic demonstration document" if conflict["hypothetical"]
                                 else "Potential issue between real frameworks; not a verified legal conflict"
                                 if not from_document else "Involves the uploaded document; requires legal review")
        report_id = "map-" + hashlib.sha256(json.dumps([document["sha256"], result["frameworks"], RULES_VERSION]).encode()).hexdigest()[:12]
        version = (previous[1] + 1) if previous and previous[0] != document["sha256"] else (previous[1] if previous else 1)
        result = {"report_id": report_id, **result,
                  "document": {**document, "source": source, "version": version,
                               "supersedes": previous[2] if previous and previous[0] != document["sha256"] else None,
                               "synthetic": bool(record.get("synthetic", False))},
                  "pages": extracted.get("pages", []), "warnings": extracted["warnings"],
                  "injection_suspected": extracted.get("injection_suspected", []),
                  "processing": {**extracted["processing"], "indexed": True}}
        result["processing"]["stages"] = extracted["processing"]["stages"] + [
            {"stage": "map", "clauses": len(result["requirements"])}, {"stage": "index", "status": "indexed"}]
        with closing(sqlite3.connect(self.database)) as db, db:
            inserted = db.execute(
                "INSERT OR IGNORE INTO compliance_reports VALUES (?, ?, ?, ?, ?)",
                (report_id, source, now(), json.dumps(result["summary"]), json.dumps(result)),
            ).rowcount
            if previous and previous[0] != document["sha256"]:
                db.execute("UPDATE documents SET status = 'superseded', superseded_by = ? WHERE sha256 = ?",
                           (report_id, previous[0]))
            db.execute("INSERT OR REPLACE INTO documents VALUES (?, ?, ?, ?, 'current', ?, ?, ?, NULL)",
                       (document["sha256"], source, version, report_id, document["pages"],
                        json.dumps(document["languages"]), now()))
            if not inserted:
                result = json.loads(db.execute(
                    "SELECT payload FROM compliance_reports WHERE report_id = ?", (report_id,)).fetchone()[0])
        if previous and previous[2] != report_id and (previous[0] != document["sha256"] or duplicate and not current_rules):
            self.corpus.documents = [d for d in getattr(self.corpus, "documents", []) if d["report_id"] != previous[2]]
        self.corpus.index_document(result)
        self.respond(201 if inserted else 200, result)

    def optimize(self, data):
        result = select_treatments(data.get("options"), data.get("budget"), data.get("risk_scores"))
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO optimizer_runs (at, payload) VALUES (?, ?)", (now(), json.dumps(result)))
        return result

    def threat_reviews(self):
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute("SELECT payload FROM threat_reviews ORDER BY seq").fetchall()
        reviews = {}
        for (payload,) in rows:
            entry = json.loads(payload)
            reviews[(entry["asset_id"], entry["stride"])] = entry
        return reviews

    def review_threat(self, record):
        reviewer = self.authorize("confirm_threats") or text_field(record.get("reviewer"), "reviewer")
        if record.get("decision") not in ("confirmed", "rejected"):
            raise ValueError("decision must be confirmed or rejected")
        from resilience import STRIDE
        if record.get("stride") not in STRIDE:
            raise ValueError("stride must be a STRIDE category")
        entry = {"asset_id": text_field(record.get("asset_id"), "asset_id"), "stride": record["stride"],
                 "decision": record["decision"], "rationale": text_field(record.get("rationale"), "rationale"),
                 "reviewer": reviewer, "decided_at": now(), "source_provenance": record.get("source_provenance")}
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO threat_reviews (payload) VALUES (?)", (json.dumps(entry),))
        self.respond(201, entry)

    CONFLICT_DECISIONS = ("confirmed_conflict", "not_a_conflict", "resolved_by_exception", "escalated_to_legal",
                          "accepted_with_mitigation")

    def review_conflict(self, record):
        """Human decision on a detected conflict; GRC never resolves one itself (SRS E03-01)."""
        reviewer = self.authorize("review_compliance") or text_field(record.get("reviewer"), "reviewer")
        decision = record.get("decision")
        if decision not in self.CONFLICT_DECISIONS:
            raise ValueError("decision must be one of: " + ", ".join(self.CONFLICT_DECISIONS))
        rationale = text_field(record.get("rationale"), "rationale")
        report = self.stored_report(text_field(record.get("report_id"), "report_id"))
        if report is None:
            raise ValueError("Unknown report_id")
        conflict = next((c for c in report["conflicts"] if c["conflict_id"] == record.get("conflict_id")), None)
        if conflict is None:
            raise ValueError("Unknown conflict_id for this report")
        entry = {"report_id": report["report_id"], "conflict_id": conflict["conflict_id"], "decision": decision,
                 "rationale": rationale, "reviewer": reviewer, "authenticated": bool(self.directory().identify(
                     self.headers.get("Authorization"))), "decided_at": now(),
                 "references_reviewed": conflict["references"]}
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO conflict_reviews (report_id, conflict_id, payload) VALUES (?, ?, ?)",
                       (entry["report_id"], entry["conflict_id"], json.dumps(entry)))
        self.respond(201, entry)

    def stored_report(self, report_id):
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT payload FROM compliance_reports WHERE report_id = ?", (report_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def health(self, params=None):
        try:
            with closing(sqlite3.connect(self.database)) as db:
                db.execute("SELECT 1").fetchone()
            storage = {"status": "ok"}
        except sqlite3.Error as exc:
            storage = {"status": "down", "error": type(exc).__name__}
        engine = llm.describe()
        return {
            "status": "ok" if storage["status"] == "ok" else "degraded",
            "storage": storage,
            "llm": {**engine, "fallback": "deterministic rules and retrieval keep every feature working"},
            "auth_mode": self.directory().mode, "ingest_auth": self.directory().ingest_auth,
            "asset_inventory": {"name": self.inventory, "assets": len(self.assets), "unconfirmed": sorted(
                a for a, p in list(self.assets.items()) if p.get("confirmation") == "proposed"),
                "shared_addresses": asset_rules.shared_addresses(dict(self.assets))},
            "corpus": {"frameworks": len(self.corpus.frameworks), "controls": len(self.corpus.controls),
                       "indexed_document_clauses": len(getattr(self.corpus, "documents", []))},
            "assets": len(self.assets),
            "assets_quarantined": sorted(self.quarantine),
            "time": now(),
        }

    def ai_status(self, probe=False):
        """What the AI indicator shows. Fallback output is never counted as model output."""
        base, model = llm.settings()
        usage = UsageMeter(self.database).report()
        answered = [c for c in usage["history"] if c["status"].startswith("ok")]
        last = answered[-1] if answered else None
        reach = llm.probe() if probe else None
        engine = llm.describe()
        if not llm.configured():
            state = "offline"
        elif reach is not None:
            state = "online" if reach.get("reachable") and reach.get("model_installed") else "offline"
        else:
            state = {"ok": "online", "configured_untested": "unknown"}.get(engine["status"], "offline")
        return {
            "state": state, "configured": llm.configured(), "active_model": model or None,
            "provider": llm.provider(base) if llm.configured() else None,
            "deployment": ("local" if llm.is_local(base) else "remote") if llm.configured() else None,
            "last_successful_request": last["at"] if last else None,
            "last_latency_ms": last["latency_ms"] if last else None,
            "fallback_active": state != "online",
            "fallback_note": None if state == "online" else
            "Answers come from deterministic rules and retrieval, not from a language model",
            "total_tokens": usage["total_tokens"], "failed_calls": usage["failed_calls"],
            "estimated_external_cost": usage["spending"]["external_api_estimated_cost"],
            "quality_gate_status": quality.status(self.database)["status"],
            "probe": reach,
        }

    def store_review(self, record):
        """A human decision on a proposed mapping, or a new reviewed crosswalk link."""
        decision = record.get("decision")
        if decision not in ("accept", "reject", "modify"):
            raise ValueError("decision must be accept, reject or modify")
        if record.get("provenance") != "human_approved":
            raise ValueError("A mapping review must carry provenance human_approved")
        reviewer = self.authorize("review_compliance") or text_field(record.get("reviewer"), "reviewer")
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
        level = record.get("criticality_level")
        record = {key: value for key, value in record.items()
                  if key not in ("profile_version", "updated_at", "updated_by", "criticality_level")}
        asset_rules.validate(record)
        if level is not None and level != CRITICALITY_LEVEL[record["criticality_tier"]]:
            raise ValueError("criticality_level does not match criticality_tier")
        reviewer = self.authorize("manage_assets")
        with self.lock:
            duplicates = asset_rules.duplicate_violations(record, self.assets, ("hostname",))
            if duplicates:
                raise asset_rules.AssetValidationError(record["asset_id"], duplicates)
            current = self.assets.get(record["asset_id"])
            version = (current or {}).get("profile_version", 1 if current else 0) + 1
            profile = {**record, "profile_version": version, "updated_at": now()}
            if reviewer:
                profile["updated_by"] = reviewer
            with closing(sqlite3.connect(self.database)) as db, db:
                db.execute("INSERT INTO asset_versions VALUES (?, ?, ?)",
                           (record["asset_id"], version, json.dumps(profile)))
            self.assets[record["asset_id"]] = profile
            self.quarantine.pop(record["asset_id"], None)
        invalidated = self.revalidate_plans(profile)
        body = publish(profile)
        if invalidated:
            body = {**body, "recovery_plans_invalidated": invalidated}
        warnings = asset_rules.address_warnings(dict(self.assets), [record["asset_id"]])
        self.respond(201 if current is None else 200, {**body, "warnings": warnings} if warnings else body)

    def import_assets(self, record):
        """All-or-nothing import of asset profiles. Every profile must pass schema and BIA validation."""
        self.authorize("manage_assets")
        items = objects(record.get("assets"), "assets", limit=500)
        items = [{k: v for k, v in item.items() if k not in asset_rules.SERVER_KEYS} for item in items]
        problems, batch = [], {}
        for index, item in enumerate(items):
            subject = item.get("asset_id", f"assets[{index}]")
            found = asset_rules.violations(item)
            if not found:
                if item["asset_id"] in batch:
                    found = [asset_rules.violation("duplicate", "asset_id",
                                                   f"Duplicate asset_id {item['asset_id']} in import")]
                else:
                    incoming = {i.get("asset_id") for i in items if isinstance(i.get("asset_id"), str)}
                    stored_others = {k: v for k, v in list(self.assets.items()) if k not in incoming}
                    found = asset_rules.duplicate_violations(item, batch) + asset_rules.duplicate_violations(
                        item, stored_others, ("hostname",))   # an address that a stored asset has is a warning, see below
            if found:
                problems.append({"subject": subject, "violations": found})
            else:
                batch[item["asset_id"]] = item
        if problems:
            self.respond(422, {"error": f"Import rejected: {len(problems)} invalid asset profile(s); nothing was saved",
                               "invalid": problems})
            return
        stored = []
        for item in items:
            current = self.assets.get(item["asset_id"])
            version = (current or {}).get("profile_version", 1 if current else 0) + 1
            profile = {**item, "profile_version": version, "updated_at": now()}
            with self.lock:
                with closing(sqlite3.connect(self.database)) as db, db:
                    db.execute("INSERT INTO asset_versions VALUES (?, ?, ?)", (profile["asset_id"], version, json.dumps(profile)))
                self.assets[profile["asset_id"]] = profile
                self.quarantine.pop(profile["asset_id"], None)
            stored.append({"asset_id": profile["asset_id"], "profile_version": version,
                           "recovery_plans_invalidated": self.revalidate_plans(profile)})
        warnings = asset_rules.address_warnings(dict(self.assets), batch)
        self.respond(200, {"imported": stored, **({"warnings": warnings} if warnings else {})})

    # Recovery plans (SRS M12-01/02) ------------------------------------------

    def store_recovery_plan(self, record):
        asset_id = record.get("asset_id")
        if asset_id not in self.assets:
            raise ValueError("Unknown asset_id")
        author = self.authorize("manage_recovery", asset_id)
        plan_id = text_field(record.get("plan_id"), "plan_id")
        strategy = record.get("strategy")
        if strategy not in ("cold", "warm", "hot", "mirrored", "shared"):
            raise ValueError("strategy must be cold, warm, hot, mirrored or shared")
        if "cost" in record and not nonnegative_number(record["cost"]):
            raise ValueError("cost must be a finite nonnegative number")
        plan = validate_plan(self.assets[asset_id], record)
        with closing(sqlite3.connect(self.database)) as db, db:
            row = db.execute("SELECT MAX(version) FROM recovery_plans WHERE plan_id = ?", (plan_id,)).fetchone()
            previous = db.execute("SELECT payload FROM recovery_plans WHERE plan_id = ? ORDER BY version DESC LIMIT 1",
                                  (plan_id,)).fetchone()
            if previous and json.loads(previous[0])["asset_id"] != asset_id:
                raise ValueError("plan_id already belongs to another asset")
            version = (row[0] or 0) + 1
            stored = {**plan, "plan_id": plan_id, "version": version, "status": "valid", "recorded_at": now(),
                      "recorded_by": author or "unauthenticated",
                      "validated_against": {k: self.assets[asset_id][k] for k in ("mtd_minutes", "rpo_minutes", "wrt_minutes")}}
            db.execute("INSERT INTO recovery_plans VALUES (?, ?, ?, ?)", (plan_id, version, asset_id, json.dumps(stored)))
        self.respond(201, stored)

    def recovery_plans(self, asset_id=None):
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute(
                "SELECT payload FROM recovery_plans p WHERE version = (SELECT MAX(version) FROM recovery_plans q "
                "WHERE q.plan_id = p.plan_id)" + (" AND asset_id = ?" if asset_id else "") + " ORDER BY plan_id",
                (asset_id,) if asset_id else ()).fetchall()
        return [json.loads(row[0]) for row in rows]

    def revalidate_plans(self, profile):
        """After an asset change, mark stored plans that no longer satisfy its MTD or RPO."""
        invalidated = []
        for plan in self.recovery_plans(profile["asset_id"]):
            try:
                validate_plan(profile, {k: plan[k] for k in plan if k in (
                    "recovery_minutes", "wrt_minutes", "backup_interval_minutes", "data_loss_minutes")})
                status, violations = "valid", []
            except RecoveryValidationError as exc:
                status, violations = "invalid_after_asset_change", exc.violations
            if status != plan["status"]:
                plan = {**plan, "status": status, "violations": violations, "revalidated_at": now()}
                with closing(sqlite3.connect(self.database)) as db, db:
                    db.execute("UPDATE recovery_plans SET payload = ? WHERE plan_id = ? AND version = ?",
                               (json.dumps(plan), plan["plan_id"], plan["version"]))
                if status != "valid":
                    invalidated.append({"plan_id": plan["plan_id"], "violations": violations})
        return invalidated

    # Breach notification clocks (SRS M12-03) ---------------------------------

    def sync_clocks(self, asset_id, run_id):
        """Start a statutory clock when a verified finding on a personal-data asset has a matching Blue incident."""
        report = self.report(asset_id, run_id)
        incidents = {item["incident_id"]: item for item in report["incidents"]}
        for finding in report["findings"]:
            reviews = finding["compliance_drift"]["notification_review"]
            for incident_id in finding["supporting_incident_ids"]:
                incident = incidents.get(incident_id)
                if not incident or not incident["timeline"].get("t_detect"):
                    continue
                for review in reviews:
                    regime = review["control_id"].split(":")[0]
                    if regime not in NOTIFICATION_PRESETS:
                        continue
                    self.create_clock({
                        "incident_id": incident_id, "asset_id": asset_id, "exercise_run_id": run_id,
                        "regime": regime, "awareness_at": incident["timeline"]["t_detect"],
                        "owner": "Data protection officer", "finding_id": finding["finding_id"],
                        "trigger": {
                            "asset_holds_personal_data": True,
                            "verified_unauthorized_access": finding["finding_id"],
                            "blue_detection": incident_id,
                            "regime_applies_to_asset": review["control_id"],
                            "notification_required": "undetermined - DPO assessment pending",
                        },
                    }, origin="automatic")

    def create_clock(self, record, origin="manual"):
        regime = record.get("regime")
        if regime not in NOTIFICATION_PRESETS:
            raise ValueError("regime must be one of: " + ", ".join(NOTIFICATION_PRESETS))
        preset = NOTIFICATION_PRESETS[regime]
        awareness = utc_timestamp(record.get("awareness_at"), "awareness_at")
        due = awareness + timedelta(hours=preset["window_hours"])
        subjects = preset["subjects"]
        subject_due = (add_working_days(due, subjects["working_days_after_authority"]).isoformat()
                       if "working_days_after_authority" in subjects else None)
        incident_id = text_field(record.get("incident_id"), "incident_id")
        if record.get("asset_id") not in self.assets:
            raise ValueError("Unknown asset_id")
        clock_id = f"clock-{incident_id}-{regime}"
        clock = {
            "clock_id": clock_id, "incident_id": incident_id, "asset_id": record["asset_id"],
            "exercise_run_id": record.get("exercise_run_id"), "finding_id": record.get("finding_id"),
            "regime": regime, "authority": preset["authority"], "rule_ref": preset["rule_ref"],
            "awareness_at": awareness.isoformat(), "due_at": due.isoformat(),
            "data_subject_rule": subjects["rule_ref"], "data_subject_due_at": subject_due,
            "data_subject_deadline": subjects.get("deadline"),
            "owner": text_field(record.get("owner", "Data protection officer"), "owner"),
            "status": "assessment_pending", "origin": origin, "created_at": now(),
            "note": "Awareness is taken from Blue's detection time; confirm it with the DPO.",
            "legal_basis": {"starts": preset["starts"], "applies_when": preset["applies_when"],
                            "source": preset["source"], "data_subject_note": subjects.get("note")},
            "trigger": record.get("trigger") or {"manual": True},
            "draft_notification": self.draft_notice(record, preset),
            "history": [{"at": now(), "event": "clock started", "by": origin}],
        }
        with closing(sqlite3.connect(self.database)) as db, db:
            inserted = db.execute("INSERT OR IGNORE INTO breach_clocks VALUES (?, ?)", (clock_id, json.dumps(clock))).rowcount
        return clock if inserted else None

    def draft_notice(self, record, preset):
        """Draft notice for human review. Facts not known to GRC are left as explicit placeholders."""
        asset = self.assets.get(record.get("asset_id"), {})
        return {
            "status": "draft_not_sent", "audience": "supervisory_authority",
            "to": preset["authority"], "rule_ref": preset["rule_ref"],
            "nature_of_breach": record.get("nature") or
                f"Verified unauthorized access ({record.get('finding_id') or 'finding pending'}) on {record.get('asset_id')} "
                f"detected as incident {record.get('incident_id')}",
            "data_categories": asset.get("data_classes", []),
            "approximate_subjects_affected": "UNKNOWN - to be confirmed by the data owner",
            "approximate_records_affected": "UNKNOWN - to be confirmed by the data owner",
            "dpo_contact": "Data protection officer (synthetic lab contact)",
            "likely_consequences": "UNKNOWN - to be assessed by the DPO",
            "measures_taken": "See Blue containment record for the incident",
            "reasons_for_delay": f"Required if this notice is sent after the {preset['window_hours']}-hour limit",
            # People affected get a separate notice with its own test and deadline; this draft never replaces it.
            "data_subject_notice": {
                "audience": "affected_individuals", "status": "assessment_required",
                "rule_ref": preset["subjects"]["rule_ref"], "needed_when": preset["subjects"]["needed_when"],
                "not_needed_when": preset["subjects"]["not_needed_when"],
            },
            "provenance": "template",
        }

    def breach_clocks(self):
        with closing(sqlite3.connect(self.database)) as db:
            clocks = [json.loads(row[0]) for row in db.execute("SELECT payload FROM breach_clocks ORDER BY clock_id")]
        current = datetime.now(timezone.utc)
        for clock in clocks:
            remaining = (datetime.fromisoformat(clock["due_at"]) - current).total_seconds()
            clock["remaining_sec"] = round(remaining)
            if clock["status"] == "assessment_pending" and remaining < 0:
                clock["status_display"] = "overdue"
            else:
                clock["status_display"] = clock["status"]
        return {"clocks": clocks, "server_time": current.isoformat()}

    def update_clock(self, record):
        if "clock_id" not in record:
            self.authorize("review_compliance")
            clock = self.create_clock(record)
            if clock is None:
                raise ValueError("A clock for this incident and regime already exists")
            self.respond(201, clock)
            return
        action = record.get("action")
        if action not in ("approve_notification", "notified", "not_reportable"):
            raise ValueError("action must be approve_notification, notified or not_reportable")
        reviewer = self.authorize("approve_notification")
        rationale = text_field(record.get("rationale"), "rationale")
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT payload FROM breach_clocks WHERE clock_id = ?", (record["clock_id"],)).fetchone()
            if row is None:
                raise ValueError("Unknown clock_id")
            clock = json.loads(row[0])
            allowed = {"assessment_pending": {"approve_notification", "not_reportable"},
                       "approved_for_sending": {"notified"}}.get(clock["status"], set())
            if action not in allowed:
                reason = ("External communication needs approve_notification first"
                          if action == "notified" and clock["status"] == "assessment_pending"
                          else f"Clock is {clock['status']}; {action} is not allowed")
                self.respond(409, {"error": reason})
                return
            clock.setdefault("history", []).append({"at": now(), "event": action, "by": reviewer, "rationale": rationale})
            if action == "approve_notification":
                clock.update({"status": "approved_for_sending", "approved_by": reviewer, "approved_at": now()})
                clock["draft_notification"]["status"] = "approved_not_sent"
            elif action == "not_reportable":
                clock.update({"status": "not_reportable", "closed_at": now(), "closed_by": reviewer, "rationale": rationale})
            else:
                notified = utc_timestamp(record.get("notified_at"), "notified_at")
                clock.update({"status": "notified", "closed_at": now(), "closed_by": reviewer,
                              "notified_at": notified.isoformat(), "met_deadline": notified.isoformat() <= clock["due_at"]})
                clock["draft_notification"]["status"] = "sent_recorded"
                if clock["regime"] == "PDPL":
                    clock["data_subject_due_at"] = add_working_days(notified, 3).isoformat()
            db.execute("UPDATE breach_clocks SET payload = ? WHERE clock_id = ?", (json.dumps(clock), clock["clock_id"]))
        self.respond(200, clock)

    # Organizational controls and AI register ---------------------------------

    def org_controls(self):
        with closing(sqlite3.connect(self.database)) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT payload FROM org_controls ORDER BY control_id")]

    def store_org_controls(self, record):
        self.authorize("manage_assets")
        controls = objects(record.get("org_controls"), "org_controls")
        gap_analysis(self.corpus, controls, None)  # validates control IDs and coverage values
        with closing(sqlite3.connect(self.database)) as db, db:
            for control in controls:
                db.execute("INSERT OR REPLACE INTO org_controls VALUES (?, ?)", (control["control_id"], json.dumps(control)))
        self.respond(200, {"stored": [c["control_id"] for c in controls]})

    def ai_systems(self):
        with closing(sqlite3.connect(self.database)) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT payload FROM ai_systems ORDER BY system_id")]

    # Policies (SRS M08-03) ----------------------------------------------------

    def store_policy(self, record):
        self.authorize("draft_policy")
        policy = generate_policy(self.corpus, record)
        author = self.directory().identify(self.headers.get("Authorization"))
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT MAX(version) FROM policies WHERE policy_id = ?", (policy["policy_id"],)).fetchone()
            version = (row[0] or 0) + 1
            policy["document_control"].update(version=version, created_at=now(),
                                              created_by=author[0] if author else "unauthenticated")
            db.execute("INSERT INTO policies VALUES (?, ?, ?)", (policy["policy_id"], version, json.dumps(policy)))
        self.respond(200, policy)

    def policies(self):
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute("SELECT payload FROM policies p WHERE version = (SELECT MAX(version) FROM policies q "
                              "WHERE q.policy_id = p.policy_id) ORDER BY policy_id").fetchall()
        return [json.loads(r[0]) for r in rows]

    def approve_policy(self, record):
        decision = record.get("decision")
        if decision not in ("approve", "reject"):
            raise ValueError("decision must be approve or reject")
        name = self.authorize("approve_policy")
        rationale = text_field(record.get("rationale"), "rationale")
        policy_id, version = text_field(record.get("policy_id"), "policy_id"), record.get("version")
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT payload FROM policies WHERE policy_id = ? AND version = ?", (policy_id, version)).fetchone()
            if row is None:
                raise ValueError("Unknown policy_id or version")
            policy = json.loads(row[0])
            control = policy["document_control"]
            if control["approval"]["status"] != "pending":
                self.respond(409, {"error": f"Policy version already {control['approval']['status']}"})
                return
            if control.get("created_by") == name:
                raise PermissionError(f"Separation of duties: {name} generated this policy version and cannot approve it")
            control["approval"] = {"status": "approved" if decision == "approve" else "rejected", "approved_by": name,
                                   "approved_at": now(), "rationale": rationale, "required_role": "ciso"}
            control["review_status"] = "approved" if decision == "approve" else "changes_required"
            body = json.dumps(policy, sort_keys=True)
            control["approval"]["signature"] = self.directory().sign(name, body)
            db.execute("UPDATE policies SET payload = ? WHERE policy_id = ? AND version = ?",
                       (json.dumps(policy), policy_id, version))
        self.respond(200, policy)

    def review_ai_system(self, record):
        name = self.authorize("review_ai_system")
        decision = record.get("decision")
        if decision not in ("approved_for_use", "changes_required", "suspended"):
            raise ValueError("decision must be approved_for_use, changes_required or suspended")
        entry = {"at": now(), "reviewer": name or text_field(record.get("reviewer"), "reviewer"), "decision": decision,
                 "rationale": text_field(record.get("rationale"), "rationale")}
        evaluation = record.get("evaluation")
        if evaluation is not None and (not isinstance(evaluation, dict) or not isinstance(evaluation.get("metrics"), dict)):
            raise ValueError("evaluation must be an object with metrics")
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT payload FROM ai_systems WHERE system_id = ?", (record.get("system_id"),)).fetchone()
            if row is None:
                raise ValueError("Unknown system_id")
            system = json.loads(row[0])
            system.setdefault("review_history", []).append(entry)
            if evaluation:
                system.setdefault("evaluation_history", []).append({"at": now(), "metrics": evaluation["metrics"],
                                                                    "evaluator": entry["reviewer"]})
            db.execute("UPDATE ai_systems SET payload = ? WHERE system_id = ?", (json.dumps(system), system["system_id"]))
        assessment = assess_ai_systems({"systems": [system]}, self.assets)["systems"][0]
        self.respond(200, assessment)

    def store_ai_systems(self, record):
        self.authorize("manage_ai_registry")
        systems = objects(record.get("systems"), "systems", limit=50)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for system in systems:
                key = text_field(system.get("system_id"), "system_id")
                system["system_id"] = key
                row = db.execute("SELECT payload FROM ai_systems WHERE system_id = ?", (key,)).fetchone()
                existing = json.loads(row[0]) if row else {}
                # Only the review endpoint may append decisions and reviewer evaluations.
                for field in ("review_history", "evaluation_history"):
                    system[field] = existing.get(field, [])
            result = assess_ai_systems(record, self.assets)
            for system in systems:
                db.execute("INSERT OR REPLACE INTO ai_systems VALUES (?, ?)", (system["system_id"], json.dumps(system)))
        self.respond(200, result)

    # End-to-end traceability (SRS M09-04, E07-01) -----------------------------

    def traceability(self, asset_id=None, run_id=None):
        register = self.risk_register()["risks"]
        rows = [r for r in register if (asset_id is None or r["asset_id"] == asset_id)
                and (run_id is None or r["exercise_run_id"] == run_id)]
        org = self.org_controls()
        implements = {}
        for control in org:
            for item in control.get("implements", []):
                implements.setdefault(item["control_id"], []).append({
                    "org_control": control["control_id"], "coverage": item.get("coverage", "full"),
                    "policy_ref": control.get("policy_ref"), "evidence_ref": control.get("evidence_ref"),
                })
        with closing(sqlite3.connect(self.database)) as db:
            reviews = db.execute(
                "SELECT r.report_id, r.clause_id, r.control_id, r.relationship, r.reviewer, c.source, c.payload "
                "FROM mapping_reviews r JOIN compliance_reports c ON c.report_id = r.report_id "
                "JOIN (SELECT report_id, clause_id, control_id, MAX(seq) AS latest "
                "FROM mapping_reviews GROUP BY report_id, clause_id, control_id) chosen ON chosen.latest = r.seq "
                "WHERE r.decision != 'reject' ORDER BY r.seq").fetchall()
            history = db.execute("SELECT asset_id, run_id, trigger, inherent, residual, recorded_at FROM risk_history ORDER BY seq").fetchall()
        clauses = {}
        for report_id, clause_id, control_id, relationship, reviewer, source, payload in reviews:
            cited = next((r["clause"].get("citation") for r in json.loads(payload)["requirements"]
                          if r["clause"]["clause_id"] == clause_id), clause_id)
            clauses.setdefault(control_id, []).append({"clause_id": clause_id, "source": source, "citation": cited, "report_id": report_id,
                                                       "relationship": relationship, "reviewed_by": reviewer})
        nodes, edges, items = {}, [], []

        def node(key, kind, label):
            nodes.setdefault(key, {"id": key, "type": kind, "label": label})
            return key

        for row in rows:
            findings, incidents = self.evidence(row["exercise_run_id"], row["asset_id"])
            finding = next(f for f in findings if f["finding_id"] == row["finding_id"])
            linked = [i for i in incidents if row["finding_id"] in i.get("finding_ids", [])]
            risk = node(row["risk_id"], "risk", f"{row['risk_id']} residual {row['residual_score']}")
            asset = node(row["asset_id"], "asset", f"{row['asset_id']} ({row['criticality_tier']})")
            red = node(f"finding:{finding['finding_id']}", "red_evidence", finding.get("title", finding["finding_id"]))
            edges += [(asset, red, "exploited_by"), (red, risk, "raises")]
            for incident in linked:
                blue = node(f"incident:{incident['incident_id']}", "blue_evidence",
                            f"{incident['incident_id']} {incident.get('residual_status') or ''}".strip())
                edges += [(red, blue, "detected_as"), (blue, risk, "updates_residual")]
            controls = []
            for control_id in row["compliance_drift"]:
                control = self.corpus.controls[control_id]
                c_node = node(control_id, "requirement", f"{control_id} {control['title']}")
                edges.append((c_node, red, "contradicted_by"))
                owners = implements.get(control_id, [])
                for owner in owners:
                    o_node = node(f"org:{owner['org_control']}", "org_control", owner["org_control"])
                    edges.append((c_node, o_node, f"implemented_by ({owner['coverage']})"))
                    if owner["policy_ref"]:
                        edges.append((o_node, node(f"policy:{owner['policy_ref']}", "policy", owner["policy_ref"]), "governed_by"))
                for clause in clauses.get(control_id, []):
                    edges.append((node(f"clause:{clause['report_id']}:{clause['citation']}", "regulatory_clause",
                                       f"{clause['source']} {clause['citation']}"), c_node, clause["relationship"]))
                controls.append({"control_id": control_id, "title": control["title"], "org_controls": owners,
                                 "regulatory_clauses": clauses.get(control_id, [])})
            timeline = [{"at": step.get("t_start"), "event": f"Red step {step['order']}: {step.get('technique', '')}".strip()}
                        for step in finding.get("chain", []) if step.get("t_start")]
            for incident in linked:
                for key, label in (("t_attack_start", "attack start"), ("t_detect", "Blue detected"),
                                   ("t_approve", "containment approved"), ("t_contain", "contained"), ("t_recover", "recovered")):
                    if incident.get(key):
                        timeline.append({"at": incident[key], "event": f"{incident['incident_id']}: {label}",
                                         **({"explanation": xai.describe(incident)["text"]} if key == "t_detect" else {})})
            for a, r, trigger, inherent, residual, at in history:
                if a == row["asset_id"] and r == row["exercise_run_id"]:
                    timeline.append({"at": at, "event": f"GRC risk update after {trigger}: {inherent} -> {residual}"})
            decisions = []
            for treatment in self.list_treatments(row["exercise_run_id"], row["asset_id"]):
                if treatment["current"].get("risk_id") not in (row["risk_id"], row["finding_id"], None):
                    continue
                t_node = node(f"treatment:{treatment['treatment_id']}", "treatment",
                              f"{treatment['treatment_id']} {treatment['current'].get('decision') or ''} "
                              f"{treatment['workflow_state']}".strip())
                edges.append((risk, t_node, "treated_by"))
                for step in treatment["history"]:
                    timeline.append({"at": step["recorded_at"].replace(" ", "T") + "Z" if "T" not in step["recorded_at"]
                                     else step["recorded_at"],
                                     "event": f"{treatment['treatment_id']} {step['status']}"
                                     + (f" by {step.get('approved_by') or step.get('rejected_by')}"
                                        if step.get("approved_by") or step.get("rejected_by") else "")})
                current = treatment["current"]
                decisions.append({"treatment_id": treatment["treatment_id"], "decision": current.get("decision"),
                                  "action": current.get("action"), "workflow_state": treatment["workflow_state"],
                                  "requested_by": current.get("requested_by"),
                                  "approved_by": current.get("approved_by"), "approved_at": current.get("approved_at"),
                                  "rejected_by": current.get("rejected_by"),
                                  "signature_valid": current.get("signature_valid")})
            report = self.report(row["asset_id"], row["exercise_run_id"])
            review = self.review(report)
            aar_node = node(f"aar:{row['asset_id']}:{row['exercise_run_id']}", "after_action",
                            f"AAR {row['exercise_run_id']} ({len(review['policy_update_proposals'])} policy updates)")
            edges.append((risk, aar_node, "reviewed_in"))
            timeline.sort(key=lambda e: e["at"])
            items.append({
                "risk_id": row["risk_id"], "asset_id": row["asset_id"], "exercise_run_id": row["exercise_run_id"],
                "status": row["status"], "inherent_score": row["inherent_score"], "residual_score": row["residual_score"],
                "red_finding": {"finding_id": finding["finding_id"], "title": finding.get("title"),
                                "chain_steps": len(finding.get("chain", []))},
                "blue_incidents": [{"incident_id": i["incident_id"], "residual_status": i.get("residual_status"),
                                    "containment_action": i.get("containment_action"),
                                    "explanation": xai.describe(i)} for i in linked],
                "treatments": row["treatments"], "treatment_decisions": decisions,
                "after_action_summary": {"status": review["status"], "what_to_improve": review["what_to_improve"][:5],
                                         "policy_update_proposals": [x["policy"] for x in review["policy_update_proposals"]],
                                         "corrective_actions": review.get("corrective_actions", [])[:5]},
                "requirements": controls, "timeline": timeline,
                "after_action": f"/api/v1/after-action?asset_id={row['asset_id']}&exercise_run_id={row['exercise_run_id']}",
            })
        return {"items": items, "nodes": list(nodes.values()),
                "edges": [{"from": a, "to": b, "label": label} for a, b, label in dict.fromkeys(edges)]}

    # Unified end-to-end timeline (SRS M09-04, E07-01) --------------------------

    def timeline(self, asset_id=None, run_id=None):
        """One executive timeline per exercise run, assembled from stored records."""
        runs = {}
        for row in self.risk_register()["risks"]:
            if (asset_id is None or row["asset_id"] == asset_id) and (run_id is None or row["exercise_run_id"] == run_id):
                runs.setdefault((row["asset_id"], row["exercise_run_id"]), []).append(row)
        keys = ("asset_id", "exercise_run_id", "trigger", "inherent", "residual", "recorded_at")
        sources = []
        for (asset, exercise), rows in sorted(runs.items()):
            finding_ids = {row["finding_id"] for row in rows}
            findings, incidents = self.evidence(exercise, asset)
            findings = [finding for finding in findings if finding["finding_id"] in finding_ids]
            linked = [{**incident, "explanation": xai.describe(incident)["text"]}
                      for incident in incidents if finding_ids & set(incident.get("finding_ids") or [])]
            history = [dict(zip(keys, row)) for row in self.rows(
                "SELECT asset_id, run_id, trigger, inherent, residual, recorded_at FROM risk_history "
                "WHERE asset_id = ? AND run_id = ? ORDER BY seq", (asset, exercise))]
            report = self.report(asset, exercise)
            statuses = sorted({row["status"] for row in rows})
            sources.append({
                "exercise_run_id": exercise, "asset_id": asset,
                "asset": publish(self.assets[asset]),
                "posture": report.get("posture"),
                "status": statuses[0] if len(statuses) == 1 else "mixed",
                "level": rows[0]["level"],
                "findings": findings, "incidents": linked, "risk_history": history,
                "treatments": [{**payload, "recorded_at": at} for payload, at in (
                    (json.loads(row[0]), row[1]) for row in self.rows(
                        "SELECT payload, recorded_at FROM treatments WHERE asset_id = ? AND run_id = ? ORDER BY seq",
                        (asset, exercise)))],
                "after_action": self.review(report),
            })
        return timeline_view.build(sources)

    # Tamper-evident audit log (SRS M01-06, E04-01) -----------------------------

    def audit(self, path, record):
        token_owner = None
        if self.headers.get("Authorization"):
            try:
                token_owner = self.reviewer(True)
            except PermissionError:
                token_owner = None
        sender = {"findings": "red-team", "incidents": "blue-team"}.get(path.rsplit("/", 1)[-1], "client")
        claimed = record.get("reviewer")
        actor = token_owner or f"{claimed if isinstance(claimed, str) and claimed.strip() else sender} (unauthenticated)"[:200]
        value = self.last_value if isinstance(self.last_value, dict) else {}
        target = next((str(value[k]) for k in ("record_id", "treatment_id", "system_id", "report_id", "audit_id", "asset_id", "clock_id")
                       if k in value), path.rsplit("/", 1)[-1])
        entry = {"at": now(), "actor": str(actor), "authenticated": bool(token_owner),
                 **({"actor_kind": "service"} if token_owner in self.services else {}), "action": f"POST {path}",
                 "target": target, "status": self.last_status, "provenance": record.get("provenance")}
        with closing(sqlite3.connect(self.database)) as db, db:
            audit_chain.append(db, entry)

    def _audit_rows(self):
        with closing(sqlite3.connect(self.database)) as db:
            return db.execute("SELECT seq, entry, prev_hash, hash FROM audit_log ORDER BY seq").fetchall()

    def audit_verify(self, anchor=None):
        return audit_chain.report(self._audit_rows(), anchor)

    def audit_log(self):
        walked = audit_chain.walk(self._audit_rows())
        return {**audit_chain.summary(walked), "entries": walked["entries"]}

    def list_treatments(self, run_id, asset_id):
        query = "SELECT treatment_id, payload, recorded_at FROM treatments WHERE run_id = ?"
        args = [run_id]
        if asset_id is not None:
            query += " AND asset_id = ?"
            args.append(asset_id)
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute(query + " ORDER BY treatment_id, seq", args).fetchall()
        treatments = {}
        directory = self.directory()
        for treatment_id, payload, recorded_at in rows:
            entry = json.loads(payload)
            for prefix, who in (("approval", "approved_by"), ("rejection", "rejected_by")):
                if entry.get(f"{prefix}_signature"):
                    body = json.dumps({k: v for k, v in entry.items() if k != f"{prefix}_signature"}, sort_keys=True)
                    entry["signature_valid"] = directory.verify(entry.get(who), body, entry[f"{prefix}_signature"])
            treatments.setdefault(treatment_id, []).append({**entry, "recorded_at": recorded_at})
        return [
            {"treatment_id": key, "workflow_state": treatment_state(history[-1]), "current": history[-1], "history": history}
            for key, history in treatments.items()
        ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", choices=sorted(asset_rules.INVENTORIES),
                        help="Asset inventory: demo (default) or team; default GRC_ASSET_INVENTORY")
    parser.add_argument("--assets", type=Path, help="Another asset file instead of a named inventory")
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--host", default="127.0.0.1", help="Bind address. Keep loopback outside a container.")
    parser.add_argument("--reviewers", type=Path, help="Legacy: JSON object mapping reviewer IDs to SHA-256 token digests")
    parser.add_argument("--users", type=Path,
                        help="JSON object of users: {name: {token_sha256, roles, assets}} (see auth.py)")
    parser.add_argument("--services", type=Path, default=os.environ.get("GRC_SERVICES_FILE") or None,
                        help="JSON object of service identities for Red and Blue (see auth.py); default GRC_SERVICES_FILE")
    parser.add_argument("--no-seed", action="store_true",
                        help="Do not load the synthetic organizational controls and AI register on first start")
    args = parser.parse_args()
    reviewers = json.loads(args.reviewers.read_text(encoding="utf-8-sig")) if args.reviewers else {}
    if not isinstance(reviewers, dict) or any(
        not name.strip() or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
        for name, digest in reviewers.items()
    ) or len(set(reviewers.values())) != len(reviewers):
        parser.error("Reviewers must have unique SHA-256 token digests and nonempty IDs")
    inventory = args.inventory or os.environ.get("GRC_ASSET_INVENTORY", "").strip().lower() or "demo"
    if args.assets:
        named = [name for name, path in asset_rules.INVENTORIES.items() if path.resolve() == args.assets.resolve()]
        inventory = named[0] if named else "custom"
    elif inventory not in asset_rules.INVENTORIES:
        parser.error(f"GRC_ASSET_INVENTORY must be one of {', '.join(sorted(asset_rules.INVENTORIES))}")
    source = args.assets or asset_rules.INVENTORIES[inventory]
    try:
        assets = load_assets(source)
    except (RecoveryValidationError, ValueError) as exc:
        parser.exit(2, f"error: {source}: {exc}\n")
    init_db(args.db)
    refused = claim_inventory(args.db, inventory)
    if refused:
        parser.exit(2, f"error: {refused}\n")
    proposed = sorted(a for a, profile in assets.items() if profile.get("confirmation") == "proposed")
    print(f"assets: inventory={inventory} loaded={len(assets)}", flush=True)
    if proposed:
        print(f"warning: these records are proposals that the lab owners have not confirmed: {', '.join(proposed)}",
              file=sys.stderr, flush=True)
    corpus = Corpus()
    quarantine = restore_state(args.db, assets, corpus)
    if not args.no_seed:
        seed(args.db)
    users = json.loads(args.users.read_text(encoding="utf-8-sig")) if args.users else {}
    services = services_from_env(os.environ)
    if args.services and Path(args.services).is_file():
        services.update(json.loads(Path(args.services).read_text(encoding="utf-8-sig")))
    elif args.services:
        print(f"warning: {args.services} does not exist; no service identity was loaded from it", file=sys.stderr, flush=True)
    ingest_auth = os.environ.get("GRC_INGEST_AUTH", "").strip().lower() or (
        "required" if users or reviewers or services or args.services else "open")
    try:
        directory = Directory(users, reviewers, services, ingest_auth)
    except ValueError as exc:
        parser.exit(2, f"error: {args.users or args.services or 'identities'}: {exc}\n")
    if ingest_auth == "open":
        print("warning: findings and incidents are accepted WITHOUT a token (development mode). "
              "Do not connect this instance to a shared network.", file=sys.stderr, flush=True)
    elif not services:
        print("warning: no service identity is configured, so Red and Blue cannot submit evidence. "
              "Create them with grc/tools/make_services.py.", file=sys.stderr, flush=True)
    print(f"access: people={directory.mode} evidence={ingest_auth} services={','.join(sorted(services)) or 'none'}", flush=True)
    handler = partial(Handler, assets=assets, database=args.db, reviewers=reviewers, users=users, corpus=corpus,
                      quarantine=quarantine, services=services, ingest_auth=ingest_auth, inventory=inventory)
    check = diagnostics.report()
    print(f"documents: pdf={'ok' if check['pdf_text_extraction'] else 'MISSING'} "
                    f"ocr={'ok' if check['ocr_available'] else 'MISSING'}", flush=True)
    for action in check["actions"]:
        print(f"  action: {action}", file=sys.stderr, flush=True)
    with ThreadingHTTPServer((args.host, args.port), handler) as server:
        print(f"GRC listening on {args.host}:{server.server_port} ({llm.describe()['mode']} mapping)", flush=True)
        server.serve_forever()


ASSET_LOCK = threading.Lock()
_CORPUS = []


def shared_corpus():
    if not _CORPUS:
        _CORPUS.append(Corpus())
    return _CORPUS[0]


if __name__ == "__main__":
    main()
