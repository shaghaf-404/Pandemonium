"""OpenAPI 3.0 description of the GRC API, built from one table so it cannot drift.

The cross-course contracts (asset profile, finding, incident, treatment) are
embedded from contracts/schemas and red/schemas, the same files the server
validates against. ``tests/test_openapi.py`` fails if an endpoint the server
routes is missing here.

    python grc/openapi.py > grc/docs/openapi.yaml
"""

import copy
import json
import sys
from pathlib import Path

from auth import SERVICE_PERMISSIONS

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_FILES = {
    "AssetProfile": ROOT / "grc/schemas/asset_profile.strict.schema.json",
    "Finding": ROOT / "red/schemas/finding.schema.json",
    "Incident": ROOT / "contracts/schemas/incident.schema.json",
    "Treatment": ROOT / "contracts/schemas/treatment.schema.json",
}
COMMON = ROOT / "contracts/schemas/common.schema.json"
XAI = ROOT / "grc/schemas/xai_explanation.schema.json"

# (method, path, tag, summary, permission, request body schema or None, query parameters)
OPERATIONS = [
    ("get", "/api/v1/assets/profile", "M01 Integration", "API-01: asset profiles (one with asset_id, all without)", None, None, ["asset_id"]),
    ("post", "/api/v1/assets/profile", "M01 Integration", "Publish a new asset profile version (BIA invariant enforced)", "manage_assets", "AssetProfile", []),
    ("post", "/api/v1/assets/import", "M01 Integration", "All-or-nothing import of asset profiles", "manage_assets", {"type": "object", "required": ["assets"], "properties": {"assets": {"type": "array", "items": {"$ref": "#/components/schemas/AssetProfile"}}}}, []),
    ("post", "/api/v1/findings", "M01 Integration", "API-03: verified finding (JSON) or Red SARIF 2.1.0 log; unverified findings get 422", "submit_findings", {"oneOf": [{"$ref": "#/components/schemas/Finding"}, {"$ref": "#/components/schemas/SarifLog"}]}, []),
    ("post", "/api/v1/incidents", "M01 Integration", "API-04: Blue incident with timeline and containment status, with an optional xai_explanation", "submit_incidents", "IncidentWithExplanation", []),
    ("get", "/api/v1/incidents", "M01 Integration", "Incident details with Blue's explanation", None, None, ["asset_id", "exercise_run_id"]),
    ("get", "/api/v1/whoami", "Identity", "Current user, roles and permissions", None, None, []),
    ("get", "/api/v1/audit-log", "Identity", "Hash-chained audit log with integrity check", "read_audit (when users are configured)", None, []),
    ("get", "/api/v1/audit-log/verify", "Identity", "E04-01: append-only chain verifier; OK or the first broken link; anchor is a head hash saved earlier outside GRC, which reveals a cut tail", "read_audit (when users are configured)", None, ["anchor"]),
    ("get", "/api/v1/health", "Operations", "Storage, LLM, corpus and auth health", None, None, []),
    ("get", "/api/v1/ai/status", "E06 AI", "AI state, model, latency, fallback, tokens (probe=1 checks the endpoint)", None, None, ["probe"]),
    ("get", "/api/v1/ai/quality-gates", "E06 AI", "E06-01: release quality gate configuration, pass/fail history and recorded provider degradations", None, None, []),
    ("get", "/api/v1/diagnostics", "Operations", "PDF and OCR availability, installed languages, dependency versions", None, None, []),
    ("get", "/api/v1/finops", "E05 FinOps", "E05-01: LLM usage, estimated costs, latency, unit economics per module/run and budget-vs-actual", None, None, []),
    ("get", "/api/v1/frameworks", "M08 Knowledge base", "Pre-loaded frameworks with version, coverage and source", None, None, []),
    ("get", "/api/v1/frameworks/controls", "M08 Knowledge base", "Controls of one framework", None, None, ["framework"]),
    ("get", "/api/v1/crosswalk", "M09 Mapping", "Reviewed links between frameworks", None, None, ["control_id", "framework"]),
    ("post", "/api/v1/compliance/map", "M08 Ingestion", "Upload text or a base64 PDF; extract, cite, map, detect conflicts, index", "upload_documents", {"type": "object", "required": ["source"], "properties": {"source": {"type": "string"}, "text": {"type": "string"}, "pdf_base64": {"type": "string"}, "frameworks": {"type": "array", "items": {"type": "string"}}, "synthetic": {"type": "boolean"}, "top_k": {"type": "integer", "minimum": 1, "maximum": 10}}}, []),
    ("get", "/api/v1/documents", "M08 Ingestion", "Ingested documents with versions and duplicate tracking", None, None, []),
    ("get", "/api/v1/compliance/reports", "M09 Mapping", "Mapping reports (one with report_id) with review history", None, None, ["report_id"]),
    ("post", "/api/v1/compliance/ask", "M08 Ingestion", "Grounded question answering with citations or insufficient_evidence", None, {"type": "object", "required": ["question"], "properties": {"question": {"type": "string"}, "frameworks": {"type": "array", "items": {"type": "string"}}, "sources": {"type": "array", "items": {"type": "string"}}, "exercise_run_id": {"type": "string"}, "incident_id": {"type": "string"}}}, []),
    ("post", "/api/v1/compliance/reviews", "M09 Mapping", "Human decision on a proposed mapping or a crosswalk link", "review_compliance", None, []),
    ("post", "/api/v1/compliance/conflicts/review", "E03 Conflicts", "Human decision on a detected conflict", "review_compliance", {"type": "object", "required": ["report_id", "conflict_id", "decision", "rationale"], "properties": {"report_id": {"type": "string"}, "conflict_id": {"type": "string"}, "decision": {"type": "string", "enum": ["confirmed_conflict", "not_a_conflict", "resolved_by_exception", "escalated_to_legal", "accepted_with_mitigation"]}, "rationale": {"type": "string"}}}, []),
    ("post", "/api/v1/compliance/gaps", "M09 Mapping", "Coverage and satisfies-one-not-the-other gaps", None, None, []),
    ("get", "/api/v1/org-controls", "M09 Mapping", "Organizational controls", None, None, []),
    ("post", "/api/v1/org-controls", "M09 Mapping", "Store organizational controls", "manage_assets", None, []),
    ("get", "/api/v1/traceability", "M09 Mapping", "Clause -> control -> policy -> Red/Blue evidence -> risk -> treatment -> AAR", None, None, ["asset_id", "exercise_run_id"]),
    ("get", "/api/v1/timeline", "E07 Traceability", "E07-01: one executive timeline per exercise run (asset -> finding -> incident -> containment -> residual risk -> AAR) with the before/after risk delta", None, None, ["asset_id", "exercise_run_id"]),
    ("get", "/api/v1/policies", "M08 Policies", "Latest version of each generated policy", None, None, []),
    ("post", "/api/v1/policies/generate", "M08 Policies", "Generate a versioned policy -> standard -> SOP hierarchy", "draft_policy", None, []),
    ("post", "/api/v1/policies/approve", "M08 Policies", "CISO approval or rejection of a policy version (signed)", "approve_policy", None, []),
    ("get", "/api/v1/ai-systems", "M08 AI governance", "Assessment of the stored AI register", None, None, []),
    ("post", "/api/v1/ai-systems", "M08 AI governance", "Store AI systems and assess them", "manage_ai_registry", None, []),
    ("post", "/api/v1/ai-systems/assess", "M08 AI governance", "Assess AI systems without storing them", None, None, []),
    ("post", "/api/v1/ai-systems/review", "M08 AI governance", "Record a review decision and evaluation", "review_ai_system", None, []),
    ("get", "/api/v1/risk", "M10 Risk", "Risk for an asset and run with the chosen method", None, None, ["asset_id", "exercise_run_id", "method", "acceptance_threshold"]),
    ("get", "/api/v1/risk-methods", "M10 Risk", "Every scoring method with its parameters", None, None, []),
    ("get", "/api/v1/risk-register", "M10 Risk", "Risk register with status and treatments", None, None, []),
    ("get", "/api/v1/risk-history", "M10 Risk", "Scores after every recorded event", None, None, ["asset_id"]),
    ("post", "/api/v1/threat-model", "M10 Risk", "Dependency graph, SPOF, STRIDE (rule-based; ai_assist for LLM)", None, None, []),
    ("post", "/api/v1/threat-model/review", "M10 Risk", "Confirm or reject a suggested threat", "confirm_threats", None, []),
    ("get", "/api/v1/treatments", "M11 Treatment", "Treatments of a run with history and signature checks", None, None, ["exercise_run_id", "asset_id"]),
    ("post", "/api/v1/treatments", "M11 Treatment", "Propose, approve, reject, apply or roll back a treatment", "approve_risk_decision / approve_treatment for decisions", "Treatment", []),
    ("post", "/api/v1/treatments/optimize", "M11 Treatment", "Exact knapsack portfolio within a budget", None, None, []),
    ("get", "/api/v1/optimizer-runs", "M11 Treatment", "Recent optimizer results", None, None, []),
    ("post", "/api/v1/bia", "M12 Resilience", "BIA report; proposed objectives must satisfy RTO + WRT <= MTD", None, None, []),
    ("post", "/api/v1/recovery", "M12 Resilience", "Compare recovery site options", None, None, []),
    ("get", "/api/v1/recovery-plans", "M12 Resilience", "Stored recovery plans", None, None, ["asset_id"]),
    ("post", "/api/v1/recovery-plans", "M12 Resilience", "Create or update a validated recovery plan", "manage_recovery", None, []),
    ("post", "/api/v1/sla/audit", "M12 Resilience", "Audit a supplier SLA (base64 PDF or text) against the asset's RTO and RPO", "upload_documents", {"type": "object", "required": ["asset_id", "source"], "properties": {"asset_id": {"type": "string"}, "source": {"type": "string"}, "text": {"type": "string"}, "pdf_base64": {"type": "string"}, "synthetic": {"type": "boolean"}}}, []),
    ("get", "/api/v1/sla/audits", "M12 Resilience", "Stored SLA audits with findings and review status", None, None, []),
    ("post", "/api/v1/sla/review", "M12 Resilience", "Human decision on one SLA finding", "review_compliance", {"type": "object", "required": ["audit_id", "finding_id", "decision", "rationale"], "properties": {"audit_id": {"type": "string"}, "finding_id": {"type": "string"}, "decision": {"type": "string", "enum": ["confirmed", "dismissed", "raised_with_supplier"]}, "rationale": {"type": "string"}, "reviewer": {"type": "string"}}}, []),
    ("post", "/api/v1/continuity", "M12 Resilience", "Single SLA clause check, notification drafts and escalation", None, None, []),
    ("get", "/api/v1/breach-clocks", "M12 Resilience", "Statutory breach clocks with time left", None, None, []),
    ("post", "/api/v1/breach-clocks", "M12 Resilience", "Create a clock or approve, record or close a notice", "approve_notification", None, []),
    ("get", "/api/v1/after-action", "M12 Resilience", "Structured after-action review", None, None, ["asset_id", "exercise_run_id", "mttd_sec", "mttc_sec", "mttr_sec", "narrate"]),
    ("get", "/api/v1/openapi.json", "Operations", "This document", None, None, []),
]
QUERY_REQUIRED = {"asset_id": False, "exercise_run_id": False, "framework": True}


def convert(schema, prefix):
    """Draft-07 JSON Schema to an OpenAPI 3.0 schema object."""
    schema = copy.deepcopy(schema)

    def walk(node):
        if isinstance(node, dict):
            node.pop("$schema", None)
            node.pop("$id", None)
            if "const" in node:
                node["enum"] = [node.pop("const")]
            if isinstance(node.get("type"), list):  # draft-07 ["string", "null"] -> OpenAPI 3.0 nullable
                types = [t for t in node["type"] if t != "null"]
                if len(types) < len(node["type"]):
                    node["nullable"] = True
                node["type"] = types[0] if len(types) == 1 else "string"
            if isinstance(node.get("enum"), list) and None in node["enum"]:
                node["enum"] = [v for v in node["enum"] if v is not None]
                node["nullable"] = True
            if "$ref" in node and "common.schema.json#/definitions/" in node["$ref"]:
                node["$ref"] = "#/components/schemas/Common_" + node["$ref"].rsplit("/", 1)[-1]
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(schema)
    schema.pop("definitions", None)
    return schema


def build():
    common = json.loads(COMMON.read_text(encoding="utf-8"))
    schemas = {f"Common_{name}": convert(value, "Common") for name, value in common.get("definitions", {}).items()}
    for name, path in SCHEMA_FILES.items():
        schemas[name] = convert(json.loads(path.read_text(encoding="utf-8")), name)
    schemas["XaiExplanation"] = convert(json.loads(XAI.read_text(encoding="utf-8")), "XaiExplanation")
    schemas["IncidentWithExplanation"] = {"allOf": [{"$ref": "#/components/schemas/Incident"}, {
        "type": "object", "properties": {"xai_explanation": {"oneOf": [
            {"$ref": "#/components/schemas/XaiExplanation"}, {"type": "string", "minLength": 1}]}}}],
        "description": "The shared incident contract plus GRC's optional explanation. Older records without it stay valid."}
    schemas["SarifLog"] = {"type": "object", "required": ["version", "runs"],
                           "properties": {"version": {"type": "string", "enum": ["2.1.0"]},
                                          "runs": {"type": "array", "items": {"type": "object"}}},
                           "description": "SARIF 2.1.0 as written by red/pandemonium_red/report.py; finding fields in result.properties"}
    schemas["Error"] = {"type": "object", "required": ["error"], "properties": {
        "error": {"type": "string"}, "code": {"type": "string"}, "reference": {"type": "string"},
        "violations": {"type": "array", "items": {"type": "object"}}, "invalid": {"type": "array", "items": {"type": "object"}}}}
    paths = {}
    for method, path, tag, summary, permission, body, params in OPERATIONS:
        op = {"tags": [tag], "summary": summary, "operationId": f"{method}_{path.strip('/').replace('/', '_').replace('-', '_')}",
              "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": {"type": "object"}}}}}}
        if method == "post":
            op["responses"].update({
                "201": {"description": "Created"},
                "403": {"description": "Not authorized for this action", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
                "409": {"description": "Conflicts with stored state (duplicate with different content, invalid transition)", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
                "422": {"description": "Malformed JSON or validation failure (structured violations)", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
            })
            schema = {"$ref": f"#/components/schemas/{body}"} if isinstance(body, str) else body or {"type": "object"}
            op["requestBody"] = {"required": True, "content": {"application/json": {"schema": schema}}}
        else:
            op["responses"]["404"] = {"description": "Unknown asset or record", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}
        op["responses"]["503"] = {"description": "Storage unavailable (safe message with a reference)", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}
        if params:
            op["parameters"] = [{"name": p, "in": "query", "required": QUERY_REQUIRED.get(p, False),
                                 "schema": {"type": "string"}} for p in params]
        if permission:
            op["security"] = [{"bearerAuth": []}]
            op["x-required-permission"] = permission
        if permission in SERVICE_PERMISSIONS:
            op["security"] = [{"serviceToken": []}, {}]
            op["description"] = ("A service identity with this permission, or an administrator. A token is needed unless the "
                                 "server runs in open development mode (health.ingest_auth = open).")
            op["responses"]["401"] = {"description": "Token missing, unknown, revoked or expired (WWW-Authenticate: Bearer)",
                                      "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}
        paths.setdefault(path, {})[method] = op
    return {
        "openapi": "3.0.3",
        "info": {"title": "Pandemonium GRC API (CNC 419)", "version": "1.0.0",
                 "description": "Governance, risk and compliance subsystem. Synthetic data only. Loopback by default. "
                                "Authorization: bearer token whose SHA-256 digest is configured with --users; "
                                "see grc/auth.py for roles and permissions."},
        "servers": [{"url": "http://127.0.0.1:8765"}],
        "components": {"schemas": schemas, "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"},
            "serviceToken": {"type": "http", "scheme": "bearer",
                             "description": "Token of a service identity (grc/docs/GRC_Service_Authentication.md)"}}},
        "paths": paths,
    }


if __name__ == "__main__":
    import yaml  # only needed to write the YAML file
    yaml.safe_dump(build(), sys.stdout, sort_keys=False, allow_unicode=True, width=120)
