# GRC unified RBAC role model (E04-01, M11-03, M01-06)

This document defines the four business roles that the platform presents across the
three portals — Operator, Analyst, CISO and Auditor — and how GRC implements them
with bearer tokens, the six internal roles in `grc/auth.py`, and the hash-chained
audit log.

GRC is the system of record for decisions. Red and Blue run their own services and
keep their own operator accounts; GRC never accepts a decision from them, only
evidence. The role names below are the shared vocabulary that the integration layer
uses when it maps an authenticated person from any portal onto a GRC action.

## Business roles

| Business role | Purpose | Typical people |
|---|---|---|
| **Operator** | Runs and maintains the platform: assets, users, integrations, recovery plans, and evidence ingestion health. Does not decide risk. | Platform administrator, Red operator, Blue operator |
| **Analyst** | Investigates evidence and prepares decisions: risk analysis, treatment proposals, compliance mapping, AI reviews, incident and AAR analysis. Routes decisions to the CISO. | Risk analyst, compliance officer, threat analyst, incident responder |
| **CISO** | Owns risk acceptance and the governance record: approves treatments, risk acceptance, transfer and avoidance, policies, notifications and AI system reviews. Separation of duties applies. | CISO, deputy CISO |
| **Auditor** | Reads everything and proves integrity. Never writes a decision. Verifies the audit chain and exports it. | Internal audit, external assessor, regulator liaison |

## Mapping to GRC internal roles

The four business roles are a presentation layer; `grc/auth.py` keeps six fine-grained
roles so that a permission can be granted without inventing a new account type.

| GRC role | Business role | Permissions granted |
|---|---|---|
| `administrator` | Operator | `manage_assets`, `manage_recovery`, `manage_ai_registry`, `propose_treatment`, `upload_documents`, `read_audit` |
| `risk_owner` | Operator (asset scope) + Analyst | `approve_risk_decision`, `approve_treatment`, `propose_treatment`, `confirm_threats`, `manage_recovery` — restricted to the assets named in `assets` |
| `compliance_officer` | Analyst | `review_compliance`, `propose_treatment`, `upload_documents`, `draft_policy`, `manage_ai_registry`, `review_ai_system`, `approve_notification`, `confirm_threats` |
| `ciso` | CISO | every decision permission: `approve_risk_decision`, `approve_treatment`, `propose_treatment`, `review_compliance`, `upload_documents`, `draft_policy`, `approve_policy`, `manage_ai_registry`, `review_ai_system`, `approve_notification`, `confirm_threats`, `manage_recovery`, `read_audit` |
| `auditor` | Auditor | `read_audit` |
| `viewer` | any (read-only) | none; read endpoints stay open in both modes |

Permission names are defined once in `PERMISSIONS` in `grc/auth.py`; the OpenAPI document
is generated from the same server tables, so a role change cannot leave the API
documentation stale.

## Enforcement modes

* **Open lab** (no users and no services): reads and evidence ingestion work without a token, on one development computer only.
  Reviewed decisions (`accept`, `transfer`, `avoid`, policy approval, notification
  approval) always require an authenticated role, so a demo cannot approve its own risk.
* **Enforced** (any user in `--users`): every human decision requires a bearer token
  whose user holds a permitted role.

Evidence from Red and Blue has its own setting, `GRC_INGEST_AUTH`. As soon as a user or a service is configured, findings
and incidents need the token of a service identity (`svc-red`, `svc-blue`) or of an administrator. Services are not people:
they hold no role and cannot decide anything. See [GRC_Service_Authentication.md](GRC_Service_Authentication.md).

Tokens are stored only as SHA-256 digests; `grc/tools/make_users.py` generates the file
and prints raw tokens once. Approvals are HMAC-SHA256 signed with the approver's token
digest and verified on read (`signature_valid`).

## Evidence that a role model is enforced

1. `GET /api/v1/whoami` returns the authenticated user, roles, owned assets and the
   permissions those roles grant.
2. Every successful write, and every refusal of a known user or service, appends one entry to
   `audit_log` with the actor and whether the call was authenticated. A caller without the right role
   receives 403 before any record is stored. Unknown callers are written to the server log only.
3. `GET /api/v1/audit-log` returns the chain with per-entry `intact` flags and a
   `first_broken` locator; `GET /api/v1/audit-log/verify` returns `OK` or the first
   broken link, and `?anchor=<saved head hash>` also finds a log that was cut at the end.
4. `grc/tests/test_rbac.py` exercises every role/permission pair, and
   `grc/tests/test_audit_chain.py` exercises append, tamper detection and the
   append-only storage triggers.

## Separation of duties

* The requester of a treatment cannot approve it: the approver is taken from the token,
  never from the request body, and server-set fields are stripped from client input.
* A `risk_owner` can only decide on the assets listed in their user record.
* The Auditor can read the log but cannot create, approve or modify records.
* The CISO is the only role that can approve a policy version.
