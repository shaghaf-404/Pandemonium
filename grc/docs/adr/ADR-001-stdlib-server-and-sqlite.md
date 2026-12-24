# ADR-001: Keep the standard-library HTTP server and SQLite

- Status: accepted
- Date: 2026-12-23
- Context files: `grc/server.py`, `grc/requirements.txt`

## Context

GRC started as a single Python process using `http.server.ThreadingHTTPServer` and SQLite, with `jsonschema` as the only
runtime dependency. The SRS completion work added RBAC, document ingestion, RAG, FinOps metering, OpenAPI and a larger
dashboard. A framework (FastAPI, Flask) would give routing, OpenAPI generation and dependency injection.

The brief asks us to preserve working features, not rewrite the project, and keep backward compatibility with Red and Blue.
The lab runs on student laptops (often Windows, often offline) and in a small container.

## Decision

Keep the standard-library server and SQLite. Add only `pypdf` at runtime (text extraction for optional Arabic source documents).
Generate the OpenAPI document from one operations table in `openapi.py` and test that every route the server
handles appears in it, instead of relying on a framework to infer it.

## Consequences

- Install stays `pip install -r grc/requirements.txt` (two packages); the server starts in under a second.
- Routing is a hand-written `if/elif` chain. The `test_every_route_is_documented` test keeps the spec and the code in step.
- SQLite serialises writes. That is fine for one exercise at a time; the audit write was moved before the HTTP
  response to remove a race found by the tests (`disk I/O error` under load).
- No async job queue: large PDFs are processed in the request (page by page, with limits). Listed in `GRC_Limitations.md`.
