# ADR-004: Bearer tokens stored as digests, six roles, signed approvals

- Status: accepted
- Date: 2026-12-23
- Context files: `grc/auth.py`, `grc/server.py`, `grc/tools/make_users.py`, `grc/tests/test_rbac.py`

## Context

M11-03 requires that risk acceptance and policy exceptions stay in `PENDING_CISO_APPROVAL` until an authorized,
authenticated reviewer approves them with a written reason, that the requester cannot approve, and that the record is
tamper-evident. E04 asks for six roles. The lab has no identity provider, and Red and Blue post evidence without tokens.

## Decision

- Users are defined in a JSON file passed with `--users`: user ID, SHA-256 digest of the token, roles, and for risk
  owners the assets they own. Raw tokens are never stored; `tools/make_users.py` generates them and prints them once.
- Roles: `ciso`, `risk_owner`, `compliance_officer`, `auditor`, `administrator`, `viewer`, mapped to named permissions.
- Two modes. *Open lab* (no users file): reads and ordinary writes need no token, but reviewed decisions
  (accept, transfer, avoid, policy exceptions) can never be approved, because nobody holds the permission.
  *Enforced* (users file present): every human decision needs a token with a permitted role.
- Evidence ingestion (`/findings`, `/incidents`) stays open on loopback, as the shared contracts assume.
- Approvals are signed with HMAC-SHA256 keyed by the approver's token digest, over a canonical form of the decision record. The signature
  is verified on every read (`signature_valid`). Server-set fields (`approved_by`, `approved_at`, signatures) are dropped
  from client input, so they cannot be forged.
- Every write goes to a hash-chained audit log with the authenticated actor.

## Consequences

- Works without an external IdP; the older `--reviewers` file keeps working.
- Token rotation means regenerating the users file and restarting GRC.
- HMAC keyed by a digest proves which configured user approved, but it is not a PKI signature; a production system
  would use an IdP and asymmetric keys. Recorded in `GRC_Limitations.md`.
