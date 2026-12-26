# ADR-006: Separate service identities for evidence

- Status: accepted by GRC; Red and Blue must adopt the header
- Date: 2026-12-26
- Context files: `grc/auth.py`, `grc/server.py`, `grc/tools/make_services.py`, `grc/tools/evidence_relay.py`

## Context

Findings and incidents change risk, but any caller who reached the port could send them. The shared contracts say nothing about sign-in, and the
existing Red and Blue clients send no token.

## Decision

- Two service identities, separate from people, with one permission each. A service can never hold a human role.
- The check runs before the body is parsed. Unknown callers get 401, known callers without the permission 403.
- Sign-in for evidence is required as soon as any user or service is configured. Open mode must be chosen, and is shown in the log, the API and the page.
- Bearer tokens with stored digests, like the existing user tokens. Two digests may be valid during a replacement.
- The body and paths of the contract stay the same. A small loopback relay lets an unchanged client work.

## Alternatives

Mutual TLS or signed requests would also protect the token on the network and against misuse of a stolen one. They need certificates or code in all
three parts, which the team cannot add and test before the submission.

## Consequences

An existing sign-in setup refuses Red and Blue until they send a token. The lab link stays plain HTTP, so a captured token can be used until it is replaced.
