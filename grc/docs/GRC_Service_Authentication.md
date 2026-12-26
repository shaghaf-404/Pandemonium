# Service authentication for Red and Blue evidence (M01-04, M01-05, E04)

Findings and incidents change risk scores, so GRC must know who sends them. This page explains the two service identities, how to
create and replace their tokens, and what the clients need. People and their roles are described in
[GRC_RBAC_Role_Model.md](GRC_RBAC_Role_Model.md).

## Who may do what

| Identity | `POST /findings` | `POST /incidents` | Everything else that writes |
|---|---|---|---|
| `svc-red` | Yes | 403 | 403 |
| `svc-blue` | 403 | Yes | 403 |
| Administrator (person) | Yes, for manual correction | Yes, for manual correction | By role |
| Any other person | 403 | 403 | By role |
| No token or an invalid token | 401 | 401 | 403 |

A service has no human role. It cannot approve, import assets, upload documents, read the audit log or change settings. GRC refuses to
start when a service file asks for any other permission, or when a service shares a name or a token with a person.

Reading asset profiles (`GET /assets/profile`) needs no token, as before.

## Modes

| `GRC_INGEST_AUTH` | Effect | Use |
|---|---|---|
| `required` | A service token is needed. Without configured services, all evidence is refused | Every shared or demonstrated instance |
| `open` | Evidence is accepted without a token. A wrong token is still refused | One isolated development computer |
| empty | `required` when any user, reviewer or service is configured; otherwise `open` | Default |

`open` never happens quietly: the server prints a warning at start, `GET /health` reports `ingest_auth`, and the overview page shows it.
A services file that is named but missing does not open the endpoints. `compose.rbac.yml`, which `setup-demo.sh` uses, sets `required`.

**The root `docker-compose.yml` starts GRC in development mode**, because Red and the orchestrator do not send a token yet. Blue does, from `PANDEMONIUM_GRC_TOKEN`. Add
`-f grc/compose.rbac.yml` when all of them do. Until then, do not publish that stack on a shared network.

## Create the identities

With Docker, `bash grc/setup-demo.sh` creates them once and saves the raw tokens in `~/.grc-demo/service-tokens.txt`, readable by you only.
Existing tokens are never replaced. By hand:

```bash
umask 077
python grc/tools/make_services.py grc/var/services.json > ~/grc-service-tokens.txt
python grc/server.py --db grc/var/grc.sqlite3 --users grc/var/users.json --services grc/var/services.json
```

`services.json` holds SHA-256 digests only and `grc/var/` is ignored by Git. Give each team only its own token, over a private channel. Never
put a raw token in the repository, in an `.env` file that is shared, in a chat or in a screenshot.

Other ways to configure the same thing: `GRC_SERVICES_FILE` for the path (a mounted Docker secret works, if the container's user 10001 can read
it), or the digests alone in `GRC_RED_SERVICE_TOKEN_SHA256` and `GRC_BLUE_SERVICE_TOKEN_SHA256`.

An optional `expires_at` (ISO 8601 with a time zone) ends a token by itself.

## Replace a token

```bash
python grc/tools/make_services.py grc/var/services.json --rotate svc-red   # new token; the old one still works
# restart GRC, give the new token to the client, check that it works
python grc/tools/make_services.py grc/var/services.json --retire svc-red   # the old token stops working
# restart GRC
```

In Docker, prefix the tool with `docker compose -p grc -f grc/docker-compose.yml -f grc/compose.rbac.yml exec -T grc`, use `/data/services.json`,
and restart with `docker compose ... restart grc`. After a leak, run both steps at once.

## What GRC checks, in order

1. Body size (1 MiB). 2. Identity and permission, before the body is parsed. 3. JSON and contract schema. 4. Repeats: an identical record is
200 and changes nothing, a changed one is 409. 5. Storage and audit.

Accepted records and refusals of a known identity are written to the audit log with the service name (`actor_kind: service`). Unknown callers
appear only in the server log, so they cannot fill the audit log. Tokens and `Authorization` headers are never written anywhere.

**Replay.** A captured request that is sent again is a repeat: it returns 200 and changes nothing, or 409 if it was changed. There is no nonce or
request signature, so whoever holds a token can still send *new* records as that service.

## What this does not protect

A token sent over plain HTTP can be read by anyone who can capture the traffic. Authentication alone does not protect it.

- On one computer the traffic stays on the loopback address or a Docker bridge.
- In the EVE-NG lab the link is plain HTTP inside the lab networks and, later, inside the encrypted team VPN. Traffic on a mirrored port can be
  read by the IDS host. This is accepted for synthetic data only. Replace the tokens after a shared exercise.
- Any other network needs TLS: put a reverse proxy with a certificate in front of GRC and keep port 8765 on loopback. This is not part of the project.

There is no rate limit. FW-CTRL and CTRL-GRC limit the port and address in the lab.

## Compatibility plan

Paths, bodies and all earlier answers stay the same. The new answers are 401 and 403. No Red or Blue file was changed.

| Step | Owner | Action | Effect if skipped |
|---|---|---|---|
| 1 | GRC | Create both identities and hand over the tokens | Evidence is refused in `required` mode |
| 2a | Red, Blue | Preferred: send `Authorization: Bearer <token>` from a private setting | Use 2b |
| 2b | Red, Blue | Without a code change: run `grc/tools/evidence_relay.py` on the client's computer and point the client at it | 401 on every record |
| 3 | Integration owner | The orchestrator and any script that posts evidence need the same header | Its rounds fail with 401 |
| 4 | All | One joint rehearsal in `required` mode, then use `compose.rbac.yml` with the root stack | The root stack stays in development mode |

The relay listens on 127.0.0.1 only, passes reads and the two evidence calls, and nothing else. A web page open on the same computer cannot use it: a request
with an `Origin` header, another `Host` than loopback, or a body that is not `application/json` gets 403:

```bash
GRC_SERVICE_TOKEN_FILE=~/.grc/svc-blue.token python grc/tools/evidence_relay.py --grc http://192.168.100.40:8765 --port 8770
```

A client inside a container cannot reach the relay on the host's loopback address. In that case run the relay in the client's network
namespace (`docker run --network container:<client>`) or use step 2a.

Details for each team: [Blue](handoff/Blue_Evidence_and_XAI_Handoff.md), [Red](handoff/Red_Interoperability_Handoff.md).

GRC itself refuses a POST from a page of another web site with 403 when the request has no token. This protects open development mode, where
evidence needs no token. In that mode open the dashboard by `localhost` or an IP address, not by another host name.

Tests: `test_service_auth.py` (24), `test_demo.py`, and a Docker run in [GRC_Test_Report.md](GRC_Test_Report.md).
