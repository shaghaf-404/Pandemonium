# Pandemonium SSO gateway

A small, additive single sign-on service for the Red, Blue and GRC consoles.
It issues short-lived RS256 JWTs carrying the E04 business roles and publishes
the matching public key as JWKS.  The apps keep their existing authentication;
the shared verifier is an optional import behind `PANDEMONIUM_SSO_ENABLED`
(default **off**).

## Flow

```text
operator ──POST /auth/login──> SSO gateway ──RS256 JWT──> console
                                      │
                                      └──GET /auth/jwks.json──> public key
console ──Authorization: Bearer <JWT>──> pandemonium_sso.verify ──> identity + roles
```

The same token is accepted by each console's verifier:

| Console | Example required permission | Purpose |
|---|---|---|
| Red | `run_red_engines` | run an authorized Red exercise |
| Blue | `operate_blue` | operate the Blue console |
| GRC | `read_audit` | read the governance audit trail |

Permissions come from the E04 model in
`grc/docs/GRC_RBAC_Role_Model.md`; the console operations are named in
`pandemonium_sso/rbac.py`.  Roles are the four business roles:
`operator`, `analyst`, `ciso`, `auditor`.

## Endpoints

| Method | Path | Description |
|---|---|---|
| `POST` | `/auth/login` | `{"username": "...", "password": "..."}` -> signed JWT |
| `GET` | `/auth/verify` | validate `Authorization: Bearer <JWT>` |
| `GET` | `/auth/me` | caller identity, roles and permissions |
| `GET` | `/auth/jwks.json` | RSA public key as JWKS |
| `GET` | `/.well-known/jwks.json` | JWKS alias |
| `GET` | `/healthz` | container health |

The JWT contains `sub`, `roles`, `iss`, `iat`, `exp` (plus `jti` and the
derived `permissions`).  Tokens default to 900 seconds and are bounded to
60–3600 seconds.  The gateway generates an RSA keypair at startup unless
`PANDEMONIUM_SSO_PRIVATE_KEY` is supplied; private key material is never
written to a file, log or JWKS response.

## Synthetic users

The demo store is in `pandemonium_sso/users.py`.  Passwords are deliberately
synthetic `PDCANARY-*` markers and are not working credentials anywhere.

| User | Role | Password |
|---|---|---|
| `operator-01` | `operator` | `PDCANARY-000000000001` |
| `analyst-01` | `analyst` | `PDCANARY-000000000002` |
| `ciso-01` | `ciso` | `PDCANARY-000000000003` |
| `auditor-01` | `auditor` | `PDCANARY-000000000004` |

Replace them for a local exercise with either:

```bash
export PANDEMONIUM_SSO_USERS='{"alice":{"password":"PDCANARY-000000000099","roles":["operator"]}}'
```

or a JSON file:

```bash
export PANDEMONIUM_SSO_USERS_FILE=/run/secrets/sso-users.json
```

## Run standalone

```bash
cd integration/sso
python -m pip install -e '.[test]'
export PANDEMONIUM_SSO_ISSUER=http://localhost:8080
python -m pandemonium_sso
```

Then:

```bash
curl -s http://localhost:8080/healthz

TOKEN=$(curl -s -X POST http://localhost:8080/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"ciso-01","password":"PDCANARY-000000000003"}' \
  | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

curl -s http://localhost:8080/auth/me -H "Authorization: Bearer $TOKEN"
curl -s http://localhost:8080/auth/jwks.json
```

## Run with Docker Compose

The service is in the top-level compose file under the `sso` profile:

```bash
docker compose --profile sso up -d --build sso
curl -s http://127.0.0.1:8080/healthz
```

Inside the stack the issuer is `http://sso:8080`; the gateway joins the shared
`pandemonium` default network.  It publishes only on host loopback by default.

## Opt-in verifier

The verifier is framework-agnostic:

```python
from pandemonium_sso.verify import TokenVerifier, authenticate

verifier = TokenVerifier.from_env()  # uses PANDEMONIUM_SSO_JWKS_URL or PUBLIC_KEY
identity = authenticate(
    request.headers, verifier,
    required_permissions=("read_audit",),
)
```

FastAPI hosts can attach the optional middleware:

```python
from pandemonium_sso.verify import install_fastapi_middleware

# Returns False and does nothing unless PANDEMONIUM_SSO_ENABLED is true.
install_fastapi_middleware(app, required_permissions=("read_blue_console",))
```

For a function-based handler, use the decorator:

```python
from pandemonium_sso.verify import require_roles

@require_roles("ciso", verifier=verifier)
def approve(headers, sso_identity=None):
    ...
```

The flag defaults to off:

```bash
export PANDEMONIUM_SSO_ENABLED=false   # existing app behavior unchanged
export PANDEMONIUM_SSO_ENABLED=true    # validate the token and enforce the hook
export PANDEMONIUM_SSO_JWKS_URL=http://sso:8080/auth/jwks.json
```

Do not remove an app's current auth.  SSO is an additional gate; when the flag
is off, the app must behave exactly as before.

### Wiring each console

The three consoles keep their own auth and import only this verifier:

* **Blue (FastAPI)** — call `install_fastapi_middleware(app, required_permissions=("operate_blue",))`
  inside its app factory, guarded by `if os.getenv("PANDEMONIUM_SSO_ENABLED", "").lower() in {"1", "true", "yes", "on"}:`.
* **GRC (stdlib HTTP)** — call `optional_identity(headers)` at the edge and map
  the resulting E04 permission (`read_grc`, `write_grc`) onto the existing
  `Directory` decision.  Keep the existing bearer-token path for GRC's own users.
* **Red (CLI)** — call `optional_identity(headers)` only for a future interactive
  console; Red's CLI execution path is unchanged and does not require a token.

The package is deliberately not imported by an app while the flag is off.

## Viva demo script

1. Start the service: `python -m pandemonium_sso` (or `docker compose --profile sso up -d --build sso`).
2. Show `GET /healthz` and `GET /auth/jwks.json`; point out there is no private key in the response.
3. Log in as `ciso-01`, then call `/auth/me`; show `roles: ["ciso"]` and the permission list.
4. Log in as `auditor-01`; show `/auth/me` has `read_audit` but not `approve_policy`.
5. Use the **same** `ciso-01` token against the shared verifier with `run_red_engines`, `operate_blue`, and `read_audit`; all three pass.
6. Use the auditor token for `run_red_engines`; show `AuthorizationError` with status `403`.
7. Tamper with one JWT character, or present an expired token; show `401`.
8. Set `PANDEMONIUM_SSO_ENABLED=false` and show a decorated app route behaves exactly as before.

## Tests

```bash
cd integration/sso
python -m pytest -q tests
```

The tests cover login, JWT claims, valid/invalid verification, tampered,
expired and wrong-issuer tokens, JWKS-only verification, RBAC 403, the opt-in
default, and a cross-app test that uses one token as Red, Blue and GRC would.
