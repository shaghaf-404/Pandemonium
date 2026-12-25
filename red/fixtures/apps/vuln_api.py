"""Deterministic synthetic mobile backend for the API engine (SRS M02-05).

Two profiles share one small REST/GraphQL service:

* ``vulnerable`` — object reads ignore ownership (BOLA), GraphQL object lookups and
  the admin mutation ignore authorization, JWT validation skips ``exp``/``nbf``/
  ``iss``/``aud`` and accepts ``alg: none``, and ``/debug/config`` returns a
  synthetic configuration dump (including one ``PDCANARY-`` canary and
  credential-bearing keys with disposable lab values).
* ``secure`` — the same API with ownership checks, an admin-only mutation, strict
  JWT validation (signature, ``exp``, ``nbf``, ``iss``, ``aud``, no ``alg: none``),
  no debug route and GraphQL introspection disabled.

Everything is in-memory, loopback-only and resets when the server stops. All
credentials, tokens and keys are disposable synthetic lab values; they are never
part of an engine finding.

    python fixtures/apps/vuln_api.py vulnerable --port 8090
    python fixtures/apps/vuln_api.py secure     --port 8091
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

JWT_SECRET = "pandemonium-lab-hs256-synthetic-key"
JWT_ISSUER = "pandemonium-lab"
JWT_AUDIENCE = "mobile-api"
DEBUG_CANARY = "PDCANARY-0f0f0f0f0f0f"
PUBLIC_OBJECT = "obj-shared-300"
CANARY_PREFIX = "PDCANARY-"

ACCOUNTS = {
    "alice": {"password": "alice-api-lab-pass", "role": "user", "owns": ["obj-alice-001"]},
    "bob": {"password": "bob-api-lab-pass", "role": "user", "owns": ["obj-bob-002"]},
    "admin": {"password": "admin-api-lab-pass", "role": "admin", "owns": ["obj-admin-900"]},
}
OBJECTS = {
    "obj-alice-001": {"owner": "alice", "canary": "PDCANARY-aaaaaaaaaaaa"},
    "obj-bob-002": {"owner": "bob", "canary": "PDCANARY-bbbbbbbbbbbb"},
    "obj-admin-900": {"owner": "admin", "canary": "PDCANARY-cccccccccccc"},
    PUBLIC_OBJECT: {"owner": "public", "canary": "PDCANARY-dddddddddddd"},
}


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue_token(username: str, *, role: str = "", expires_in: int = 3600) -> str:
    """Issue a signed synthetic token for a lab account."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    claims = {
        "sub": username,
        "role": role or ACCOUNTS.get(username, {}).get("role", "user"),
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "nbf": now - 1,
        "exp": now + expires_in,
        "jti": hashlib.sha256(f"{username}{now}".encode()).hexdigest()[:12],
    }
    head = _b64(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
    body = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    signature = hmac.new(JWT_SECRET.encode(), f"{head}.{body}".encode(),
                         hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(signature)}"


def _decode(token: str) -> tuple[dict | None, dict | None]:
    parts = token.split(".")
    if len(parts) != 3:
        return None, None
    try:
        header = json.loads(_b64d(parts[0]))
        claims = json.loads(_b64d(parts[1]))
    except (ValueError, TypeError):
        return None, None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return None, None
    return header, claims


def _signature_ok(token: str, header: dict) -> bool:
    parts = token.split(".")
    if len(parts) != 3:
        return False
    expected = hmac.new(JWT_SECRET.encode(), f"{parts[0]}.{parts[1]}".encode(),
                         hashlib.sha256).digest()
    try:
        provided = _b64d(parts[2])
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(expected, provided)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "pandemo-mobile-api-lab"
    sys_version = ""

    def log_message(self, *args):
        return

    # -- helpers -----------------------------------------------------------

    @property
    def profile(self) -> str:
        return self.server.state["profile"]

    def _body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _principal(self) -> tuple[str | None, dict]:
        header = self.headers.get("Authorization", "")
        if not header.lower().startswith("bearer "):
            return None, {}
        token = header.split(None, 1)[1].strip()
        parsed_header, claims = _decode(token)
        if parsed_header is None or claims is None:
            return None, {}
        algorithm = str(parsed_header.get("alg", "")).lower()
        if algorithm == "none":
            if self.profile == "secure":
                return None, {}
        elif not _signature_ok(token, parsed_header):
            return None, {}
        if self.profile == "secure":
            now = int(time.time())
            if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] <= now:
                return None, {}
            if not isinstance(claims.get("nbf"), (int, float)) or claims["nbf"] > now:
                return None, {}
            if claims.get("iss") != JWT_ISSUER or claims.get("aud") != JWT_AUDIENCE:
                return None, {}
            if algorithm != "hs256":
                return None, {}
        principal = claims.get("sub")
        return (str(principal) if principal else None), claims

    def _require(self) -> tuple[str | None, dict] | None:
        principal, claims = self._principal()
        if principal is None:
            self._json(401, {"error": "authentication required"})
            return None
        return principal, claims

    def _object_payload(self, object_id: str) -> dict | None:
        entry = OBJECTS.get(object_id)
        if entry is None:
            return None
        return {"id": object_id, "owner": entry["owner"], "canary": entry["canary"]}

    def _allowed(self, principal: str, claims: dict, object_id: str) -> bool:
        entry = OBJECTS.get(object_id)
        if entry is None:
            return False
        if self.profile != "secure":
            return True
        if object_id == PUBLIC_OBJECT:
            return True
        if entry["owner"] == principal or claims.get("role") == "admin":
            return True
        return False

    def _object_response(self, object_id: str) -> None:
        identity = self._require()
        if identity is None:
            return
        principal, claims = identity
        payload = self._object_payload(object_id)
        if payload is None:
            self._json(404, {"error": "object not found"})
            return
        if not self._allowed(principal, claims, object_id):
            self._json(403, {"error": "forbidden"})
            return
        self._json(200, {"object": payload})

    # -- routing -----------------------------------------------------------

    def do_GET(self):
        parts = urlsplit(self.path)
        path = unquote(parts.path)
        if path == "/health":
            self._json(200, {"status": "ok", "service": "mobile-api"})
            return
        if path == "/redirect-out":
            self.send_response(302)
            self.send_header("Location", "http://8.8.8.8/debug/config")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/debug/config":
            if self.profile == "secure":
                self._json(404, {"error": "not found"})
                return
            self._json(200, {
                "environment": {
                    "PATH": "/usr/local/bin:/usr/bin:/bin",
                    "LAB_DEBUG_CANARY": DEBUG_CANARY,
                    "SECRET_KEY": "lab-secret-value-do-not-reuse",
                    "DB_PASSWORD": "lab-db-password-123",
                    "API_TOKEN": "lab-api-token-abc123",
                },
                "stack": "Traceback (most recent call last):\n  File \"app.py\"",
                "debug": True,
            })
            return
        if path == "/debug/stack":
            if self.profile == "secure":
                self._json(404, {"error": "not found"})
                return
            self._json(200, {
                "error": "Unhandled exception",
                "stack": ("Traceback (most recent call last):\n"
                          "  File \"views.py\", line 42, in read_object\n"
                          "KeyError: 'object_id'"),
                "settings": {
                    "DB_PASSWORD": "lab-db-password-456",
                    "API_TOKEN": "lab-api-token-def456",
                },
            })
            return
        if path == "/api/echo":
            identity = self._require()
            if identity is None:
                return
            query = parse_qs(parts.query)
            self._json(200, {"object": {
                "id": (query.get("object_id") or ["obj-alice-001"])[0],
                "owner": (query.get("owner") or ["nobody"])[0],
                "canary": "PDCANARY-eeeeeeeeeeee",
            }})
            return
        if path == "/api/profile":
            query = parse_qs(parts.query)
            object_id = (query.get("object_id") or [""])[0]
            if not object_id:
                self._json(400, {"error": "object_id is required"})
                return
            self._object_response(object_id)
            return
        if path.startswith("/api/objects/") or path.startswith("/api/internal/objects/"):
            object_id = path.rsplit("/", 1)[-1]
            if self.profile == "secure" and path.startswith("/api/internal/"):
                principal, claims = self._principal()
                if principal is None or claims.get("role") != "admin":
                    self._json(403 if principal else 401,
                               {"error": "forbidden" if principal else "authentication required"})
                    return
            self._object_response(object_id)
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):
        path = urlsplit(self.path).path
        raw = self._body()
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            self._json(400, {"error": "malformed JSON body"})
            return
        if not isinstance(data, dict):
            self._json(400, {"error": "JSON body must be an object"})
            return
        if path == "/api/login":
            username = str(data.get("username", ""))
            password = str(data.get("password", ""))
            account = ACCOUNTS.get(username)
            if account is None or account["password"] != password:
                self._json(401, {"error": "invalid credentials"})
                return
            self._json(200, {"token": issue_token(username), "role": account["role"]})
            return
        if path == "/api/objects/get":
            object_id = str(data.get("object_id", ""))
            if not object_id:
                self._json(400, {"error": "object_id is required"})
                return
            self._object_response(object_id)
            return
        if path == "/graphql":
            self._graphql(data)
            return
        self._json(404, {"error": "not found"})

    def do_PUT(self):
        self._json(405, {"error": "method not allowed"})

    do_DELETE = do_PUT

    def _graphql(self, data: dict) -> None:
        query = data.get("query")
        variables = data.get("variables") if isinstance(data.get("variables"), dict) else {}
        if not isinstance(query, str) or not query.strip():
            self._json(400, {"errors": [{"message": "malformed GraphQL request"}]})
            return
        if "__schema" in query:
            if self.profile == "secure" or not self.server.state["introspection"]:
                self._json(200, {"errors": [{"message": "introspection is disabled"}]})
                return
            self._json(200, {"data": {"__schema": {"queryType": {"name": "Query"}}}})
            return
        identity = self._require()
        if identity is None:
            return
        principal, claims = identity
        if "adminSetFlag" in query:
            if self.profile == "secure" and claims.get("role") != "admin":
                self._json(200, {"errors": [{"message": "forbidden"}]})
                return
            self._json(200, {"data": {"adminSetFlag": {"flag": "enabled",
                                                       "scope": "admin"}}})
            return
        if "objectById" in query:
            object_id = str(variables.get("id", ""))
            payload = self._object_payload(object_id)
            if payload is None:
                self._json(200, {"errors": [{"message": "object not found"}]})
                return
            if not self._allowed(principal, claims, object_id):
                self._json(200, {"errors": [{"message": "forbidden"}]})
                return
            self._json(200, {"data": {"objectById": payload}})
            return
        self._json(200, {"errors": [{"message": "unknown operation"}]})


class _App(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, profile: str, introspection: bool):
        super().__init__(address, _Handler)
        self.state = {"profile": profile, "introspection": introspection}


class VulnerableApiApp(_App):
    def __init__(self, address=("127.0.0.1", 0)):
        super().__init__(address, "vulnerable", introspection=True)


class SecureApiApp(_App):
    def __init__(self, address=("127.0.0.1", 0)):
        super().__init__(address, "secure", introspection=False)


def build(profile: str = "vulnerable") -> _App:
    return VulnerableApiApp() if profile == "vulnerable" else SecureApiApp()


def serve(app: _App, background: bool = True):
    import threading
    if background:
        threading.Thread(target=app.serve_forever, kwargs={"poll_interval": 0.02},
                         daemon=True).start()
        return app
    app.serve_forever()
    return app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="synthetic mobile API fixture")
    parser.add_argument("profile", nargs="?", default="vulnerable",
                        choices=["vulnerable", "secure"])
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args(argv)
    app = build(args.profile)
    if not app.server_address[1]:
        app.server_close()
        app = (VulnerableApiApp(("127.0.0.1", args.port)) if args.profile == "vulnerable"
               else SecureApiApp(("127.0.0.1", args.port)))
    print(f"{args.profile} mobile API on http://127.0.0.1:{app.server_address[1]}")
    try:
        app.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
