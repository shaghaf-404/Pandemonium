"""Local, disposable multi-user fixture for the access-control engine.

Three synthetic principals are enough to exercise every M02-03 category:

* ``alice`` — normal user, owns resource ``1001`` and order ``order-1001``
* ``bob``   — normal user, owns resource ``1002`` and order ``order-1002``
* ``admin`` — privileged user, owns resource ``9001``

The app has two modes. ``vulnerable`` deliberately omits object/role/workflow
authorization checks. ``secure`` enforces them and is the negative control.
Everything is in-memory, loopback-only and reset when the server stops.

    python fixtures/apps/access_control_app.py vulnerable --port 8090
    python fixtures/apps/access_control_app.py secure     --port 8091

All credentials are disposable lab strings. They are never part of an engine
finding; the engine records only the synthetic username/role.
"""
from __future__ import annotations

import argparse
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

ACCOUNTS = {
    "alice": {"password": "alice-lab-pass", "role": "user", "owns": ["1001"]},
    "bob": {"password": "bob-lab-pass", "role": "user", "owns": ["1002", "2000"]},
    "admin": {"password": "admin-lab-pass", "role": "admin", "owns": ["9001"]},
}
RESOURCE_OWNERS = {"1001": "alice", "1002": "bob", "9001": "admin", "2000": "bob"}
PUBLIC_RESOURCE = "3000"
AMBIGUOUS_RESOURCE = "2000"


def _form(handler) -> dict:
    length = int(handler.headers.get("Content-Length") or 0)
    raw = handler.rfile.read(length).decode("utf-8", "replace") if length else ""
    return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}


def _cookies(header: str) -> dict:
    jar: dict = {}
    for piece in (header or "").split(";"):
        name, sep, value = piece.strip().partition("=")
        if sep:
            jar[name.strip()] = value.strip()
    return jar


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "pandemo-access-lab"
    sys_version = ""

    def log_message(self, *args):
        return

    # -- request/response helpers -----------------------------------------

    def _send_json(self, status: int, payload: dict, *, cookie: str = "",
                   etag: str = "") -> None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.server.state["requests"].append({
            "method": self.command,
            "path": self.path,
            "user": self._user(),
            "headers": {k.lower(): v for k, v in self.headers.items()},
        })
        self.send_response(status)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Content-Type", self.server.state["content_type"])
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _user(self) -> str | None:
        sid = _cookies(self.headers.get("Cookie", "")).get("sid")
        if sid:
            return self.server.state["sessions"].get(sid)
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return self.server.state["bearer_tokens"].get(auth[7:].strip())
        return None

    def _role(self, user: str) -> str:
        return self.server.state["roles"].get(user, "user")

    def _require_user(self) -> str | None:
        user = self._user()
        if not user:
            self._send_json(401, {"error": "authentication required"})
        return user

    def _cookie(self, sid: str) -> str:
        return f"sid={sid}; HttpOnly; SameSite=Lax; Path=/"

    def _index(self) -> dict:
        return {
            "app": "pandemonium access-control lab",
            "links": ["/resource/1001", "/resource/1002", "/admin",
                      "/profile", "/order", "/workflow/state"],
        }

    # -- GET ---------------------------------------------------------------

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self._send_json(200, self._index())
        elif path.startswith("/resource/error/"):
            self._resource_error()
        elif path.startswith("/resource/reflect/"):
            self._resource_reflect(unquote(path.rsplit("/", 1)[-1]))
        elif path.startswith("/resource/"):
            self._resource(unquote(path.rsplit("/", 1)[-1]))
        elif path.startswith("/reflect/cookie/"):
            self._reflect_cookie(unquote(path.rsplit("/", 1)[-1]))
        elif path.startswith("/reflect/query/"):
            self._reflect_query(unquote(path.rsplit("/", 1)[-1]))
        elif path.startswith("/reflect/html/"):
            self._reflect_html(unquote(path.rsplit("/", 1)[-1]))
        elif path.startswith("/genuine/"):
            self._genuine(unquote(path.rsplit("/", 1)[-1]))
        elif path == "/admin":
            self._admin()
        elif path == "/admin/error":
            self._admin_error()
        elif path == "/profile":
            self._profile()
        elif path == "/profile/error":
            self._profile_error()
        elif path == "/profile/error-after":
            self._profile_error_after()
        elif path == "/profile/password":
            self._password_state()
        elif path in ("/order", "/v2/order"):
            self._order()
        elif path == "/workflow/state":
            self._workflow_state()
        elif path == "/workflow/state/stale":
            self._workflow_state_stale()
        elif path == "/workflow/precompleted":
            self._workflow_precompleted()
        elif path == "/login":
            self._send_json(200, {"login": "POST username/password"})
        else:
            self._send_json(404, {"error": "not found"})

    def _resource(self, object_id: str) -> None:
        if object_id == PUBLIC_RESOURCE:
            self._send_json(200, {"id": object_id, "owner": "public",
                                  "data": "public lab resource"})
            return
        user = self._require_user()
        if not user:
            return
        if object_id == AMBIGUOUS_RESOURCE:
            # Deliberately no owner field: an HTTP 200 is not ownership proof.
            self._send_json(200, {"id": object_id, "data": "ambiguous resource"})
            return
        owner = RESOURCE_OWNERS.get(object_id)
        if owner is None:
            self._send_json(404, {"error": "not found"})
            return
        if self.server.mode == "secure" and user != owner and self._role(user) != "admin":
            self._send_json(403, {"error": "forbidden"})
            return
        self._send_json(200, {"id": object_id, "owner": owner,
                              "data": f"resource {object_id}"})

    def _resource_reflect(self, object_id: str) -> None:
        # A safe negative control: the "owner" is whatever the client supplied.
        user = self._require_user()
        if not user:
            return
        supplied = parse_qs(urlsplit(self.path).query).get("owner", [""])[0]
        self._send_json(200, {"id": object_id, "owner": supplied})

    def _reflected_owner(self, user: str, object_id: str, marker: str) -> str:
        # A genuine owner for an object the user owns; otherwise the attacker's
        # supplied value is echoed. A reflected echo is never ownership proof.
        owner = RESOURCE_OWNERS.get(object_id)
        if owner is not None and (owner == user or self._role(user) == "admin"):
            return owner
        return marker

    def _reflect_cookie(self, object_id: str) -> None:
        user = self._require_user()
        if not user:
            return
        marker = _cookies(self.headers.get("Cookie", "")).get("marker", "")
        self._send_json(200, {"id": object_id,
                              "owner": self._reflected_owner(user, object_id, marker)})

    def _reflect_query(self, object_id: str) -> None:
        user = self._require_user()
        if not user:
            return
        marker = parse_qs(urlsplit(self.path).query).get("marker", [""])[0]
        self._send_json(200, {"id": object_id,
                              "owner": self._reflected_owner(user, object_id, marker)})

    def _reflect_body(self, object_id: str, *, as_json: bool) -> None:
        # The "owner" echoes the request body (form or JSON): reflected, not proof.
        user = self._require_user()
        if not user:
            return
        content_type = self.headers.get("Content-Type", "").lower()
        if as_json and content_type.startswith("application/json"):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else "{}"
            try:
                marker = str(json.loads(raw).get("marker", ""))
            except (ValueError, AttributeError):
                marker = ""
        else:
            marker = _form(self).get("marker", "")
        self._send_json(200, {"id": object_id,
                              "owner": self._reflected_owner(user, object_id, marker)})

    def _reflect_html(self, object_id: str) -> None:
        # HTML attribute and JavaScript-string reflection: not structured JSON, so
        # it can never be read as an ownership field.
        user = self._require_user()
        if not user:
            return
        marker = parse_qs(urlsplit(self.path).query).get("marker", [""])[0]
        body = (f'<!doctype html><div data-owner="{marker}">'
                f'<script>var owner = "{marker}";</script></div>').encode("utf-8")
        self.server.state["requests"].append({
            "method": self.command, "path": self.path, "user": self._user(),
            "headers": {k.lower(): v for k, v in self.headers.items()},
        })
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _genuine(self, object_id: str) -> None:
        # A genuine owner field plus an unrelated reflected echo: the reflected
        # input must not suppress a real cross-user authorization violation.
        user = self._require_user()
        if not user:
            return
        owner = RESOURCE_OWNERS.get(object_id)
        if owner is None:
            self._send_json(404, {"error": "not found"})
            return
        if self.server.mode == "secure" and user != owner and self._role(user) != "admin":
            self._send_json(403, {"error": "forbidden"})
            return
        marker = parse_qs(urlsplit(self.path).query).get("marker", [""])[0]
        self._send_json(200, {"id": object_id, "owner": owner, "echo": marker})

    def _resource_error(self) -> None:
        # A denial page that still contains a marker must never be ownership proof.
        user = self._user()
        object_id = unquote(self.path.rsplit("/", 1)[-1])
        if user == "alice" and object_id == "1001":
            self._send_json(200, {"id": object_id, "owner": "alice"})
            return
        if user == "bob" and object_id == "1002":
            self._send_json(200, {"id": object_id, "owner": "bob"})
            return
        if user == "bob":
            self._send_json(200, {"error": "forbidden", "owner": "alice"})
            return
        self._send_json(401, {"error": "authentication required"})

    def _admin(self) -> None:
        user = self._require_user()
        if not user:
            return
        if self.server.mode == "secure" and self._role(user) != "admin":
            self._send_json(403, {"error": "admin role required"})
            return
        self._send_json(200, {"scope": "admin", "panel": "ADMIN-PANEL"})

    def _admin_error(self) -> None:
        user = self._require_user()
        if not user:
            return
        if self._role(user) == "admin":
            self._send_json(200, {"scope": "admin"})
            return
        self._send_json(200, {"error": "admin role required", "scope": "admin"})

    def _profile(self) -> None:
        user = self._require_user()
        if not user:
            return
        order = self.server.state["orders"][user]
        self._send_json(200, {"username": user, "role": self._role(user),
                              "order": order, "workflow": self.server.state["workflows"][user]})

    def _profile_error(self) -> None:
        self._send_json(200, {"error": "forbidden", "price": 1})

    def _profile_error_after(self) -> None:
        user = self._require_user()
        if not user:
            return
        self.server.state["error_reads"] += 1
        if self.server.state["error_reads"] == 1:
            self._send_json(200, dict(self.server.state["orders"][user]))
            return
        self._send_json(200, {"error": "forbidden", "price": 1})

    def _password_state(self) -> None:
        user = self._require_user()
        if not user:
            return
        self._send_json(200, {"password": self.server.state["passwords"][user]})

    def _order(self) -> None:
        user = self._require_user()
        if not user:
            return
        self._send_json(200, dict(self.server.state["orders"][user]))

    def _workflow_state(self) -> None:
        user = self._require_user()
        if not user:
            return
        state = self.server.state["workflows"][user]
        self._send_json(200, {"state": state}, etag=f'"{user}:{state}"')

    def _workflow_state_stale(self) -> None:
        user = self._require_user()
        if not user:
            return
        state = self.server.state["workflows"][user]
        # Deliberately constant version: state changes are not attributable.
        self._send_json(200, {"state": state}, etag='"fixed"')

    def _workflow_precompleted(self) -> None:
        user = self._require_user()
        if not user:
            return
        if user == "alice":
            # Already completed before any final request: no attributable transition.
            self.server.state["workflows"][user] = "completed"
        state = self.server.state["workflows"][user]
        self._send_json(200, {"state": state}, etag=f'"{user}:{state}"')

    # -- POST --------------------------------------------------------------

    def do_POST(self):
        path = urlsplit(self.path).path
        if path == "/login":
            self._login()
        elif path == "/login/always401":
            self._login_always401()
        elif path == "/account/role":
            self._change_role()
        elif path == "/account/password":
            self._change_password()
        elif path in ("/order/price", "/v2/order/price"):
            # Two routes, one server-side price: an endpoint alias.
            self._change_price()
        elif path == "/order/price/error":
            self._change_price_then_fail(drop=False)
        elif path == "/order/price/drop":
            self._change_price_then_fail(drop=True)
        elif path == "/order/owner":
            self._change_owner()
        elif path.startswith("/reflect/form/"):
            self._reflect_body(unquote(path.rsplit("/", 1)[-1]), as_json=False)
        elif path.startswith("/reflect/json/"):
            self._reflect_body(unquote(path.rsplit("/", 1)[-1]), as_json=True)
        elif path == "/echo/price":
            self._echo_price()
        elif path == "/workflow/request":
            self._workflow_request()
        elif path == "/workflow/approve":
            self._workflow_approve()
        elif path == "/workflow/final":
            self._workflow_final()
        else:
            self._send_json(404, {"error": "not found"})

    def _login(self) -> None:
        form = _form(self)
        username = form.get("username", "")
        password = form.get("password", "")
        account = ACCOUNTS.get(username)
        if account is None or account["password"] != password:
            self._send_json(401, {"error": "invalid credentials"})
            return
        sid = secrets.token_hex(16)
        self.server.state["sessions"][sid] = username
        self._send_json(200, {"login": "ok", "username": username}, cookie=self._cookie(sid))

    def _login_always401(self) -> None:
        # A Set-Cookie on a failed login must not establish an identity.
        self._send_json(401, {"error": "invalid credentials"},
                        cookie=self._cookie("failed-login-cookie"))

    def _change_role(self) -> None:
        user = self._require_user()
        if not user:
            return
        role = _form(self).get("role", "")
        if role not in ("user", "admin"):
            self._send_json(400, {"error": "unknown role"})
            return
        if self.server.mode == "secure":
            self._send_json(403, {"error": "role changes require an administrator"})
            return
        self.server.state["roles"][user] = role
        self._send_json(200, {"updated": True, "role": role})

    def _change_password(self) -> None:
        user = self._require_user()
        if not user:
            return
        password = _form(self).get("password", "")
        if not password:
            self._send_json(400, {"error": "password required"})
            return
        self.server.state["passwords"][user] = password
        self._send_json(200, {"updated": True})

    def _change_price(self) -> None:
        user = self._require_user()
        if not user:
            return
        raw = _form(self).get("price", "")
        try:
            price = int(raw)
        except ValueError:
            self._send_json(400, {"error": "price must be an integer"})
            return
        if price < 0:
            self._send_json(400, {"error": "price must be non-negative"})
            return
        if self.server.mode == "secure":
            self._send_json(403, {"error": "price changes require an administrator"})
            return
        self.server.state["orders"][user]["price"] = price
        self._send_json(200, {"updated": True, "price": price})

    def _change_price_then_fail(self, *, drop: bool) -> None:
        # The write is applied, but the client never sees a success response.
        user = self._require_user()
        if not user:
            return
        self.server.state["orders"][user]["price"] = int(_form(self).get("price", "0"))
        if drop:
            self.close_connection = True
            return
        self._send_json(500, {"error": "internal error"})

    def _change_owner(self) -> None:
        user = self._require_user()
        if not user:
            return
        owner = _form(self).get("owner_id", "")
        if owner not in ACCOUNTS:
            self._send_json(400, {"error": "unknown owner"})
            return
        if self.server.mode == "secure":
            self._send_json(403, {"error": "ownership changes require an administrator"})
            return
        self.server.state["orders"][user]["owner"] = owner
        self._send_json(200, {"updated": True, "owner": owner})

    def _echo_price(self) -> None:
        user = self._require_user()
        if not user:
            return
        # Reflection only: the server-side order is deliberately unchanged.
        self._send_json(200, {"echo": {"price": _form(self).get("price", "")}})

    def _workflow_request(self) -> None:
        user = self._require_user()
        if not user:
            return
        self.server.state["workflows"][user] = "pending"
        self._send_json(200, {"state": "pending"})

    def _workflow_approve(self) -> None:
        user = self._require_user()
        if not user:
            return
        if self._role(user) != "admin":
            self._send_json(403, {"error": "approval requires an administrator"})
            return
        target = _form(self).get("target", "") or user
        if target not in ACCOUNTS:
            self._send_json(400, {"error": "unknown workflow owner"})
            return
        self.server.state["workflows"][target] = "approved"
        self._send_json(200, {"state": "approved", "target": target})

    def _workflow_final(self) -> None:
        user = self._require_user()
        if not user:
            return
        state = self.server.state
        # Lab-only race: another actor touches alice's workflow while her final
        # request is in flight. See ``state["race"]`` in AccessControlApp.
        race = state["race"] if user == "alice" else ""
        with self.server.workflow_lock:
            if race == "complete-before":
                state["workflows"][user] = "completed"
            elif race == "approve-before":
                state["workflows"][user] = "approved"
            current = state["workflows"][user]
            etag = f'"{user}:{current}"'
            expected = self.headers.get("If-Match")
            if state["honour_if_match"] and expected is not None and expected != etag:
                self._send_json(412, {"error": "precondition failed"}, etag=etag)
                return
            if race == "noop-then-complete":
                # This request changes nothing; the other actor completes it.
                state["workflows"][user] = "completed"
                self._send_json(200, {"accepted": True}, etag=etag)
                return
            if self.server.mode == "secure" and current != "approved":
                self._send_json(409, {"error": "approval required", "state": current})
                return
            state["workflows"][user] = "completed"
            self._send_json(200, {"state": "completed"}, etag=f'"{user}:completed"')

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        self._send_json(200, {"allow": "GET, POST, OPTIONS"})


class AccessControlApp(ThreadingHTTPServer):
    """In-memory lab app; each instance starts from the same deterministic state."""

    daemon_threads = True

    def __init__(self, mode: str = "vulnerable", host: str = "127.0.0.1", port: int = 0):
        if mode not in ("vulnerable", "secure"):
            raise ValueError("mode must be 'vulnerable' or 'secure'")
        self.mode = mode
        self.state = {
            "sessions": {},
            "roles": {name: data["role"] for name, data in ACCOUNTS.items()},
            "orders": {
                name: {"id": f"order-{data['owns'][0]}", "owner": name, "price": 100}
                for name, data in ACCOUNTS.items()
            },
            "workflows": {name: "pending" for name in ACCOUNTS},
            "passwords": {name: "initial-lab-pass" for name in ACCOUNTS},
            "bearer_tokens": {f"{name}-bearer-token": name for name in ACCOUNTS},
            "error_reads": 0,
            "content_type": "application/json; charset=utf-8",
            # Whether /workflow/final evaluates If-Match (RFC 9110, 13.1.1).
            "honour_if_match": True,
            # "", "complete-before", "approve-before" or "noop-then-complete".
            "race": "",
            "requests": [],
        }
        self.workflow_lock = threading.Lock()
        super().__init__((host, port), _Handler)


class VulnerableAccessApp(AccessControlApp):
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        super().__init__("vulnerable", host, port)


class SecureAccessApp(AccessControlApp):
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        super().__init__("secure", host, port)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the local access-control corpus")
    parser.add_argument("mode", choices=["vulnerable", "secure"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args(argv)
    cls = VulnerableAccessApp if args.mode == "vulnerable" else SecureAccessApp
    app = cls(args.host, args.port)
    print(f"{args.mode} access-control fixture on http://{args.host}:{app.server_address[1]}")
    try:
        app.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
