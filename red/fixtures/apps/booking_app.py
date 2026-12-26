"""Local, disposable booking-workflow fixture for Scenario-Driven Counterfactual
Testing (SDCT), the additive M02-03 execution strategy.

The app models a small, stateful business workflow — the kind SDCT discovers,
executes a baseline for, and then probes with controlled counterfactuals:

    reserve -> pay -> confirm            (the happy path / baseline)
            \\-> cancel                   (owner cancels)
             \\-> expired                 (reservation lapses)

Three synthetic principals, two roles:

* ``alice`` / ``bob`` — ``user`` role, each owns one booking
* ``admin``          — ``operator`` role (may set price, cancel any booking)

Server-side business rules (enforced only in ``secure`` mode):

* a booking may be confirmed only from the ``paid`` state (no payment skip);
* paying an already-paid booking is idempotent (no duplicate charge / replay);
* only the owner or an operator may cancel a booking (no cross-user cancel);
* only an operator may change a booking's price (no price tampering);
* a seat may hold only one active booking (no double-booking).

``vulnerable`` mode deliberately omits every one of those checks, so the SDCT
counterfactuals have something real to find. Both modes always:

* require authentication and enforce ``If-Match`` on ``confirm`` (so a workflow
  transition can be attributed to the exact request that caused it);
* version every booking with a monotonic counter exposed as an ``ETag``;
* expose an independent read-back (``GET /bookings/{id}``) distinct from every
  mutation route (so a server-side change can be read back, never inferred from
  a mutation's own 200);
* serve an OpenAPI 3.0 document at ``/openapi.json`` so a workflow can be
  *discovered* without any predefined scenario;
* support ``POST /reset`` so each counterfactual starts from a known state
  (SDCT state isolation).

Everything is in-memory, loopback-only and reset when the server stops. All
credentials are disposable lab strings and never appear in an engine finding.

    python fixtures/apps/booking_app.py vulnerable --port 8095
    python fixtures/apps/booking_app.py secure     --port 8096
"""
from __future__ import annotations

import argparse
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

ACCOUNTS = {
    "alice": {"password": "alice-lab-pass", "role": "user"},
    "bob": {"password": "bob-lab-pass", "role": "user"},
    "admin": {"password": "admin-lab-pass", "role": "operator"},
}

#: The deterministic seed state every instance (and every ``/reset``) starts from.
#: One active booking per user on its own seat, plus a free seat for reservation.
def _seed_state() -> dict:
    bookings = {
        "bk-alice": {"id": "bk-alice", "owner": "alice", "seat": "S1",
                     "state": "reserved", "price": 100, "paid_count": 0,
                     "discount": 0, "version": 1},
        "bk-bob": {"id": "bk-bob", "owner": "bob", "seat": "S2",
                   "state": "reserved", "price": 100, "paid_count": 0,
                   "discount": 0, "version": 1},
        "bk-admin": {"id": "bk-admin", "owner": "admin", "seat": "S9",
                     "state": "reserved", "price": 100, "paid_count": 0,
                     "discount": 0, "version": 1},
    }
    seats = {"S1": "bk-alice", "S2": "bk-bob", "S9": "bk-admin", "S3": None}
    return {"bookings": bookings, "seats": seats, "counter": 0}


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
    server_version = "pandemo-booking-lab"
    sys_version = ""

    def log_message(self, *args):
        return

    # -- helpers -----------------------------------------------------------

    def _send_json(self, status: int, payload: dict, *, cookie: str = "",
                   etag: str = "") -> None:
        data = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _user(self) -> str | None:
        sid = _cookies(self.headers.get("Cookie", "")).get("sid")
        if sid:
            return self.server.sessions.get(sid)
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return self.server.bearer_tokens.get(auth[7:].strip())
        return None

    def _role(self, user: str) -> str:
        return ACCOUNTS.get(user, {}).get("role", "user")

    def _require_user(self) -> str | None:
        user = self._user()
        if not user:
            self._send_json(401, {"error": "authentication required"})
        return user

    @staticmethod
    def _etag(booking: dict) -> str:
        return f'"{booking["id"]}:v{booking["version"]}"'

    def _booking_view(self, booking: dict) -> dict:
        return {"id": booking["id"], "owner": booking["owner"],
                "seat": booking["seat"], "state": booking["state"],
                "price": str(booking["price"]), "paid_count": str(booking["paid_count"]),
                "discount": str(booking["discount"])}

    # -- GET ---------------------------------------------------------------

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self._send_json(200, {
                "app": "pandemonium booking-workflow lab",
                "openapi": "/openapi.json",
                "links": ["/bookings/bk-alice", "/bookings/bk-bob", "/openapi.json"],
            })
        elif path in ("/openapi.json", "/openapi"):
            self._send_json(200, self.server.openapi)
        elif path == "/booking/state":
            self._booking_state()
        elif path.startswith("/bookings/"):
            self._get_booking(unquote(path.split("/", 2)[-1]))
        elif path == "/login":
            self._send_json(200, {"login": "POST username/password"})
        else:
            self._send_json(404, {"error": "not found"})

    def _get_booking(self, booking_id: str) -> None:
        user = self._require_user()
        if not user:
            return
        with self.server.lock:
            booking = self.server.state["bookings"].get(booking_id)
            if booking is None:
                self._send_json(404, {"error": "not found"})
                return
            # Ownership read check: the independent read-back used by object-level
            # authorization counterfactuals. Vulnerable mode exposes any booking.
            if (self.server.mode == "secure"
                    and user != booking["owner"] and self._role(user) != "operator"):
                self._send_json(403, {"error": "forbidden"})
                return
            self._send_json(200, self._booking_view(booking), etag=self._etag(booking))

    def _active(self, user: str) -> dict | None:
        """The caller's workflow booking (its seed booking ``bk-{user}``), any state.

        The per-caller workflow endpoints (``/booking/*``) act on this, so the
        same URL names a per-principal resource — the shape the workflow
        attribution contract (distinct control principal, same endpoint) needs.
        Terminal states (confirmed/cancelled) are still returned so the state
        read-back can observe the transition's result.
        """
        booking = self.server.state["bookings"].get(f"bk-{user}")
        if booking is not None:
            return booking
        for candidate in self.server.state["bookings"].values():
            if candidate["owner"] == user:
                return candidate
        return None

    def _booking_state(self) -> None:
        user = self._require_user()
        if not user:
            return
        with self.server.lock:
            booking = self._active(user)
            if booking is None:
                self._send_json(404, {"error": "no active booking"})
                return
            self._send_json(200, {"state": booking["state"], "id": booking["id"]},
                            etag=self._etag(booking))

    def _current_transition(self, action: str) -> None:
        """A state transition on the *caller's own* active booking.

        ``pay``/``confirm``/``cancel`` mirror the id-addressed routes but resolve
        the booking from the authenticated principal, so a distinct control
        principal and the tested principal exercise the identical endpoint on
        their own state — exactly the workflow-attribution model.
        """
        user = self._require_user()
        if not user:
            return
        with self.server.lock:
            booking = self._active(user)
            if booking is None:
                self._send_json(404, {"error": "no active booking"})
                return
            if action == "pay":
                if booking["state"] == "paid" and self.server.mode == "secure":
                    self._send_json(409, {"error": "already paid"}, etag=self._etag(booking))
                    return
                booking["paid_count"] += 1
                booking["state"] = "paid"
                booking["version"] += 1
                self._send_json(200, {"state": booking["state"], "id": booking["id"]},
                                etag=self._etag(booking))
                return
            if action == "cancel":
                booking["state"] = "cancelled"
                booking["version"] += 1
                self._send_json(200, {"state": booking["state"], "id": booking["id"]},
                                etag=self._etag(booking))
                return
            # confirm
            expected = self.headers.get("If-Match")
            if expected is not None and expected != self._etag(booking):
                self._send_json(412, {"error": "precondition failed"},
                                etag=self._etag(booking))
                return
            if self.server.mode == "secure" and booking["state"] != "paid":
                self._send_json(409, {"error": "payment required before confirmation",
                                      "state": booking["state"]})
                return
            booking["state"] = "confirmed"
            booking["version"] += 1
            self._send_json(200, {"state": booking["state"], "id": booking["id"]},
                            etag=self._etag(booking))

    # -- POST --------------------------------------------------------------

    def do_POST(self):
        path = urlsplit(self.path).path
        if path == "/login":
            self._login()
        elif path == "/reset":
            self._reset()
        elif path == "/bookings":
            self._reserve()
        elif path == "/booking/pay":
            self._current_transition("pay")
        elif path == "/booking/confirm":
            self._current_transition("confirm")
        elif path == "/booking/cancel":
            self._current_transition("cancel")
        elif path.endswith("/pay") and path.startswith("/bookings/"):
            self._pay(unquote(path[len("/bookings/"):-len("/pay")]))
        elif path.endswith("/confirm") and path.startswith("/bookings/"):
            self._confirm(unquote(path[len("/bookings/"):-len("/confirm")]))
        elif path.endswith("/cancel") and path.startswith("/bookings/"):
            self._cancel(unquote(path[len("/bookings/"):-len("/cancel")]))
        elif path.endswith("/price") and path.startswith("/bookings/"):
            self._price(unquote(path[len("/bookings/"):-len("/price")]))
        else:
            self._send_json(404, {"error": "not found"})

    def _login(self) -> None:
        form = _form(self)
        account = ACCOUNTS.get(form.get("username", ""))
        if account is None or account["password"] != form.get("password", ""):
            self._send_json(401, {"error": "invalid credentials"})
            return
        sid = secrets.token_hex(16)
        self.server.sessions[sid] = form["username"]
        self._send_json(200, {"login": "ok", "username": form["username"]},
                        cookie=f"sid={sid}; HttpOnly; SameSite=Lax; Path=/")

    def _reset(self) -> None:
        user = self._require_user()
        if not user:
            return
        with self.server.lock:
            self.server.state = _seed_state()
        self._send_json(200, {"reset": True})

    def _reserve(self) -> None:
        user = self._require_user()
        if not user:
            return
        seat = _form(self).get("seat", "")
        with self.server.lock:
            seats = self.server.state["seats"]
            if seat not in seats:
                self._send_json(400, {"error": "unknown seat"})
                return
            if seats[seat] is not None:
                if self.server.mode == "secure":
                    self._send_json(409, {"error": "seat already reserved"})
                    return
                # vulnerable: double-booking allowed.
            self.server.state["counter"] += 1
            booking_id = f"bk-{user}-{self.server.state['counter']}"
            self.server.state["bookings"][booking_id] = {
                "id": booking_id, "owner": user, "seat": seat, "state": "reserved",
                "price": 100, "paid_count": 0, "discount": 0, "version": 1}
            seats[seat] = booking_id
            booking = self.server.state["bookings"][booking_id]
            self._send_json(200, self._booking_view(booking), etag=self._etag(booking))

    def _pay(self, booking_id: str) -> None:
        user = self._require_user()
        if not user:
            return
        with self.server.lock:
            booking = self.server.state["bookings"].get(booking_id)
            if booking is None:
                self._send_json(404, {"error": "not found"})
                return
            if user != booking["owner"] and self._role(user) != "operator":
                self._send_json(403, {"error": "only the owner may pay"})
                return
            if booking["state"] not in ("reserved", "paid"):
                self._send_json(409, {"error": "booking cannot be paid in this state"})
                return
            if booking["state"] == "paid" and self.server.mode == "secure":
                # idempotent payment: a replay does not charge again.
                self._send_json(409, {"error": "already paid"},
                                etag=self._etag(booking))
                return
            booking["paid_count"] += 1
            booking["state"] = "paid"
            booking["version"] += 1
            self._send_json(200, self._booking_view(booking), etag=self._etag(booking))

    def _confirm(self, booking_id: str) -> None:
        user = self._require_user()
        if not user:
            return
        with self.server.lock:
            booking = self.server.state["bookings"].get(booking_id)
            if booking is None:
                self._send_json(404, {"error": "not found"})
                return
            if user != booking["owner"] and self._role(user) != "operator":
                self._send_json(403, {"error": "only the owner may confirm"})
                return
            expected = self.headers.get("If-Match")
            if expected is not None and expected != self._etag(booking):
                # If-Match is always honoured, so a confirmed transition can be
                # attributed to the exact pending version the client read.
                self._send_json(412, {"error": "precondition failed"},
                                etag=self._etag(booking))
                return
            if self.server.mode == "secure" and booking["state"] != "paid":
                self._send_json(409, {"error": "payment required before confirmation",
                                      "state": booking["state"]})
                return
            booking["state"] = "confirmed"
            booking["version"] += 1
            self._send_json(200, self._booking_view(booking), etag=self._etag(booking))

    def _cancel(self, booking_id: str) -> None:
        user = self._require_user()
        if not user:
            return
        with self.server.lock:
            booking = self.server.state["bookings"].get(booking_id)
            if booking is None:
                self._send_json(404, {"error": "not found"})
                return
            if (self.server.mode == "secure"
                    and user != booking["owner"] and self._role(user) != "operator"):
                self._send_json(403, {"error": "only the owner or an operator may cancel"})
                return
            booking["state"] = "cancelled"
            booking["version"] += 1
            self._send_json(200, self._booking_view(booking), etag=self._etag(booking))

    def _price(self, booking_id: str) -> None:
        user = self._require_user()
        if not user:
            return
        form = _form(self)
        with self.server.lock:
            booking = self.server.state["bookings"].get(booking_id)
            if booking is None:
                self._send_json(404, {"error": "not found"})
                return
            if self.server.mode == "secure" and self._role(user) != "operator":
                self._send_json(403, {"error": "price changes require an operator"})
                return
            try:
                price = int(form.get("price", booking["price"]))
                discount = int(form.get("discount", booking["discount"]))
            except ValueError:
                self._send_json(400, {"error": "price and discount must be integers"})
                return
            if price < 0 or discount < 0:
                self._send_json(400, {"error": "price and discount must be non-negative"})
                return
            booking["price"] = price
            booking["discount"] = discount
            booking["version"] += 1
            self._send_json(200, self._booking_view(booking), etag=self._etag(booking))

    def do_HEAD(self):
        self.do_GET()


def _openapi(base: str) -> dict:
    """A minimal OpenAPI 3.0 document describing the booking workflow.

    The ``x-pandemonium-workflow`` vendor extension names the state field, the
    pending/paid/confirmed values and the ordered transitions, so a discoverer
    can reconstruct the state machine without a predefined scenario. Everything
    it carries is also derivable from the path/method naming and the state
    read-back, so discovery never depends on the extension alone.
    """
    return {
        "openapi": "3.0.0",
        "info": {"title": "pandemonium booking lab", "version": "1.0.0"},
        "servers": [{"url": base}],
        "paths": {
            "/login": {"post": {"operationId": "login", "summary": "authenticate"}},
            "/bookings": {"post": {"operationId": "reserve",
                                   "summary": "reserve a seat"}},
            "/booking/state": {"get": {"operationId": "bookingState",
                                       "summary": "read the caller's booking state"}},
            "/booking/pay": {"post": {"operationId": "payCurrent",
                                      "summary": "pay the caller's booking"}},
            "/booking/confirm": {"post": {"operationId": "confirmCurrent",
                                          "summary": "confirm the caller's booking"}},
            "/booking/cancel": {"post": {"operationId": "cancelCurrent",
                                         "summary": "cancel the caller's booking"}},
            "/bookings/{id}": {"get": {"operationId": "getBooking",
                                       "summary": "read a booking by id (object read-back)"}},
            "/bookings/{id}/pay": {"post": {"operationId": "pay",
                                            "summary": "pay for a booking by id"}},
            "/bookings/{id}/confirm": {"post": {"operationId": "confirm",
                                                "summary": "confirm a booking by id"}},
            "/bookings/{id}/cancel": {"post": {"operationId": "cancel",
                                               "summary": "cancel a booking by id"}},
            "/bookings/{id}/price": {"post": {"operationId": "setPrice",
                                              "summary": "set a booking's price"}},
            "/reset": {"post": {"operationId": "reset",
                                "summary": "reset lab state to seed"}},
        },
        "x-pandemonium-workflow": {
            "resource": "booking",
            "id_examples": ["bk-alice", "bk-bob"],
            "owner_field": "owner",
            "object_read": "/bookings/{id}",
            "state_field": "state",
            "state_read": "/booking/state",
            "version_header": "ETag",
            "reset": "/reset",
            "states": ["reserved", "paid", "confirmed", "cancelled", "expired"],
            "pending": "reserved",
            "confirmed": "confirmed",
            "transitions": [
                {"action": "reserve", "method": "POST", "path": "/bookings",
                 "from": None, "to": "reserved"},
                {"action": "pay", "method": "POST", "path": "/booking/pay",
                 "from": "reserved", "to": "paid", "rule": "payment precedes confirmation"},
                {"action": "confirm", "method": "POST", "path": "/booking/confirm",
                 "from": "paid", "to": "confirmed", "conditional": "If-Match"},
                {"action": "cancel", "method": "POST", "path": "/booking/cancel",
                 "from": "reserved", "to": "cancelled", "owner_only": True},
            ],
            "mutable_fields": [
                {"field": "price", "path": "/bookings/{id}/price", "method": "POST",
                 "read": "/bookings/{id}", "operator_only": True},
                {"field": "paid_count", "path": "/bookings/{id}/pay", "method": "POST",
                 "read": "/bookings/{id}", "idempotent": True},
            ],
        },
    }


class BookingApp(ThreadingHTTPServer):
    """In-memory booking lab; deterministic seed state, reset on ``/reset``."""

    daemon_threads = True

    def __init__(self, mode: str = "vulnerable", host: str = "127.0.0.1", port: int = 0):
        if mode not in ("vulnerable", "secure"):
            raise ValueError("mode must be 'vulnerable' or 'secure'")
        self.mode = mode
        self.lock = threading.Lock()
        self.sessions: dict[str, str] = {}
        self.bearer_tokens = {f"{name}-bearer-token": name for name in ACCOUNTS}
        self.state = _seed_state()
        super().__init__((host, port), _Handler)
        self.openapi = _openapi(f"http://{host}:{self.server_address[1]}")


class VulnerableBookingApp(BookingApp):
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        super().__init__("vulnerable", host, port)


class SecureBookingApp(BookingApp):
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        super().__init__("secure", host, port)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the local booking-workflow corpus")
    parser.add_argument("mode", choices=["vulnerable", "secure"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8095)
    args = parser.parse_args(argv)
    cls = VulnerableBookingApp if args.mode == "vulnerable" else SecureBookingApp
    app = cls(args.host, args.port)
    print(f"{args.mode} booking fixture on http://{args.host}:{app.server_address[1]}")
    try:
        app.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
