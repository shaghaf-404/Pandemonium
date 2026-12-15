"""A small test shop that runs on this PC, outside Docker, for a live end-to-end test.

It listens on 127.0.0.1 only and has:

* ``/`` and ``/search?q=`` : a product page and a search box;
* ``POST /login`` with HTTP basic auth: three accounts (alice, bob, carol)
  with random passwords made once in ``var/localsite/accounts.json``. A wrong
  password is 401; a locked account is 423 whatever the password;
* ``/admin/...`` : the admin API SOAR uses (bearer token from
  ``var/localsite/site.env``): list accounts, lock one, unlock one.

Every customer request is written to ``var/localsite/http.log`` as one JSON
line in the layout of Zeek's ``http.log`` (``ts``, ``id.orig_h``, ``method``,
``uri``, ``status_code``, ``username`` and so on), so Blue reads it with the
parser and Sigma rules it already uses for Zeek. Zeek itself does not run on
Windows outside Docker; the site is its own sensor here. Admin calls go to
``admin.log`` instead, so SOAR's own calls are never mistaken for an attack.
"""
from __future__ import annotations

import base64
import hmac
import html
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from ..replay.compose import BLUE_DIR

DIR = BLUE_DIR / "var" / "localsite"
LOG = DIR / "http.log"
ADMIN_LOG = DIR / "admin.log"
ACCOUNTS = DIR / "accounts.json"
ENV_FILE = DIR / "site.env"
HOST, PORT = "127.0.0.1", 8090
USERS = ("alice", "bob", "carol")
PRODUCTS = ["Blue team mug", "Packet capture poster", "Sigma rule stickers", "Firewall plush", "SOC night lamp"]
_lock = threading.Lock()


def admin_token(create: bool = True) -> str:
    """The admin API token, random per PC, kept in var/localsite/site.env (git-ignored)."""
    if not ENV_FILE.exists():
        if not create:
            return ""
        DIR.mkdir(parents=True, exist_ok=True)
        ENV_FILE.write_text(f"LOCALSITE_ADMIN_TOKEN={secrets.token_urlsafe(24)}\n", encoding="utf-8")
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        if line.startswith("LOCALSITE_ADMIN_TOKEN="):
            return line.split("=", 1)[1].strip()
    return ""


def accounts(create: bool = True) -> dict[str, dict[str, Any]]:
    if not ACCOUNTS.exists():
        if not create:
            return {}
        DIR.mkdir(parents=True, exist_ok=True)
        data = {u: {"password": secrets.token_urlsafe(10), "locked": False, "locked_by": None} for u in USERS}
        ACCOUNTS.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return json.loads(ACCOUNTS.read_text(encoding="utf-8"))


def _save(data: dict[str, dict[str, Any]]) -> None:
    tmp = ACCOUNTS.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(ACCOUNTS)


def _append(path: Path, rec: dict[str, Any]) -> None:
    with _lock, open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")


PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Test shop</title>
<style>body{{font:16px system-ui;margin:40px auto;max-width:640px;color:#1c2430}}
input,button{{font:inherit;padding:6px 10px}}li{{margin:4px 0}}.note{{color:#667}}</style></head><body>
<h1>Test shop</h1><p class="note">A practice target for Blue on this PC (127.0.0.1 only).</p>
<form action="/search"><input name="q" value="{q}" placeholder="Search"> <button>Search</button></form>
<ul>{items}</ul></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "TestShop/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):  # the JSON log replaces the default stderr line
        pass

    # -- helpers ---------------------------------------------------------------------

    def _send(self, code: int, body: str | bytes, ctype: str = "text/html; charset=utf-8", extra=None) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)
        self._status = code

    def _json(self, code: int, obj: Any) -> None:
        self._send(code, json.dumps(obj), "application/json")

    def _basic(self) -> tuple[str | None, str | None]:
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "):
            return None, None
        try:
            user, _, pw = base64.b64decode(h[6:]).decode("utf-8", "replace").partition(":")
            return user[:64], pw
        except ValueError:
            return None, None

    def _record(self, user: str | None, body_len: int) -> None:
        client, cport = self.client_address[:2]
        _append(LOG, {
            "_path": "http", "ts": round(time.time(), 6), "uid": "L" + secrets.token_hex(8),
            "id.orig_h": client, "id.orig_p": cport, "id.resp_h": self.server.server_address[0],
            "id.resp_p": self.server.server_address[1], "trans_depth": 1, "method": self.command,
            "host": self.headers.get("Host"), "uri": self.path, "user_agent": self.headers.get("User-Agent"),
            "status_code": getattr(self, "_status", None), "username": user, "request_body_len": body_len,
            "_sensor": "testshop",
        })

    # -- customer side -------------------------------------------------------------

    def do_GET(self):
        if self.path.startswith("/admin/"):
            return self._admin()
        u = urlparse(self.path)
        if u.path == "/":
            items = "".join(f"<li>{html.escape(p)}</li>" for p in PRODUCTS)
            self._send(200, PAGE.format(q="", items=items))
        elif u.path == "/search":
            q = (parse_qs(u.query).get("q") or [""])[0]
            hits = [p for p in PRODUCTS if q.lower() in p.lower()]
            items = "".join(f"<li>{html.escape(p)}</li>" for p in hits) or "<li>No products found.</li>"
            self._send(200, PAGE.format(q=html.escape(q), items=items))
        else:
            self._send(404, "Not found", "text/plain")
        self._record(None, 0)

    def do_POST(self):
        if self.path.startswith("/admin/"):
            return self._admin()
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(min(n, 65536))
        user, pw = self._basic()
        if urlparse(self.path).path != "/login":
            self._send(404, "Not found", "text/plain")
        elif not user:
            self._send(401, "Sign in required", "text/plain", {"WWW-Authenticate": 'Basic realm="shop"'})
        else:
            acc = accounts().get(user)
            if acc and acc["locked"]:
                self._send(423, "Account locked", "text/plain")
            elif acc and hmac.compare_digest(str(acc["password"]), str(pw or "")):
                self._send(200, f"Welcome, {user}", "text/plain")
            else:
                self._send(401, "Wrong user name or password", "text/plain")
        self._record(user, n)

    # -- admin API (SOAR) ----------------------------------------------------------

    def _admin(self):
        token = admin_token()
        given = self.headers.get("Authorization", "")
        ok = bool(token) and hmac.compare_digest(given, f"Bearer {token}")
        n = int(self.headers.get("Content-Length") or 0)
        body = {}
        if n:
            try:
                body = json.loads(self.rfile.read(min(n, 65536)) or b"{}")
            except ValueError:
                body = {}
        path = urlparse(self.path).path
        if not ok:
            self._json(401, {"error": "admin token required"})
        elif self.command == "GET" and path == "/admin/accounts":
            self._json(200, {"accounts": [{"user": u, "locked": a["locked"], "locked_by": a.get("locked_by")}
                                          for u, a in sorted(accounts().items())]})
        elif self.command == "POST" and path in ("/admin/lock", "/admin/unlock"):
            user = str(body.get("user") or "")
            with _lock:
                data = accounts()
                if user not in data:
                    self._json(404, {"error": f"no account {user!r}"})
                else:
                    locking = path.endswith("/lock")
                    data[user]["locked"] = locking
                    data[user]["locked_by"] = str(body.get("tag") or "")[:64] if locking else None
                    _save(data)
                    self._json(200, {"user": user, "locked": locking})
        else:
            self._json(404, {"error": "unknown admin call"})
        client = self.client_address[0]
        _append(ADMIN_LOG, {"ts": round(time.time(), 3), "client": client, "method": self.command, "path": path,
                            "status": getattr(self, "_status", None), "authorized": ok})


def serve(host: str = HOST, port: int = PORT) -> ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("the test shop only listens on 127.0.0.1")
    accounts()
    admin_token()
    return ThreadingHTTPServer((host, port), Handler)
