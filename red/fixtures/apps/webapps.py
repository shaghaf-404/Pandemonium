"""Local, intentionally vulnerable and clean web fixtures for the Web & Session engine.

Both apps are tiny stdlib-only HTTP servers bound to loopback. They are the test
corpus for ``tests/test_web_session_engine.py`` and the manual walkthrough:

    python fixtures/apps/webapps.py vuln  --port 8080
    python fixtures/apps/webapps.py clean --port 8081

Nothing here talks to the internet. All credentials are disposable lab strings.
"""
from __future__ import annotations

import argparse
import re
import secrets
import time
import urllib.request
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

_ITEMS = {
    "1": "Item 1: lab widget alpha",
    "2": "Item 2: lab widget beta",
    "3": "Item 3: lab widget gamma",
}


def _param(path: str, name: str, default: str = "") -> str:
    values = parse_qs(urlsplit(path).query, keep_blank_values=True).get(name)
    return values[0] if values else default


def _cookies(header: str) -> dict:
    jar: dict = {}
    for piece in (header or "").split(";"):
        name, sep, value = piece.strip().partition("=")
        if sep:
            jar[name.strip()] = value.strip()
    return jar


def _loopback_callback(url: str) -> bool:
    """Keep the deliberately vulnerable fetch endpoint inside the local lab."""
    parts = urlsplit(url or "")
    return (parts.scheme in {"http", "https"}
            and (parts.hostname or "").lower() in {"127.0.0.1", "localhost", "::1"})


class _BaseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "pandemo-lab"
    sys_version = ""

    def log_message(self, *args):  # keep test output quiet
        return

    # -- helpers -----------------------------------------------------------

    def _send(self, status: int, body: str, *, headers: dict | None = None,
              set_cookie: str = "") -> None:
        self.server.state.setdefault("requests", []).append({
            "method": self.command, "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        })
        data = body.encode("utf-8")
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _form(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def _jar(self) -> dict:
        return _cookies(self.headers.get("Cookie", ""))

    def _csrf_page(self) -> str:
        token = "PDCANARY-" + secrets.token_hex(8)
        self.server.state["csrf_token"] = token
        return (
            "<html><body><h1>Pandemonium CSRF lab form</h1>"
            '<form action="/csrf" method="post">'
            f'<input type="hidden" name="csrf_token" value="{token}">'
            '<input name="comment"><input type="submit"></form>'
            "</body></html>"
        )

    def _index(self) -> str:
        return (
            "<html><body><h1>Pandemonium lab app</h1>"
            '<a href="/search?q=hello">Search</a> '
            '<a href="/echo?msg=hi">Echo</a> '
            '<a href="/profile?id=1">Profile</a> '
            '<a href="/brittle?id=1">Report</a> '
            '<a href="/comments">Comments</a>'
            '<form action="/comment" method="post">'
            '<input name="comment"><input type="submit"></form>'
            "</body></html>"
        )

    def do_OPTIONS(self):  # overridden by each app
        self._send(405, "method not allowed")

    def do_HEAD(self):
        self.do_GET()


class _VulnerableHandler(_BaseHandler):
    """Every classic weakness, deliberately: raw reflection, string SQL, weak cookies."""

    def _sid(self) -> str:
        jar = self._jar()
        sid = jar.get("session")
        if not sid:
            sid = secrets.token_hex(8)
        self.server.state["sessions"].setdefault(sid, {"user": None})
        return sid

    def do_GET(self):
        state = self.server.state
        path = urlsplit(self.path).path
        sid = self._sid()
        cookie = f"session={sid}; Path=/"  # deliberately no HttpOnly/Secure/SameSite

        if path == "/":
            self._send(200, self._index(), set_cookie=cookie)
        elif path == "/search":
            q = _param(self.path, "q")
            self._send(200, f"<html><body><h1>Search</h1><p>Results for: {q}</p></body></html>",
                       set_cookie=cookie)
        elif path == "/echo":
            msg = _param(self.path, "msg")
            self._send(200, f'<html><body><div class="msg">{msg}</div></body></html>',
                       set_cookie=cookie)
        elif path == "/profile":
            rows = _vulnerable_rows(_param(self.path, "id"))
            body = "<html><body><h1>Profile</h1><ul>" + "".join(
                f"<li>{row}</li>" for row in rows) + "</ul></body></html>"
            self._send(200, body, set_cookie=cookie)
        elif path == "/brittle":
            raw = _param(self.path, "id")
            if "'" in raw:
                self._send(500, f"<html><body><p>SQL syntax error near '{escape(raw)}'</p>"
                                "</body></html>", set_cookie=cookie)
            else:
                self._send(200, f"<html><body><p>Profile {escape(raw)}</p></body></html>",
                           set_cookie=cookie)
        elif path == "/sqli/error":
            raw = _param(self.path, "id")
            # An odd quote is the syntax break; a balanced `''` control stays clean.
            if raw.count("'") % 2:
                self._send(500, "<html><body><p>SQL syntax error: unclosed quotation</p>"
                                "</body></html>", set_cookie=cookie)
            else:
                self._send(200, f"<html><body><p>Profile {escape(raw)}</p></body></html>",
                           set_cookie=cookie)
        elif path == "/sqli/time":
            raw = _param(self.path, "id")
            match = re.search(r"sleep\((\d+(?:\.\d+)?)\)", raw, re.IGNORECASE)
            if match:
                time.sleep(min(float(match.group(1)), 2.0))  # bounded lab delay
            elif "sleep" in raw.lower():
                time.sleep(0.35)
            self._send(200, f"<html><body><p>Profile {escape(raw)}</p></body></html>",
                       set_cookie=cookie)
        elif path == "/sqli/error-reflect":
            # False-positive regression: an error-looking string is always present.
            self._send(200, "<html><body><p>SQL syntax error (static help text)</p>"
                            "</body></html>", set_cookie=cookie)
        elif path == "/sqli/time-fixed":
            # False-positive regression: a fixed server delay that does not track
            # the injected sleep value.
            if "sleep" in _param(self.path, "id").lower():
                time.sleep(0.35)
            self._send(200, "<html><body><p>fixed latency</p></body></html>",
                       set_cookie=cookie)
        elif path == "/csrf":
            self._send(200, self._csrf_page(), set_cookie=cookie)
        elif path == "/attribute":
            raw = _param(self.path, "q")
            self._send(200, f'<html><body><input value="{raw}"></body></html>',
                       set_cookie=cookie)
        elif path == "/attribute-single":
            raw = _param(self.path, "q")
            self._send(200, f"<html><body><input value='{raw}'></body></html>",
                       set_cookie=cookie)
        elif path == "/attribute-quoted":
            raw = _param(self.path, "q").replace("<", "&lt;").replace(">", "&gt;")
            self._send(200, f'<html><body><input value="{raw}"></body></html>',
                       set_cookie=cookie)
        elif path == "/fetch":
            callback = _param(self.path, "url")
            delay = _param(self.path, "delay")
            if not _loopback_callback(callback):
                self._send(400, "<html><body>callback outside the local lab</body></html>",
                           set_cookie=cookie)
            else:
                if delay:
                    try:
                        delay_s = float(delay)
                    except ValueError:
                        delay_s = 0.0
                    time.sleep(min(max(delay_s, 0.0), 1.0))
                try:
                    with urllib.request.urlopen(callback, timeout=1.0) as reply:
                        fetched = reply.read(64).decode("utf-8", "replace")
                    self._send(200, f"<html><body>fetched {escape(fetched)}</body></html>",
                               set_cookie=cookie)
                except Exception as exc:
                    self._send(502, f"<html><body>fetch failed: {escape(type(exc).__name__)}"
                                    "</body></html>", set_cookie=cookie)
        elif path == "/fetch-safe":
            self._send(200, "<html><body>fetch disabled</body></html>", set_cookie=cookie)
        elif path == "/cors/unsafe":
            origin = self.headers.get("Origin", "")
            self._send(200, "<html><body>CORS-CANARY sensitive lab data</body></html>",
                       headers={"Access-Control-Allow-Origin": origin,
                                "Access-Control-Allow-Credentials": "true"},
                       set_cookie=cookie)
        elif path == "/cors/wildcard":
            self._send(200, "<html><body>CORS-CANARY public lab data</body></html>",
                       headers={"Access-Control-Allow-Origin": "*"},
                       set_cookie=cookie)
        elif path == "/cors/null":
            origin = self.headers.get("Origin", "")
            allow = "null" if origin == "null" else ""
            self._send(200, "<html><body>CORS-CANARY null-origin data</body></html>",
                       headers={"Access-Control-Allow-Origin": allow,
                                "Access-Control-Allow-Credentials": "true"},
                       set_cookie=cookie)
        elif path == "/cors/safe":
            self._send(200, "<html><body>CORS-CANARY safe data</body></html>",
                       headers={"Access-Control-Allow-Origin": "http://127.0.0.1",
                                "Vary": "Origin"},
                       set_cookie=cookie)
        elif path == "/frame/unsafe":
            self._send(200, "<html><body>clickjacking canary</body></html>",
                       set_cookie=cookie)
        elif path == "/frame/safe":
            self._send(200, "<html><body>clickjacking canary</body></html>",
                       headers={"X-Frame-Options": "DENY",
                                "Content-Security-Policy": "frame-ancestors 'none'"},
                       set_cookie=cookie)
        elif path == "/frame/conflict":
            self._send(200, "<html><body>clickjacking canary</body></html>",
                       headers={"X-Frame-Options": "DENY",
                                "Content-Security-Policy": "frame-ancestors *"},
                       set_cookie=cookie)
        elif path == "/frame/allowlist":
            self._send(200, "<html><body>clickjacking canary</body></html>",
                       headers={"Content-Security-Policy":
                                "frame-ancestors https://trusted.example"},
                       set_cookie=cookie)
        elif path == "/frame/redirect":
            self._send(302, "<html><body>redirecting</body></html>",
                       headers={"Location": "/frame/safe"}, set_cookie=cookie)
        elif path == "/comments":
            body = "<html><body><h1>Comments</h1><ul>" + "".join(
                f"<li>{comment}</li>" for comment in state["comments"]) + "</ul></body></html>"
            self._send(200, body, set_cookie=cookie)
        elif path == "/login":
            self._send(200, '<html><body><form action="/login" method="post">'
                            '<input name="username"><input name="password" type="password">'
                            "</form></body></html>", set_cookie=cookie)
        elif path == "/account":
            if sid in state["authenticated"]:
                user = state["sessions"].get(sid, {}).get("user") or "user"
                self._send(200, f"<html><body><h1>Welcome {escape(user)}</h1></body></html>",
                           set_cookie=cookie)
            else:
                self._send(401, "<html><body><h1>Unauthorized</h1></body></html>",
                           set_cookie=cookie)
        else:
            self._send(404, "<html><body>not found</body></html>", set_cookie=cookie)

    def do_POST(self):
        state = self.server.state
        path = urlsplit(self.path).path
        sid = self._sid()
        cookie = f"session={sid}; Path=/"

        if path == "/comment":
            comment = self._form().get("comment", "")
            state["comments"].append(comment)  # stored raw -> stored XSS
            self._send(200, "<html><body><p>comment posted</p></body></html>",
                       set_cookie=cookie)
        elif path == "/csrf":
            form = self._form()
            if not form.get("csrf_token") or form.get("csrf_token") != state.get("csrf_token"):
                self._send(403, "<html><body><p>CSRF token rejected</p></body></html>",
                           set_cookie=cookie)
            else:
                comment = form.get("comment", "")
                state["comments"].append(comment)
                # Deliberately reflect raw to exercise the XSS oracle through a
                # token-protected multi-step submission.
                self._send(200, f"<html><body><div>{comment}</div></body></html>",
                           set_cookie=cookie)
        elif path == "/sqli/error":
            raw = self._form().get("id", "")
            if raw.count("'") % 2:
                self._send(500, "<html><body><p>SQL syntax error: unclosed quotation</p>"
                                "</body></html>", set_cookie=cookie)
            else:
                self._send(200, f"<html><body><p>Profile {escape(raw)}</p></body></html>",
                           set_cookie=cookie)
        elif path == "/sqli/time":
            raw = self._form().get("id", "")
            match = re.search(r"sleep\((\d+(?:\.\d+)?)\)", raw, re.IGNORECASE)
            if match:
                time.sleep(min(float(match.group(1)), 2.0))
            elif "sleep" in raw.lower():
                time.sleep(0.35)
            self._send(200, f"<html><body><p>Profile {escape(raw)}</p></body></html>",
                       set_cookie=cookie)
        elif path == "/login":
            form = self._form()
            state["authenticated"].add(sid)  # adopts an attacker-supplied id
            state["sessions"][sid]["user"] = form.get("username") or "user"
            self._send(200, "<html><body><p>login ok</p></body></html>", set_cookie=cookie)
        elif path == "/logout":
            # deliberately does not invalidate the server-side session
            self._send(200, "<html><body><p>logged out</p></body></html>", set_cookie=cookie)
        else:
            self._send(404, "<html><body>not found</body></html>", set_cookie=cookie)

    def do_OPTIONS(self):
        path = urlsplit(self.path).path
        self.send_response(200)
        if path.startswith("/cors/"):
            origin = self.headers.get("Origin", "")
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "X-Probe")
        else:
            self.send_header("Allow", "GET, POST, PUT, DELETE, OPTIONS, TRACE")
        self.send_header("Content-Length", "0")
        self.end_headers()


class _CleanHandler(_BaseHandler):
    """The control app: encoded output, literal lookups, safe rotation and headers."""

    _HEADERS = {
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        "Referrer-Policy": "no-referrer",
    }

    def _send(self, status, body, *, headers=None, set_cookie=""):
        merged = dict(self._HEADERS)
        merged.update(headers or {})
        super()._send(status, body, headers=merged, set_cookie=set_cookie)

    def _cookie(self, sid: str) -> str:
        return f"session={sid}; HttpOnly; SameSite=Lax; Path=/"

    def do_GET(self):
        state = self.server.state
        path = urlsplit(self.path).path
        jar = self._jar()
        sid = jar.get("session") or secrets.token_hex(8)
        state["sessions"].setdefault(sid, {"user": None})

        if path == "/":
            self._send(200, self._index(), set_cookie=self._cookie(sid))
        elif path == "/search":
            q = escape(_param(self.path, "q"))
            self._send(200, f"<html><body><h1>Search</h1><p>Results for: {q}</p></body></html>",
                       set_cookie=self._cookie(sid))
        elif path == "/echo":
            msg = escape(_param(self.path, "msg"))
            self._send(200, f'<html><body><div class="msg">{msg}</div></body></html>',
                       set_cookie=self._cookie(sid))
        elif path == "/profile":
            rows = _clean_rows(_param(self.path, "id"))
            body = "<html><body><h1>Profile</h1><ul>" + "".join(
                f"<li>{row}</li>" for row in rows) + "</ul></body></html>"
            self._send(200, body, set_cookie=self._cookie(sid))
        elif path == "/brittle":
            self._send(200, "<html><body><p>No results</p></body></html>",
                       set_cookie=self._cookie(sid))
        elif path == "/sqli/error":
            self._send(200, "<html><body><p>No results</p></body></html>",
                       set_cookie=self._cookie(sid))
        elif path == "/sqli/time":
            self._send(200, "<html><body><p>No results</p></body></html>",
                       set_cookie=self._cookie(sid))
        elif path in ("/sqli/error-reflect", "/sqli/time-fixed"):
            self._send(200, "<html><body><p>No results</p></body></html>",
                       set_cookie=self._cookie(sid))
        elif path == "/csrf":
            self._send(200, self._csrf_page(), set_cookie=self._cookie(sid))
        elif path == "/attribute":
            q = escape(_param(self.path, "q"))
            self._send(200, f'<html><body><input value="{q}"></body></html>',
                       set_cookie=self._cookie(sid))
        elif path == "/attribute-single":
            q = escape(_param(self.path, "q"))
            self._send(200, f"<html><body><input value='{q}'></body></html>",
                       set_cookie=self._cookie(sid))
        elif path == "/attribute-quoted":
            q = escape(_param(self.path, "q"), quote=True)
            self._send(200, f'<html><body><input value="{q}"></body></html>',
                       set_cookie=self._cookie(sid))
        elif path == "/fetch-safe":
            self._send(200, "<html><body>fetch disabled</body></html>",
                       set_cookie=self._cookie(sid))
        elif path == "/cors/safe":
            origin = self.headers.get("Origin", "")
            allow = "http://127.0.0.1" if origin == "http://127.0.0.1" else ""
            self._send(200, "<html><body>CORS-CANARY safe data</body></html>",
                       headers={"Access-Control-Allow-Origin": allow, "Vary": "Origin"},
                       set_cookie=self._cookie(sid))
        elif path == "/frame/safe":
            self._send(200, "<html><body>clickjacking canary</body></html>",
                       set_cookie=self._cookie(sid))
        elif path == "/frame/redirect":
            self._send(302, "<html><body>redirecting</body></html>",
                       headers={"Location": "/frame/safe"}, set_cookie=self._cookie(sid))
        elif path == "/comments":
            body = "<html><body><h1>Comments</h1><ul>" + "".join(
                f"<li>{escape(c)}</li>" for c in state["comments"]) + "</ul></body></html>"
            self._send(200, body, set_cookie=self._cookie(sid))
        elif path == "/login":
            self._send(200, '<html><body><form action="/login" method="post">'
                            '<input name="username"><input name="password" type="password">'
                            "</form></body></html>", set_cookie=self._cookie(sid))
        elif path == "/account":
            if sid in state["authenticated"]:
                user = state["sessions"].get(sid, {}).get("user") or "user"
                self._send(200, f"<html><body><h1>Welcome {escape(user)}</h1></body></html>",
                           set_cookie=self._cookie(sid))
            else:
                self._send(401, "<html><body><h1>Unauthorized</h1></body></html>",
                           set_cookie=self._cookie(sid))
        else:
            self._send(404, "<html><body>not found</body></html>", set_cookie=self._cookie(sid))

    def do_POST(self):
        state = self.server.state
        path = urlsplit(self.path).path
        jar = self._jar()

        if path == "/comment":
            comment = self._form().get("comment", "")
            state["comments"].append(comment)  # stored, then escaped on render
            self._send(200, "<html><body><p>comment posted</p></body></html>")
        elif path == "/csrf":
            form = self._form()
            if not form.get("csrf_token") or form.get("csrf_token") != state.get("csrf_token"):
                self._send(403, "<html><body><p>CSRF token rejected</p></body></html>")
            else:
                comment = escape(form.get("comment", ""))
                state["comments"].append(comment)
                self._send(200, f"<html><body><div>{comment}</div></body></html>")
        elif path in ("/sqli/error", "/sqli/time"):
            self._send(200, "<html><body><p>No results</p></body></html>")
        elif path == "/login":
            form = self._form()
            old = jar.get("session")
            if old:
                state["authenticated"].discard(old)  # rotate: old id is dropped
            sid = secrets.token_hex(16)
            state["sessions"][sid] = {"user": form.get("username") or "user"}
            state["authenticated"].add(sid)
            self._send(200, "<html><body><p>login ok</p></body></html>", set_cookie=self._cookie(sid))
        elif path == "/logout":
            sid = jar.get("session")
            if sid:
                state["authenticated"].discard(sid)
            self._send(200, "<html><body><p>logged out</p></body></html>",
                       set_cookie="session=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/")
        else:
            self._send(404, "<html><body>not found</body></html>")

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, POST, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()


def _vulnerable_rows(raw: str) -> list[str]:
    """A tiny SQL-string simulation that is genuinely injectable."""
    id_part = raw
    if "' AND '" in raw:
        id_part, condition = raw.split("' AND '", 1)
        if condition.startswith("1'='2"):
            return []
    elif " AND " in raw:
        id_part, condition = raw.split(" AND ", 1)
        if condition.strip() == "1=2":
            return []
    item = _ITEMS.get(id_part.strip())
    return [item] if item else []


def _clean_rows(raw: str) -> list[str]:
    """A literal lookup: injection payloads simply never match a row."""
    item = _ITEMS.get(raw.strip())
    return [item] if item else []


class _AppServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.state = {"comments": [], "sessions": {}, "authenticated": set(),
                      "requests": [], "csrf_token": ""}


class VulnerableApp(_AppServer):
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        super().__init__((host, port), _VulnerableHandler)


class CleanApp(_AppServer):
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        super().__init__((host, port), _CleanHandler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the local web test corpus")
    parser.add_argument("mode", choices=["vuln", "clean"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)
    app = VulnerableApp(args.host, args.port) if args.mode == "vuln" else CleanApp(args.host, args.port)
    print(f"{args.mode} fixture on http://{args.host}:{app.server_address[1]} (Ctrl+C to stop)")
    try:
        app.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
