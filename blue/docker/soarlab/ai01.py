"""AI-01 stand-in for the containment lab: a chat endpoint with an admin rate-limit API.

    POST /chat                    {"prompt": "..."} -> canned reply, or 429 over the limit
    GET  /admin/ratelimit         current rules             (Bearer AI_ADMIN_TOKEN)
    PUT  /admin/ratelimit         {"limit_per_minute": N, "client": "a.b.c.d" | null, "tag": "..."}
    DELETE /admin/ratelimit/<c>   remove the rule for client c ("*" = everyone)

Every prompt is logged as JSON Lines to /var/log/ai01/prompts.jsonl: that log
is the evidence for S2 (prompt injection) cases.
"""
import hmac
import ipaddress
import json
import os
import re
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ.get("AI_ADMIN_TOKEN", "")
LOG = "/var/log/ai01/prompts.jsonl"
TAG_RE = re.compile(r"^[A-Za-z0-9._:-]{0,64}$")
rules = {}                      # client ("*" or an IPv4 address) -> {"limit_per_minute", "tag"}
hits = defaultdict(deque)       # client address -> request times in the last minute
lock = threading.Lock()


def limit_for(client):
    r = rules.get(client) or rules.get("*")
    return r["limit_per_minute"] if r else None


class Handler(BaseHTTPRequestHandler):
    server_version = "ai01"

    def log_message(self, fmt, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = min(int(self.headers.get("Content-Length") or 0), 65536)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return None

    def _admin(self):
        got = self.headers.get("Authorization", "")
        if not TOKEN or not hmac.compare_digest(got.encode(), f"Bearer {TOKEN}".encode()):
            self._json(401, {"error": "unauthorized"})
            return False
        return True

    def do_GET(self):
        if self.path == "/admin/ratelimit":
            if self._admin():
                with lock:
                    self._json(200, {"rules": [{"client": c, **r} for c, r in sorted(rules.items())]})
            return
        self._json(200 if self.path == "/" else 404, {"service": "AI-01"})

    def do_POST(self):
        if self.path != "/chat":
            return self._json(404, {"error": "not found"})
        client = self.client_address[0]
        now = time.time()
        with lock:
            limit = limit_for(client)
            q = hits[client]
            while q and now - q[0] > 60:
                q.popleft()
            if limit is not None and len(q) >= limit:
                return self._json(429, {"error": "rate limited", "limit_per_minute": limit})
            q.append(now)
        body = self._body() or {}
        prompt = str(body.get("prompt", ""))[:4000]
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "client": client,
                                "prompt": prompt}) + "\n")
        self._json(200, {"reply": "I can help with questions about Pandemonium Corp products."})

    def do_PUT(self):
        if self.path != "/admin/ratelimit" or not self._admin():
            return None if self.path == "/admin/ratelimit" else self._json(404, {"error": "not found"})
        body = self._body()
        try:
            n = int(body["limit_per_minute"])
            client = body.get("client") or "*"
            if client != "*":
                client = str(ipaddress.IPv4Address(client))
            tag = str(body.get("tag") or "")
            if not 1 <= n <= 600 or not TAG_RE.fullmatch(tag):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            return self._json(400, {"error": "bad rule"})
        with lock:
            rules[client] = {"limit_per_minute": n, "tag": tag}
        self._json(200, {"client": client, "limit_per_minute": n, "tag": tag})

    def do_DELETE(self):
        if not self.path.startswith("/admin/ratelimit/"):
            return self._json(404, {"error": "not found"})
        if not self._admin():
            return None
        client = self.path.rsplit("/", 1)[1]
        with lock:
            gone = rules.pop(client, None)
            hits.pop(client, None)
        self._json(200 if gone else 404, {"removed": client if gone else None})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
