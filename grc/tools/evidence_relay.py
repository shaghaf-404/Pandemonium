"""Add a service token to evidence sent by a client that cannot send one itself.

Red's gateway sends no Authorization header today (Blue's client does since pull request 61). Until it does, run this small relay on the
client's own computer and point the client at it:

    GRC_SERVICE_TOKEN_FILE=~/.grc/svc-blue.token python grc/tools/evidence_relay.py --grc http://10.10.98.20:8765 --port 8770
    PANDEMONIUM_GRC_URL=http://127.0.0.1:8770        (Blue)      PANDEMO_GRC_URL=http://127.0.0.1:8770   (Red)

It listens on loopback only, forwards GET requests under /api/v1/ and POST requests to the two evidence endpoints, and
refuses everything else. A web page that is open on this computer cannot use it: requests from a browser, for another
host name or with another content type than JSON are refused. It never logs the token or a request body. Any program that
can reach the loopback port can submit evidence as this service, so run it only on a computer the team trusts. It does not encrypt the link to GRC.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

EVIDENCE = {"/api/v1/findings", "/api/v1/incidents"}
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
MAX_BODY = 1_048_576
TIMEOUT_SEC = 30


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None     # a redirect would carry the token to another address


class Relay(BaseHTTPRequestHandler):
    timeout = TIMEOUT_SEC

    def __init__(self, *args, grc, token, **kwargs):
        self.grc, self.token = grc, token
        super().__init__(*args, **kwargs)

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def refuse(self, status, message):
        self.reply(status, json.dumps({"error": f"relay: {message}"}).encode())

    def forward(self, data=None):
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if data is not None:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(self.grc + self.path, data=data, headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        try:
            with opener.open(request, timeout=TIMEOUT_SEC) as response:
                status, body = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, body = error.code, error.read()
        except OSError:
            self.refuse(503, "GRC is not reachable")      # Blue keeps a 503 in its outbox and sends it again
            return
        self.reply(status, body)

    def from_client(self):
        """A program on this computer. A browser names the page in Origin, and a rebound DNS name shows in Host."""
        try:
            host = urlsplit("//" + self.headers.get("Host", "")).hostname
        except ValueError:
            return False
        return host in LOOPBACK and self.headers.get("Origin") is None

    def do_GET(self):
        if not self.from_client():
            self.refuse(403, "only direct requests from this computer are relayed")
        elif urlsplit(self.path).path.startswith("/api/v1/"):
            self.forward()
        else:
            self.refuse(404, "only /api/v1/ is relayed")

    def do_POST(self):
        size = self.headers.get("Content-Length", "")
        if not size.isdigit() or not 0 < int(size) <= MAX_BODY:
            self.refuse(413, "expected a body of at most 1 MiB")
        elif not self.from_client() or self.headers.get_content_type() != "application/json":
            self.rfile.read(int(size))
            self.refuse(403, "only direct JSON requests from this computer are relayed")
        elif self.path not in EVIDENCE:
            self.rfile.read(int(size))
            self.refuse(403, "only findings and incidents are relayed")
        else:
            self.forward(self.rfile.read(int(size)))


def read_token():
    path = os.environ.get("GRC_SERVICE_TOKEN_FILE")
    token = Path(path).expanduser().read_text(encoding="utf-8").strip() if path else os.environ.get("GRC_SERVICE_TOKEN", "").strip()
    if not token or any(c.isspace() for c in token):
        raise SystemExit("Put the raw token alone in a file and name it in GRC_SERVICE_TOKEN_FILE")
    return token


def server(grc, token, port=0):
    parts = urlsplit(grc)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.path.strip("/"):
        raise SystemExit("--grc must look like http://10.10.98.20:8765")
    return ThreadingHTTPServer(("127.0.0.1", port), partial(Relay, grc=grc.rstrip("/"), token=token))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--grc", required=True, help="GRC address, for example http://10.10.98.20:8765")
    parser.add_argument("--port", type=int, default=8770)
    args = parser.parse_args()
    with server(args.grc, read_token(), args.port) as httpd:
        print(f"Relay on http://127.0.0.1:{httpd.server_port} -> {args.grc}", file=sys.stderr, flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
