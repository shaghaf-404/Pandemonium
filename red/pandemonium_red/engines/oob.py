"""An out-of-band interaction server — the independent channel for SSRF / blind proofs.

The engine gives a target a unique callback URL (``oob.url(token)``). If the
target is vulnerable (e.g. SSRF), it fetches that URL, and the hit is recorded
here. Proof is deterministic: either our listener received a request for that
token or it did not — not an inference from the target's own output.

Local, stdlib-only, bound to 127.0.0.1. Run it inside a ``with`` block.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@dataclass
class Interaction:
    token: str
    method: str
    path: str
    remote: str
    headers: dict = field(default_factory=dict)


class OOBServer:
    """A threaded loopback HTTP listener that records callbacks by token."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self.port = port
        self._interactions: list[Interaction] = []
        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> "OOBServer":
        server = self
        class _Handler(BaseHTTPRequestHandler):
            def _record(self):
                token = self.path.strip("/").split("/", 1)[0]
                server._add(Interaction(
                    token=token, method=self.command, path=self.path,
                    remote=self.client_address[0], headers=dict(self.headers)))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
            do_GET = _record
            do_POST = _record
            def log_message(self, *a):  # silence
                return
        self._httpd = ThreadingHTTPServer((self.host, self.port), _Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None

    def __enter__(self) -> "OOBServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # -- callbacks ---------------------------------------------------------

    def _add(self, interaction: Interaction) -> None:
        with self._lock:
            self._interactions.append(interaction)

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def url(self, token: str) -> str:
        """The callback URL to hand a target for a given token."""
        return f"{self.base_url}/{token}"

    def received(self, token: str) -> list[Interaction]:
        with self._lock:
            return [i for i in self._interactions if i.token == token]

    def was_hit(self, token: str) -> bool:
        return bool(self.received(token))
