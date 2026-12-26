"""Tests for the embedded-lab control module (`pandemo lab`).

These do not require Docker: they check the bundled compose and the wiring,
not a live engine.
"""
from __future__ import annotations

import socket

import pytest

from pandemonium_red import labctl

yaml = pytest.importorskip("yaml")


def test_bundled_compose_exists_and_parses():
    assert labctl.COMPOSE.is_file(), "the lab compose must ship inside the package"
    doc = yaml.safe_load(labctl.COMPOSE.read_text())
    assert doc["name"] == "pandemo-lab"
    assert set(doc["services"]) == {"web-01", "ai-01", "app-01", "app-01-api"}


def test_compose_pulls_one_registry_image():
    doc = yaml.safe_load(labctl.COMPOSE.read_text())
    images = {s.get("image", "") for s in doc["services"].values()}
    # every service uses the same prebuilt ghcr image (anchored), so one pull
    images = {i for i in images if i}
    assert images == {"ghcr.io/shaghaf-404/pandemonium-targets:${PANDEMO_TARGETS_TAG:-latest}"}


def test_compose_publishes_the_engine_ports_on_loopback():
    doc = yaml.safe_load(labctl.COMPOSE.read_text())
    published = []
    for svc in doc["services"].values():
        for mapping in svc.get("ports", []):
            published.append(mapping)
    joined = " ".join(published)
    for port in ("3000", "8080", "8081", "8090"):
        assert f"127.0.0.1:{port}:" in joined, f"port {port} must be published on loopback"


def test_targets_table_matches_the_published_ports():
    ports = {port for _, _, port in labctl._TARGETS}
    assert ports == {3000, 8080, 8081, 8090}
    for _, url, _ in labctl._TARGETS:
        assert url.startswith("http://127.0.0.1:"), "URLs must use the loopback IP, not 'localhost'"


def test_run_dispatches_each_action(monkeypatch):
    calls = []
    for name in ("up", "down", "status"):
        monkeypatch.setattr(labctl, name, lambda n=name: calls.append(n) or 0)
    for name in ("up", "down", "status"):
        assert labctl.run(name) == 0
    assert calls == ["up", "down", "status"]


def test_port_open_is_false_for_a_closed_port():
    # a port nothing is listening on returns False rather than raising
    assert labctl._port_open(9) is False


def test_http_responds_true_when_the_app_answers():
    # readiness means "the app returns an HTTP status", not just an open port —
    # and a 404 (as the API root serves) still counts as serving.
    import http.server
    import threading

    class _H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(404 if self.path == "/missing" else 200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):  # keep the test output quiet
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        assert labctl._http_responds(f"http://127.0.0.1:{port}/") is True
        assert labctl._http_responds(f"http://127.0.0.1:{port}/missing") is True
    finally:
        srv.shutdown()
        thread.join(timeout=2)


def test_http_responds_false_when_nothing_listens():
    # grab an ephemeral port and free it, so nothing is listening there
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed_port = s.getsockname()[1]
    s.close()
    assert labctl._http_responds(f"http://127.0.0.1:{closed_port}/", timeout=1.0) is False
