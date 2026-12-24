"""TASK 010 — secure communication with the backend services (HexStrike, GRC, Ollama).

These are operator-configured services, not attack targets, so they have their own policy
(``pandemonium_red.backend``). Only local controlled servers and mocks are used; nothing
leaves the machine. Where a test must prove "no network activity", a tripwire fails it if a
socket is opened.
"""
from __future__ import annotations

import collections
import ipaddress
import json
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pandemonium_red import backend as backend_mod  # noqa: E402
from pandemonium_red import cli  # noqa: E402
from pandemonium_red.allowlist import Allowlist  # noqa: E402
from pandemonium_red.backend import (  # noqa: E402
    BackendClient, BackendError, BackendHTTPError, BackendPolicyError, BackendProtocolError,
    BackendRedirectError, BackendResponseTooLargeError, BackendTimeoutError,
    BackendUnavailableError, BackendURLError, check_backend_address, parse_backend_url,
    sanitize_url_for_display,
)
from pandemonium_red.engines import http as http_mod  # noqa: E402
from pandemonium_red.engines.budget import RequestBudget  # noqa: E402
from pandemonium_red.engines.http import HttpClient  # noqa: E402
from pandemonium_red.exceptions import PandemoniumRedError, TargetNotAllowedError  # noqa: E402
from pandemonium_red.executor import ExecutorError, HexStrikeExecutor  # noqa: E402
from pandemonium_red.findings import ChainStep, Finding  # noqa: E402
from pandemonium_red.gateway import AssetProfile, Gateway, GatewayError  # noqa: E402
from pandemonium_red.orchestrator import Campaign  # noqa: E402
from pandemonium_red.planner import FallbackPlanner, LLMPlanner, RulePlanner  # noqa: E402
from pandemonium_red.verify import default_registry  # noqa: E402

REAL_GETADDRINFO = socket.getaddrinfo
LAB = Allowlist.from_entries(["172.16.10.0/24", "127.0.0.1/32"], resolve=False)
SECRET = "tok-9f8e7d6c5b4a-SECRET"


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

class Srv:
    """A tiny controlled HTTP(S) server. ``handler(h)`` serves every request."""

    def __init__(self, handler, tls_ctx=None):
        self.requests: list[dict] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def _serve(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                outer.requests.append({"method": self.command, "path": self.path,
                                       "headers": {k.lower(): v for k, v in self.headers.items()},
                                       "body": body})
                handler(self)

            do_GET = do_POST = do_PUT = _serve

            def log_message(self, *a):
                pass

        class S(ThreadingHTTPServer):
            daemon_threads = True

        self.httpd = S(("127.0.0.1", 0), H)
        if tls_ctx is not None:
            self.httpd.socket = tls_ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=lambda: self.httpd.serve_forever(poll_interval=0.02), daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class RawSrv:
    """A raw TCP server: ``fn(conn)`` decides exactly what bytes (if any) are sent."""

    def __init__(self, fn):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.fn, self.closed = fn, False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.closed:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        try:
            self.fn(conn)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.closed = True
        self.sock.close()


@pytest.fixture
def serve():
    made = []

    def _make(handler, **kw):
        s = Srv(handler, **kw)
        made.append(s)
        return s

    yield _make
    for s in made:
        s.close()


@pytest.fixture
def raw():
    made = []

    def _make(fn):
        s = RawSrv(fn)
        made.append(s)
        return s

    yield _make
    for s in made:
        s.close()


def reply(body=b"", status=200, headers=None):
    def handler(h):
        h.send_response(status)
        for k, v in (headers or {}).items():
            h.send_header(k, v)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)
    return handler


def jreply(obj, status=200, headers=None):
    return reply(json.dumps(obj).encode(), status, {"Content-Type": "application/json", **(headers or {})})


def closed_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
                "all_proxy", "no_proxy", cli.HEXSTRIKE_ENV, cli.GRC_ENV, cli.OLLAMA_ENV):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def tripwire(monkeypatch):
    """Fail if anything tries to open a network connection."""
    def boom(*a, **k):
        raise AssertionError(f"network activity attempted: {a!r}")
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)


@pytest.fixture
def spy(monkeypatch):
    """Record every (ips, port) the transport connects to."""
    calls: list[tuple] = []
    real = http_mod._connect_pinned

    def wrapped(ips, port, timeout, deadline):
        calls.append((tuple(str(i) for i in ips), port))
        return real(ips, port, timeout, deadline)

    monkeypatch.setattr(http_mod, "_connect_pinned", wrapped)
    return calls


class FakeDNS:
    def __init__(self, monkeypatch):
        self.answers: dict[str, list] = {}
        self.calls: collections.Counter = collections.Counter()
        monkeypatch.setattr(socket, "getaddrinfo", self)

    def __call__(self, host, port, *a, **k):
        try:
            ipaddress.ip_address(host)
            return REAL_GETADDRINFO(host, port, *a, **k)
        except ValueError:
            pass
        self.calls[host] += 1
        seq = self.answers[host]
        ips = seq[min(self.calls[host] - 1, len(seq) - 1)]
        if isinstance(ips, Exception):
            raise ips
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (ip, port or 0)) for ip in ips]


@pytest.fixture
def dns(monkeypatch):
    return FakeDNS(monkeypatch)


def bc(url, **kw) -> BackendClient:
    kw.setdefault("total_timeout", 5.0)
    return BackendClient(kw.pop("service", "HexStrike"), url, **kw)


# --------------------------------------------------------------------------
# 1. configuration: URL validation
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url,canonical", [
    ("http://127.0.0.1:8888", "http://127.0.0.1:8888"),
    ("http://127.0.0.1:8888/", "http://127.0.0.1:8888"),
    ("HTTP://LocalHost:11434", "http://localhost:11434"),
    ("http://host.docker.internal:8888", "http://host.docker.internal:8888"),
    ("http://hexstrike:8888", "http://hexstrike:8888"),          # a compose service name
    ("http://my_service.internal:80", "http://my_service.internal"),
    ("https://[::1]:8765", "https://[::1]:8765"),
    ("http://[fd00::5]:9000/prefix/", "http://[fd00::5]:9000/prefix"),
    ("http://10.1.2.3", "http://10.1.2.3"),
    ("http://172.17.0.1:8888", "http://172.17.0.1:8888"),         # docker bridge
    ("http://192.168.1.5:8765", "http://192.168.1.5:8765"),
    ("http://100.64.0.9:8765", "http://100.64.0.9:8765"),         # CGNAT / tailscale
    ("https://grc.example.org", "https://grc.example.org"),       # remote services are the operator's call
])
def test_valid_backend_urls(url, canonical):
    assert parse_backend_url(url, "svc").url == canonical


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "file://127.0.0.1/etc/passwd", "ftp://127.0.0.1/", "gopher://127.0.0.1:70/",
    "ws://127.0.0.1:8888", "data:text/plain,hi", "javascript:alert(1)", "//127.0.0.1/", "127.0.0.1",
    "127.0.0.1:8888", "/relative", "", "   ", "http://", "http:///x", "https:/127.0.0.1",
])
def test_unsupported_schemes_and_shapes_are_rejected(url):
    with pytest.raises(BackendURLError):
        parse_backend_url(url, "svc")


@pytest.mark.parametrize("bad", [None, 5, b"http://127.0.0.1", ["http://127.0.0.1"], object()])
def test_non_string_urls_are_rejected(bad):
    with pytest.raises(BackendURLError):
        parse_backend_url(bad, "svc")


@pytest.mark.parametrize("url", [
    "http://user:pw@127.0.0.1:8888", "http://user@127.0.0.1", "http://:pw@127.0.0.1",
    "http://127.0.0.1@evil.example/", "https://admin:" + SECRET + "@grc:8765",
])
def test_userinfo_is_rejected_and_never_echoed(url):
    with pytest.raises(BackendURLError) as exc:
        parse_backend_url(url, "GRC")
    assert "userinfo" in str(exc.value)                 # refused *as* credentials, not by accident
    assert SECRET not in str(exc.value) and ":pw@" not in str(exc.value)
    assert "***@" in str(exc.value) or "@" not in str(exc.value)


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:0", "http://127.0.0.1:65536", "http://127.0.0.1:99999", "http://127.0.0.1:-1",
    "http://127.0.0.1:abc", "http://127.0.0.1:", "http://127.0.0.1: 80", "http://127.0.0.1:80:80",
    "http://127.0.0.1:1e3", "http://127.0.0.1:８０", "http://[::1]:70000", "http://[::1]:",
])
def test_invalid_ports_are_rejected(url):
    with pytest.raises(BackendURLError):
        parse_backend_url(url, "svc")


@pytest.mark.parametrize("url", [
    "http://127.0.0.1\r\nHost: evil", "http://127.0.0.1/\x00", "http://127.0.0.1/a b", "http://127.0.0.1/\t",
    "http://127.0.0.1\\@evil.example", "http://exämple.com", "http://127.0.0.1/%0d%0a" + "\u200b",
    "http://a" + "b" * 3000, "http://127.0.0.1/?q=1", "http://127.0.0.1/#frag", "http://127.0.0.1/a/../b",
    "http://127.0.0.1/./a", "http://127.0.0.1%2f.evil.example/",
])
def test_malformed_urls_are_rejected(url):
    with pytest.raises(BackendURLError):
        parse_backend_url(url, "svc")


@pytest.mark.parametrize("url", [
    "http://0x7f000001/", "http://127.1/", "http://2130706433/", "http://127.000.000.001/",
    "http://0177.0.0.1/", "http://1.2.3/", "http://0x7f.1/",
    "http://a..b/", "http://-a.example/", "http://a.example./", "http://[::1/", "http://[zz]/",
    "http://::1/", "http://[::1]x/", "http://exa mple/",
])
def test_ambiguous_numeric_or_invalid_hosts_are_rejected(url):
    with pytest.raises(BackendURLError):
        parse_backend_url(url, "svc")


@pytest.mark.parametrize("url", [
    "http://0.0.0.0:8888", "http://[::]:8888", "http://169.254.169.254/", "http://169.254.0.5:80",
    "http://224.0.0.1", "http://255.255.255.255", "http://240.0.0.1", "http://0.1.2.3",
    "http://[fe80::1]:80", "http://[ff02::1]", "http://[::ffff:169.254.169.254]/", "http://[::ffff:0.0.0.0]",
])
def test_destinations_that_are_never_a_service_are_refused(url):
    with pytest.raises(BackendPolicyError):
        parse_backend_url(url, "svc")


@pytest.mark.parametrize("ip", ["127.0.0.1", "127.5.5.5", "10.0.0.1", "172.16.0.1", "172.17.0.1",
                                "192.168.0.1", "100.64.0.1", "::1", "fd00::1", "::ffff:127.0.0.1",
                                "8.8.8.8", "2001:db8::1"])
def test_loopback_private_and_public_destinations_are_allowed(ip):
    assert check_backend_address(ipaddress.ip_address(ip)) is None


def test_backend_policy_does_not_use_the_attack_allowlist():
    """The lab allowlist describes what may be *attacked*; it must not gate a backend."""
    assert parse_backend_url("http://10.99.99.99:8888", "HexStrike").host == "10.99.99.99"
    lab_only = Allowlist.from_entries(["172.16.10.0/24"], resolve=False)
    ex = HexStrikeExecutor(lab_only, base_url="http://10.99.99.99:8888")     # not in the allowlist
    assert ex.base_url == "http://10.99.99.99:8888"


def test_attack_target_policy_is_unchanged_by_the_backend_policy():
    http = HttpClient(Allowlist.from_entries(["127.0.0.1/32"], resolve=False), RequestBudget())
    with pytest.raises(TargetNotAllowedError):
        http.get("http://10.99.99.99:8888/")          # fine as a backend, refused as a target
    with pytest.raises(PandemoniumRedError):
        http.get("http://172.17.0.1:8888/")


def test_sanitize_url_for_display():
    assert sanitize_url_for_display("http://a:pw@h:1/x?token=" + SECRET + "#f") == "http://***@h:1/x"
    assert len(sanitize_url_for_display("http://h/" + "a" * 999)) == 200


# --------------------------------------------------------------------------
# 2. configuration: precedence and CLI validation
# --------------------------------------------------------------------------

def test_default_endpoints_are_the_loopback_services():
    assert cli.DEFAULT_HEXSTRIKE == "http://127.0.0.1:8888"
    assert cli.DEFAULT_OLLAMA == "http://127.0.0.1:11434"
    s = cli._default_settings()
    assert (s["hexstrike"], s["ollama"], s["grc"]) == (cli.DEFAULT_HEXSTRIKE, cli.DEFAULT_OLLAMA,
                                                     "http://127.0.0.1:8765")


def test_environment_overrides_the_default(monkeypatch):
    monkeypatch.setenv(cli.HEXSTRIKE_ENV, "http://host.docker.internal:8888")
    monkeypatch.setenv(cli.OLLAMA_ENV, "  http://host.docker.internal:11434  ")
    monkeypatch.setenv(cli.GRC_ENV, "http://grc:8765")
    s = cli._default_settings()
    assert s["hexstrike"] == "http://host.docker.internal:8888"
    assert s["ollama"] == "http://host.docker.internal:11434"
    assert s["grc"] == "http://grc:8765"


def test_blank_environment_value_falls_back_to_the_default(monkeypatch):
    monkeypatch.setenv(cli.GRC_ENV, "   ")
    assert cli._default_settings()["grc"] == "http://127.0.0.1:8765"


@pytest.mark.parametrize("env,value", [
    (cli.HEXSTRIKE_ENV, "file:///etc/passwd"), (cli.GRC_ENV, "ftp://x"), (cli.OLLAMA_ENV, "http://h:99999"),
    (cli.HEXSTRIKE_ENV, "http://u:" + SECRET + "@h:1"), (cli.OLLAMA_ENV, "gopher://x"),
    (cli.GRC_ENV, "http://169.254.169.254/"),
])
def test_invalid_environment_values_exit_without_leaking(monkeypatch, env, value):
    monkeypatch.setenv(env, value)
    with pytest.raises(SystemExit) as exc:
        cli._default_settings()
    assert env in str(exc.value) and SECRET not in str(exc.value)


def test_flag_overrides_environment_and_default(monkeypatch):
    monkeypatch.setenv(cli.HEXSTRIKE_ENV, "http://env-host:8888")
    seen = {}
    monkeypatch.setattr(cli, "_run_round", lambda settings, allowlist, demo=False, **k: seen.update(settings) or 0)
    assert cli.main(["run", "--demo", "--hexstrike", "http://flag-host:9999", "--grc", "http://flag-grc:1"]) == 0
    assert seen["hexstrike"] == "http://flag-host:9999"
    assert seen["grc"] == "http://flag-grc:1"
    assert seen["ollama"] == cli.DEFAULT_OLLAMA          # default when neither env nor flag
    seen.clear()
    assert cli.main(["run", "--demo"]) == 0
    assert seen["hexstrike"] == "http://env-host:8888"    # environment when no flag


@pytest.mark.parametrize("flag,value", [
    ("--hexstrike", "file:///etc/passwd"), ("--grc", "http://u:p@h:1"), ("--ollama", "http://h:0"),
    ("--hexstrike", "http://0x7f000001"), ("--grc", "ftp://h"), ("--ollama", "http://0.0.0.0:11434"),
])
def test_invalid_flags_are_rejected_before_anything_runs(monkeypatch, tripwire, flag, value):
    monkeypatch.setattr(cli, "_run_round", lambda *a, **k: pytest.fail("must not run"))
    with pytest.raises(SystemExit):
        cli.main(["run", "--demo", flag, value])


def test_compose_and_env_example_urls_pass_the_backend_policy():
    """TASK 008 deployment: host.docker.internal defaults must stay valid backends."""
    if not ((ROOT / "compose.yaml").exists() and (ROOT / ".env.example").exists()):
        pytest.skip("deployment files are not part of this checkout (e.g. the Docker test image)")
    urls = []
    for name in ("compose.yaml", ".env.example"):
        text = (ROOT / name).read_text(encoding="utf-8")
        urls += re.findall(r"PANDEMO_(?:HEXSTRIKE|OLLAMA|GRC)_URL[:=]\s*\$?\{?[A-Z_]*:?-?(https?://[^\s}\"']+)", text)
    assert any("host.docker.internal:8888" in u for u in urls)
    assert any("host.docker.internal:11434" in u for u in urls)
    for u in urls:
        assert parse_backend_url(u, "svc").host == "host.docker.internal"
    assert "host.docker.internal:host-gateway" in (ROOT / "compose.yaml").read_text(encoding="utf-8")


# --------------------------------------------------------------------------
# 3. transport: request contract, responses, errors
# --------------------------------------------------------------------------

def test_get_request_contract(serve):
    s = serve(jreply({"status": "ok"}))
    assert bc(s.url).request_json("GET", "/health") == {"status": "ok"}
    r = s.requests[0]
    assert (r["method"], r["path"]) == ("GET", "/health")
    assert r["headers"]["host"] == f"127.0.0.1:{s.port}"
    assert r["headers"]["accept"] == "application/json"
    assert "authorization" not in r["headers"] and "cookie" not in r["headers"]
    assert "proxy-authorization" not in r["headers"] and r["body"] == b""


def test_post_request_contract_sends_exact_json(serve):
    s = serve(jreply({"success": True}))
    bc(s.url).request_json("POST", "/api/tools/nmap", {"target": "172.16.10.10", "ports": "22"})
    r = s.requests[0]
    assert r["method"] == "POST" and r["headers"]["content-type"] == "application/json"
    assert json.loads(r["body"]) == {"target": "172.16.10.10", "ports": "22"}
    assert int(r["headers"]["content-length"]) == len(r["body"])


def test_base_path_prefix_is_kept(serve):
    s = serve(jreply({}))
    bc(s.url + "/grc/").request_json("GET", "/api/v1/assets/profile")
    assert s.requests[0]["path"] == "/grc/api/v1/assets/profile"


def test_empty_body_is_empty_object_unless_forbidden(serve):
    s = serve(reply(b""))
    assert bc(s.url).request_json("GET", "/x") == {}
    with pytest.raises(BackendProtocolError):
        bc(s.url).request_json("GET", "/x", allow_empty=False)


@pytest.mark.parametrize("body", [b"not json", b"{\"a\":", b"\xff\xfe\x00", b"<html>502</html>", b"{'a': 1}"])
def test_malformed_json_is_a_protocol_error(serve, body):
    s = serve(reply(body))
    with pytest.raises(BackendProtocolError) as exc:
        bc(s.url).request_json("GET", "/x")
    assert exc.value.kind == "malformed_response" and exc.value.service == "HexStrike"


def test_malformed_http_is_a_protocol_error(raw):
    s = raw(lambda c: (c.recv(4096), c.sendall(b"THIS IS NOT HTTP\r\n\r\n")))
    with pytest.raises(BackendProtocolError):
        bc(s.url).request("GET", "/x")


def test_connection_closed_without_a_reply_is_unavailable(raw):
    s = raw(lambda c: c.recv(4096))
    with pytest.raises((BackendUnavailableError, BackendProtocolError)):
        bc(s.url).request("GET", "/x")


@pytest.mark.parametrize("status", [400, 401, 403, 404, 500, 502, 503])
def test_error_status_is_structured(serve, status):
    s = serve(reply(b"boom", status))
    with pytest.raises(BackendHTTPError) as exc:
        bc(s.url).request_json("GET", "/x")
    e = exc.value
    assert (e.status, e.kind, e.service) == (status, "http_error", "HexStrike")
    assert f"HexStrike {status} on" in str(e) and "boom" in str(e)
    assert e.to_dict()["status"] == status


def test_error_detail_is_truncated(serve):
    s = serve(reply(b"E" * 100_000, 500))
    with pytest.raises(BackendHTTPError) as exc:
        bc(s.url).request_json("GET", "/x")
    assert len(str(exc.value)) < 800


def test_non_2xx_non_redirect_statuses_are_errors(serve):
    s = serve(reply(b"{}", 304))
    with pytest.raises(BackendHTTPError) as exc:
        bc(s.url).request_json("GET", "/x")
    assert exc.value.status == 304


def test_service_unavailable_is_structured():
    port = closed_port()
    with pytest.raises(BackendUnavailableError) as exc:
        bc(f"http://127.0.0.1:{port}").request_json("GET", "/health")
    assert exc.value.kind == "unavailable"
    assert f"cannot reach HexStrike at http://127.0.0.1:{port}" in str(exc.value)


def test_unresolvable_host_is_unavailable(dns):
    dns.answers["gone.test"] = [socket.gaierror(-2, "Name or service not known")]
    with pytest.raises(BackendUnavailableError) as exc:
        bc("http://gone.test:8888").request_json("GET", "/health")
    assert "cannot resolve" in str(exc.value)


@pytest.mark.parametrize("method", ["get ", "GE T", "", "G", "GET\r\nX: y", None, 5])
def test_invalid_methods_are_refused_before_the_network(tripwire, method):
    with pytest.raises(BackendError):
        bc("http://127.0.0.1:1").request(method, "/x")


@pytest.mark.parametrize("path", ["x", "", "/a b", "/a\r\nb", "/../etc", "/a/./b", "/a#f", "\\x", None])
def test_invalid_request_paths_are_refused_before_the_network(tripwire, path):
    with pytest.raises(BackendError):
        bc("http://127.0.0.1:1").request("GET", path)


@pytest.mark.parametrize("hdr", [{"X-A": "b\r\nInjected: 1"}, {"X-A\r\n": "b"}, {"X-A": "b\0"}, {"X": 5}])
def test_header_injection_is_refused_before_the_network(tripwire, hdr):
    with pytest.raises(BackendError):
        bc("http://127.0.0.1:1").request("GET", "/x", headers=hdr)


# --------------------------------------------------------------------------
# 4. limits: timeouts and response size
# --------------------------------------------------------------------------

def test_connect_timeout_is_applied_and_reported(monkeypatch):
    seen = {}

    def slow(addr, timeout=None, *a, **k):
        seen["timeout"] = timeout
        raise socket.timeout("timed out")

    monkeypatch.setattr(socket, "create_connection", slow)
    t0 = time.monotonic()
    with pytest.raises(BackendTimeoutError):
        bc("http://127.0.0.1:8888", connect_timeout=2.5, total_timeout=9).request("GET", "/x")
    assert seen["timeout"] == 2.5 and time.monotonic() - t0 < 2


def test_read_timeout_on_a_silent_server(raw):
    s = raw(lambda c: (c.recv(4096), time.sleep(5)))
    t0 = time.monotonic()
    with pytest.raises(BackendTimeoutError) as exc:
        bc(s.url, read_timeout=0.3, total_timeout=4).request("GET", "/x")
    assert time.monotonic() - t0 < 2.5 and exc.value.kind == "timeout"
    assert isinstance(exc.value, TimeoutError)


def test_total_timeout_stops_a_slow_drip(raw):
    def drip(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n")
        for _ in range(200):
            c.sendall(b" ")
            time.sleep(0.05)

    s = raw(drip)
    t0 = time.monotonic()
    with pytest.raises(BackendTimeoutError):
        bc(s.url, read_timeout=5, total_timeout=0.6).request("GET", "/x")
    assert time.monotonic() - t0 < 3


def test_total_timeout_stops_slow_headers(raw):
    def drip(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.0 200 OK\r\n")
        for _ in range(200):
            c.sendall(b"X-Pad: a\r\n")
            time.sleep(0.05)

    s = raw(drip)
    t0 = time.monotonic()
    with pytest.raises(BackendTimeoutError):
        bc(s.url, read_timeout=5, total_timeout=0.6).request("GET", "/x")
    assert time.monotonic() - t0 < 3


def test_timeouts_are_capped_by_the_total():
    c = bc("http://127.0.0.1:1", connect_timeout=99, read_timeout=99, total_timeout=3)
    assert c.connect_timeout == 3 and c.read_timeout == 3


def test_declared_oversize_is_refused_without_reading(serve):
    s = serve(reply(b"x" * 5000))
    with pytest.raises(BackendResponseTooLargeError) as exc:
        bc(s.url, max_response_bytes=1000).request("GET", "/x")
    assert exc.value.kind == "response_too_large"


def test_undeclared_oversize_is_cut_off(raw):
    def flood(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
        for _ in range(2000):
            c.sendall(b"y" * 1000)

    s = raw(flood)
    with pytest.raises(BackendResponseTooLargeError):
        bc(s.url, max_response_bytes=50_000).request("GET", "/x")


def test_chunked_oversize_is_cut_off(raw):
    def chunked(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        for _ in range(300):
            c.sendall(b"3e8\r\n" + b"z" * 1000 + b"\r\n")
        c.sendall(b"0\r\n\r\n")

    s = raw(chunked)
    with pytest.raises(BackendResponseTooLargeError):
        bc(s.url, max_response_bytes=50_000).request("GET", "/x")


def test_response_at_the_limit_is_accepted(serve):
    s = serve(reply(b"x" * 1000))
    assert len(bc(s.url, max_response_bytes=1000).request("GET", "/x").body) == 1000
    with pytest.raises(BackendResponseTooLargeError):
        bc(s.url, max_response_bytes=999).request("GET", "/x")


def test_service_default_limits_are_bounded():
    ex = HexStrikeExecutor(LAB)
    assert 0 < ex._client.max_response_bytes <= 32 * 1024 * 1024 and ex._client.total_timeout == ex.timeout
    pl = LLMPlanner()
    assert 0 < pl._client.max_response_bytes <= 8 * 1024 * 1024 and pl._client.total_timeout == pl.timeout
    assert 0 < Gateway("r")._grc().max_response_bytes <= 16 * 1024 * 1024


# --------------------------------------------------------------------------
# 5. proxies: explicit, never inherited
# --------------------------------------------------------------------------

def test_environment_proxies_are_never_used(serve, monkeypatch):
    proxy = serve(reply(b'{"via": "proxy"}'))
    backend = serve(jreply({"via": "direct"}))
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(var, proxy.url)
    import urllib.request
    assert urllib.request.getproxies()                     # the trap is genuinely armed
    assert bc(backend.url).request_json("GET", "/health") == {"via": "direct"}
    assert proxy.requests == [] and len(backend.requests) == 1
    assert backend.requests[0]["path"] == "/health"        # origin-form, not an absolute-URI proxy request


def test_proxy_no_proxy_variables_do_not_change_behaviour(serve, monkeypatch):
    backend = serve(jreply({"ok": 1}))
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    assert bc(backend.url).request_json("GET", "/x") == {"ok": 1}


def test_service_objects_ignore_proxy_environment(serve, monkeypatch):
    proxy = serve(reply(b"{}"))
    hx = serve(jreply({"success": True, "stdout": "3000/tcp open http"}))
    for var in ("HTTP_PROXY", "http_proxy"):
        monkeypatch.setenv(var, proxy.url)
    r = HexStrikeExecutor(LAB, base_url=hx.url).run("recon", "172.16.10.10")
    assert r.ok and proxy.requests == [] and len(hx.requests) == 1


def test_no_urllib_or_proxy_machinery_in_the_backend_paths():
    for name in ("backend.py", "executor.py", "gateway.py", "planner.py"):
        src = (ROOT / "pandemonium_red" / name).read_text(encoding="utf-8")
        for needle in ("urllib.request", "urlopen", "getproxies", "ProxyHandler", "os.environ"):
            assert needle not in src, f"{name} still uses {needle}"
    assert not hasattr(BackendClient, "proxy") and "proxy" not in BackendClient.__init__.__code__.co_varnames


# --------------------------------------------------------------------------
# 6. redirects
# --------------------------------------------------------------------------

def redirect_to(location, status=302):
    return reply(b"", status, {"Location": location})


def test_same_host_redirect_is_followed(serve):
    state = {}

    def h(h_):
        if h_.path == "/old":
            return redirect_to("/new")(h_)
        return jreply({"at": h_.path})(h_)

    s = serve(h)
    assert bc(s.url).request_json("GET", "/old") == {"at": "/new"}
    assert [r["path"] for r in s.requests] == ["/old", "/new"]


def test_redirects_can_be_disabled(serve):
    s = serve(redirect_to("/new"))
    with pytest.raises(BackendRedirectError) as exc:
        bc(s.url, follow_redirects=False).request("GET", "/old")
    assert len(s.requests) == 1 and exc.value.kind == "redirect_refused"


def test_redirect_without_location_is_refused(serve):
    s = serve(reply(b"", 302))
    with pytest.raises(BackendRedirectError):
        bc(s.url).request("GET", "/x")


def test_redirect_loop_is_detected(serve):
    s = serve(lambda h: redirect_to(f"http://127.0.0.1:{h.server.server_address[1]}/b" if h.path == "/a"
                                    else f"http://127.0.0.1:{h.server.server_address[1]}/a")(h))
    with pytest.raises(BackendRedirectError) as exc:
        bc(s.url).request("GET", "/a")
    assert "loop" in str(exc.value) and len(s.requests) == 2


def test_redirect_count_is_bounded(serve):
    n = {"i": 0}

    def h(h_):
        n["i"] += 1
        redirect_to(f"/hop{n['i']}")(h_)

    s = serve(h)
    with pytest.raises(BackendRedirectError) as exc:
        bc(s.url, max_redirects=2).request("GET", "/start")
    assert "more than 2" in str(exc.value) and len(s.requests) == 3


@pytest.mark.parametrize("location", [
    "file:///etc/passwd", "ftp://127.0.0.1/x", "gopher://127.0.0.1/",
    "http://user:pw@127.0.0.1:1/", "http://127.0.0.1:99999/", "http://0x7f000001/", "javascript:alert(1)",
    "http://127.0.0.1/\x01", "http://127.0.0.1:1/a b",
])
def test_invalid_redirect_destinations_are_refused(serve, location):
    s = serve(redirect_to(location))
    with pytest.raises(BackendRedirectError):
        bc(s.url).request("GET", "/x")
    assert len(s.requests) == 1


def test_redirect_to_another_host_is_refused_by_default(serve, dns):
    s = serve(lambda h: redirect_to(f"http://other.test:{h.server.server_address[1]}/x")(h))
    dns.answers["lab.test"] = [["127.0.0.1"]]
    dns.answers["other.test"] = [["127.0.0.1"]]
    with pytest.raises(BackendRedirectError) as exc:
        bc(f"http://lab.test:{s.port}").request("GET", "/x")
    assert "different host" in str(exc.value) and len(s.requests) == 1
    assert dns.calls["other.test"] == 0          # never even resolved


def test_cross_host_redirect_revalidates_and_strips_credentials(serve, dns):
    seen = []
    s = serve(lambda h: redirect_to(f"http://other.test:{h.server.server_address[1]}/x")(h)
              if h.headers.get("Host", "").startswith("lab.test") else jreply({"ok": True})(h))
    dns.answers["lab.test"] = [["127.0.0.1"]]
    dns.answers["other.test"] = [["127.0.0.1"]]
    c = bc(f"http://lab.test:{s.port}", allow_cross_host_redirects=True,
           headers={"Authorization": f"Bearer {SECRET}", "X-Api-Key": SECRET, "Cookie": "s=" + SECRET})
    assert c.request_json("GET", "/x") == {"ok": True}
    first, second = s.requests
    assert first["headers"]["authorization"] == f"Bearer {SECRET}"
    assert second["headers"]["host"].startswith("other.test")
    for name in ("authorization", "x-api-key", "cookie"):
        assert name not in second["headers"], f"{name} was forwarded to another origin"


def test_cross_host_redirect_to_a_forbidden_destination_is_refused(serve, dns, spy):
    s = serve(lambda h: redirect_to(f"http://evil.test:{h.server.server_address[1]}/x")(h))
    dns.answers["lab.test"] = [["127.0.0.1"]]
    dns.answers["evil.test"] = [["169.254.169.254"]]
    with pytest.raises(BackendPolicyError):
        bc(f"http://lab.test:{s.port}", allow_cross_host_redirects=True).request("GET", "/x")
    assert spy == [(("127.0.0.1",), s.port)] and len(s.requests) == 1       # never connected there


def test_redirect_to_a_link_local_literal_is_refused(serve, spy):
    s = serve(redirect_to("http://169.254.169.254/latest/meta-data/"))
    with pytest.raises(BackendRedirectError):
        bc(s.url, allow_cross_host_redirects=True).request("GET", "/x")
    assert spy == [(("127.0.0.1",), s.port)]


def test_same_origin_redirect_keeps_credentials(serve):
    s = serve(lambda h: redirect_to("/auth-ok")(h) if h.path == "/start" else jreply({"ok": 1})(h))
    bc(s.url, headers={"Authorization": f"Bearer {SECRET}"}).request_json("GET", "/start")
    assert [r["headers"].get("authorization") for r in s.requests] == [f"Bearer {SECRET}"] * 2


def test_other_port_is_another_origin_so_credentials_and_bodies_do_not_follow(serve):
    target = serve(jreply({"ok": 1}))
    s = serve(lambda h: redirect_to(f"http://127.0.0.1:{target.port}/x", 307)(h))
    with pytest.raises(BackendRedirectError) as exc:
        bc(s.url).request("POST", "/x", body=b'{"secret": 1}')
    assert "body" in str(exc.value) and target.requests == []
    # a body-less hop to another origin is allowed on the same host, minus credentials
    s2 = serve(lambda h: redirect_to(f"http://127.0.0.1:{target.port}/y")(h))
    bc(s2.url, headers={"Authorization": f"Bearer {SECRET}"}).request("GET", "/x")
    assert "authorization" not in target.requests[-1]["headers"]


@pytest.mark.parametrize("status", [301, 302, 303])
def test_post_redirect_becomes_get_without_a_body(serve, status):
    s = serve(lambda h: redirect_to("/done", status)(h) if h.command == "POST" else jreply({"ok": 1})(h))
    bc(s.url).request_json("POST", "/submit", {"a": 1})
    assert [(r["method"], r["body"]) for r in s.requests] == [("POST", b'{"a": 1}'), ("GET", b"")]
    assert "content-type" not in s.requests[1]["headers"]


@pytest.mark.parametrize("status", [307, 308])
def test_post_redirect_on_the_same_origin_keeps_method_and_body(serve, status):
    s = serve(lambda h: redirect_to("/again", status)(h) if h.path == "/submit" else jreply({"ok": 1})(h))
    bc(s.url).request_json("POST", "/submit", {"a": 1})
    assert [(r["method"], r["body"]) for r in s.requests] == [("POST", b'{"a": 1}')] * 2


@pytest.mark.parametrize("location", [
    "http://other.example/x?token=" + SECRET + "#frag",             # different host: refused
    "http://169.254.169.254/x?token=" + SECRET,                      # never-a-service address
    "http://127.0.0.1:99999/x?token=" + SECRET,                      # invalid port
])
def test_redirect_errors_do_not_leak_query_secrets(serve, location):
    s = serve(redirect_to(location))
    with pytest.raises(BackendRedirectError) as exc:
        bc(s.url).request("GET", "/x")
    assert SECRET not in str(exc.value) + repr(exc.value) and SECRET not in json.dumps(exc.value.to_dict())


def test_https_to_http_downgrade_is_refused(serve, tls_material):
    plain = serve(jreply({"leaked": True}))
    s = _tls_server(serve, tls_material, [], handler=redirect_to(plain.url + "/x"))
    with pytest.raises(BackendRedirectError) as exc:
        bc(f"https://127.0.0.1:{s.port}", ssl_context=_trusting(tls_material)).request("GET", "/x")
    assert "downgrade" in str(exc.value) and plain.requests == []


# --------------------------------------------------------------------------
# 7. credentials never leak
# --------------------------------------------------------------------------

def test_secret_is_redacted_from_error_bodies(serve):
    def echo(h):
        reply(("denied for " + h.headers.get("Authorization", "") + " key=" + h.headers.get("X-Api-Key", "")).encode(),
              401)(h)

    s = serve(echo)
    c = bc(s.url, headers={"Authorization": f"Bearer {SECRET}", "X-Api-Key": SECRET + "2"})
    with pytest.raises(BackendHTTPError) as exc:
        c.request_json("GET", "/x")
    text = str(exc.value) + repr(exc.value) + json.dumps(exc.value.to_dict())
    assert SECRET not in text and "[REDACTED]" in str(exc.value)


def test_secret_is_redacted_from_per_request_headers_too(serve):
    s = serve(lambda h: reply(h.headers.get("Authorization", "").encode(), 500)(h))
    with pytest.raises(BackendHTTPError) as exc:
        bc(s.url).request("GET", "/x", headers={"Authorization": f"Bearer {SECRET}"})
    assert SECRET not in str(exc.value)


def test_client_repr_and_errors_never_show_headers(serve, caplog):
    c = bc("http://127.0.0.1:1", headers={"Authorization": f"Bearer {SECRET}"})
    assert SECRET not in repr(c) and SECRET not in str(c)
    with caplog.at_level("DEBUG"):
        with pytest.raises(BackendUnavailableError) as exc:
            c.request("GET", "/x")
    assert SECRET not in str(exc.value) and SECRET not in caplog.text


def test_executor_and_gateway_errors_are_redacted(serve):
    s = serve(lambda h: reply(f"nope {h.headers.get('Authorization')}".encode(), 403)(h))
    ex = HexStrikeExecutor(LAB, base_url=s.url)
    ex._client = bc(s.url, headers={"Authorization": f"Bearer {SECRET}"})
    with pytest.raises(ExecutorError) as exc:
        ex._send("/health", None)
    assert SECRET not in str(exc.value) and exc.value.status == 403
    gw = Gateway("r", base_url=s.url)
    gw._client, gw._client_url = bc(s.url, service="GRC", headers={"Authorization": f"Bearer {SECRET}"}), s.url
    with pytest.raises(GatewayError) as gexc:
        gw._get("/api/v1/assets/profile")
    assert SECRET not in str(gexc.value) and gexc.value.service == "GRC"


def test_sensitive_looking_headers_are_all_stripped_across_origins():
    assert all(backend_mod._SENSITIVE_HEADER.search(h) for h in
               ("Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "X-Auth-Token", "api_key",
                "X-Secret", "Password"))


# --------------------------------------------------------------------------
# 8. DNS resolution and connection consistency; host.docker.internal
# --------------------------------------------------------------------------

def test_name_is_resolved_once_and_the_connection_is_pinned(serve, dns, spy):
    s = serve(jreply({"ok": 1}))
    dns.answers["svc.test"] = [["127.0.0.1"], ["8.8.8.8"]]    # a rebinding resolver
    assert bc(f"http://svc.test:{s.port}").request_json("GET", "/x") == {"ok": 1}
    assert dns.calls["svc.test"] == 1                          # the transport never resolved again
    assert spy == [(("127.0.0.1",), s.port)]
    assert s.requests[0]["headers"]["host"] == f"svc.test:{s.port}"


def test_each_request_is_checked_against_its_own_resolution(serve, dns, spy):
    s = serve(jreply({"ok": 1}))
    dns.answers["svc.test"] = [["127.0.0.1"], ["169.254.169.254"]]
    c = bc(f"http://svc.test:{s.port}")
    assert c.request_json("GET", "/a") == {"ok": 1}
    with pytest.raises(BackendPolicyError) as exc:             # the name now points at the metadata IP
        c.request_json("GET", "/b")
    assert "169.254.169.254" in str(exc.value)
    assert spy == [(("127.0.0.1",), s.port)]                   # and nothing connected there
    assert len(s.requests) == 1


def test_a_mixed_answer_with_a_forbidden_address_is_refused_entirely(serve, dns, spy):
    s = serve(jreply({"ok": 1}))
    dns.answers["svc.test"] = [["127.0.0.1", "169.254.169.254"]]
    with pytest.raises(BackendPolicyError):
        bc(f"http://svc.test:{s.port}").request("GET", "/x")
    assert spy == [] and s.requests == []


@pytest.mark.parametrize("answer", [["0.0.0.0"], ["::"], ["224.0.0.1"], ["fe80::1"], ["::ffff:169.254.169.254"]])
def test_forbidden_resolved_addresses_are_refused_before_connecting(dns, spy, answer):
    dns.answers["svc.test"] = [answer]
    with pytest.raises(BackendPolicyError):
        bc("http://svc.test:8888").request("GET", "/x")
    assert spy == []


def test_empty_resolution_is_unavailable(dns):
    dns.answers["svc.test"] = [[]]
    with pytest.raises(BackendUnavailableError):
        bc("http://svc.test:8888").request("GET", "/x")


def test_dual_stack_falls_back_to_the_next_pinned_address(serve, dns, spy):
    s = serve(jreply({"ok": 1}))
    dns.answers["svc.test"] = [["::1", "127.0.0.1"]]
    assert bc(f"http://svc.test:{s.port}").request_json("GET", "/x") == {"ok": 1}
    assert spy == [(("::1", "127.0.0.1"), s.port)]


def test_host_docker_internal_is_a_supported_backend(serve, dns, spy):
    """host.docker.internal resolves to the Docker host (a private address): allowed and pinned."""
    s = serve(jreply({"status": "healthy"}))
    dns.answers["host.docker.internal"] = [["127.0.0.1"]]       # stands in for 172.17.0.1 / host-gateway
    c = bc(f"http://host.docker.internal:{s.port}")
    assert c.request_json("GET", "/health") == {"status": "healthy"}
    assert s.requests[0]["headers"]["host"] == f"host.docker.internal:{s.port}"
    assert spy == [(("127.0.0.1",), s.port)] and dns.calls["host.docker.internal"] == 1


@pytest.mark.parametrize("docker_ip", ["172.17.0.1", "172.18.0.1", "192.168.65.254", "10.0.2.2", "fd00::1"])
def test_docker_host_gateway_addresses_pass_the_policy(dns, docker_ip):
    dns.answers["host.docker.internal"] = [[docker_ip]]
    ips = backend_mod._resolve_host("svc", parse_backend_url("http://host.docker.internal:8888", "svc"))
    assert [str(i) for i in ips] == [docker_ip]


def test_ipv6_literal_is_pinned_without_resolution(dns, spy):
    with pytest.raises(BackendUnavailableError):               # nothing listens (or no IPv6 at all)
        bc("http://[::1]:1", total_timeout=2).request("GET", "/x")
    assert spy == [(("::1",), 1)] and dns.calls == {}


def test_literal_ip_is_never_resolved(serve, dns):
    s = serve(jreply({}))
    bc(s.url).request("GET", "/x")
    assert dns.calls == {}


def test_tls_checks_the_hostname_sends_sni_and_stays_pinned(serve, dns, spy, tls_material):
    sni: list = []
    s = _tls_server(serve, tls_material, sni)
    dns.answers["lab.test"] = [["127.0.0.1"], ["8.8.8.8"]]
    c = bc(f"https://lab.test:{s.port}", ssl_context=_trusting(tls_material))
    assert c.request("GET", "/x").body == b'{"secure": true}'
    assert sni == ["lab.test"] and spy == [(("127.0.0.1",), s.port)] and dns.calls["lab.test"] == 1


def test_tls_rejects_a_certificate_for_another_name(serve, dns, tls_material):
    s = _tls_server(serve, tls_material, [])
    dns.answers["other.test"] = [["127.0.0.1"]]
    with pytest.raises(BackendUnavailableError) as exc:
        bc(f"https://other.test:{s.port}", ssl_context=_trusting(tls_material)).request("GET", "/x")
    assert "TLS" in str(exc.value) and s.requests == []


def test_tls_rejects_an_untrusted_certificate_by_default(serve, tls_material):
    s = _tls_server(serve, tls_material, [])
    with pytest.raises(BackendUnavailableError):
        bc(f"https://127.0.0.1:{s.port}").request("GET", "/x")
    assert s.requests == []
    c = bc("https://127.0.0.1:1")
    assert c._ssl_context is c._ssl_context
    assert c._ssl_context.verify_mode == ssl.CERT_REQUIRED and c._ssl_context.check_hostname


# --------------------------------------------------------------------------
# TLS fixtures
# --------------------------------------------------------------------------

@pytest.fixture(scope="module")
def tls_material(tmp_path_factory):
    exe = shutil.which("openssl")
    if not exe:
        pytest.skip("openssl not available")
    d = tmp_path_factory.mktemp("tls")
    key, crt = d / "k.pem", d / "c.pem"
    r = subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                        "-out", str(crt), "-days", "2", "-subj", "/CN=lab.test",
                        "-addext", "subjectAltName=DNS:lab.test,IP:127.0.0.1"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"cannot generate a test certificate: {r.stderr[:200]}")
    return str(key), str(crt)


def _tls_server(serve, tls_material, sni_log, handler=None):
    key, crt = tls_material
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    ctx.sni_callback = lambda sock, name, c: sni_log.append(name)
    return serve(handler or reply(b'{"secure": true}'), tls_ctx=ctx)


def _trusting(tls_material):
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(tls_material[1])
    return ctx


# --------------------------------------------------------------------------
# 9. HexStrike (executor.py)
# --------------------------------------------------------------------------

OK_SCAN = {"success": True, "stdout": "PORT STATE SERVICE\n3000/tcp open http", "stderr": "", "return_code": 0}


def hexstrike(server_or_url, **kw) -> HexStrikeExecutor:
    url = server_or_url if isinstance(server_or_url, str) else server_or_url.url
    return HexStrikeExecutor(LAB, base_url=url, **kw)


def test_hexstrike_request_contract(serve):
    s = serve(jreply(OK_SCAN))
    r = hexstrike(s).run("recon", "172.16.10.10")
    assert r.ok and "3000/tcp open" in r.raw
    req = s.requests[0]
    assert (req["method"], req["path"]) == ("POST", "/api/tools/nmap")
    assert json.loads(req["body"]) == {"target": "172.16.10.10", "scan_type": "-sV", "ports": "",
                                       "additional_args": "-Pn -T4"}
    assert req["headers"]["content-type"] == "application/json" and "authorization" not in req["headers"]


def test_hexstrike_nuclei_contract(serve):
    s = serve(jreply({"success": True, "stdout": "x"}))
    hexstrike(s).run("web_scan", "http://172.16.10.10:3000")
    assert s.requests[0]["path"] == "/api/tools/nuclei"
    assert json.loads(s.requests[0]["body"])["target"] == "http://172.16.10.10:3000"


def test_hexstrike_health_contract(serve):
    s = serve(jreply({"status": "healthy"}))
    assert hexstrike(s).health() is True
    assert (s.requests[0]["method"], s.requests[0]["path"]) == ("GET", "/health")


@pytest.mark.parametrize("handler", [reply(b"down", 503), reply(b"not json"), reply(b"[1,2]"), reply(b'"str"')])
def test_hexstrike_health_is_false_for_a_bad_service(serve, handler):
    assert hexstrike(serve(handler)).health() is False


def test_hexstrike_health_is_false_when_nothing_listens():
    assert hexstrike(f"http://127.0.0.1:{closed_port()}").health() is False


def test_hexstrike_unreachable_is_a_clear_structured_error():
    port = closed_port()
    with pytest.raises(ExecutorError) as exc:
        hexstrike(f"http://127.0.0.1:{port}").run("recon", "172.16.10.10")
    e = exc.value
    assert f"cannot reach HexStrike at http://127.0.0.1:{port}" in str(e)
    assert "hexstrike_server.py --port 8888" in str(e)
    assert (e.service, e.kind) == ("HexStrike", "unavailable")


def test_hexstrike_http_error_is_a_structured_error(serve):
    s = serve(reply(b"tool crashed", 500))
    with pytest.raises(ExecutorError) as exc:
        hexstrike(s).run("recon", "172.16.10.10")
    assert "HexStrike 500 on" in str(exc.value) and "tool crashed" in str(exc.value)
    assert exc.value.status == 500 and exc.value.kind == "http_error"


@pytest.mark.parametrize("body", [b"garbage", b"[]", b'["a"]', b"123", b"null", b'"ok"', b"\xff\xff"])
def test_hexstrike_malformed_reply_is_an_error_not_a_result(serve, body):
    with pytest.raises(ExecutorError):
        r = hexstrike(serve(reply(body))).run("recon", "172.16.10.10")
        pytest.fail(f"a malformed reply produced a result: {r!r}")


@pytest.mark.parametrize("data", [{"success": "false"}, {"success": 1}, {"success": None, "stdout": "x"},
                                  {"return_code": "0"}, {"return_code": True}, {"return_code": 1.5}])
def test_hexstrike_wrongly_typed_status_fields_are_errors(serve, data):
    with pytest.raises(ExecutorError):
        hexstrike(serve(jreply(data))).run("recon", "172.16.10.10")


@pytest.mark.parametrize("data", [{}, {"stdout": "3000/tcp open http"}, {"output": "x"}, {"error": "bad"}, {"foo": 1}])
def test_hexstrike_reply_without_a_status_is_not_ok(serve, data):
    r = hexstrike(serve(jreply(data))).run("recon", "172.16.10.10")
    assert r.ok is False


def test_hexstrike_statuses_still_map_correctly(serve):
    assert hexstrike(serve(jreply({"success": False, "stderr": "x"}))).run("recon", "172.16.10.10").ok is False
    assert hexstrike(serve(jreply({"return_code": 0}))).run("recon", "172.16.10.10").ok is True
    assert hexstrike(serve(jreply({"return_code": 2}))).run("recon", "172.16.10.10").ok is False


def test_hexstrike_timeout_and_oversize_are_errors(raw, serve):
    silent = raw(lambda c: (c.recv(4096), time.sleep(5)))
    ex = hexstrike(silent, timeout=1)
    t0 = time.monotonic()
    with pytest.raises(ExecutorError) as exc:
        ex.run("recon", "172.16.10.10")
    assert exc.value.kind == "timeout" and time.monotonic() - t0 < 4
    big = serve(reply(b"x" * 5000))
    ex2 = hexstrike(big)
    ex2._client.max_response_bytes = 1000
    with pytest.raises(ExecutorError) as exc2:
        ex2.run("recon", "172.16.10.10")
    assert exc2.value.kind == "response_too_large"


def test_hexstrike_evasion_retry_uses_the_same_secure_transport(serve):
    n = {"i": 0}

    def h(h_):
        n["i"] += 1
        jreply({"success": True, "stdout": "403 Forbidden - blocked by Cloudflare" if n["i"] == 1
                else "3000/tcp open http"})(h_)

    s = serve(h)
    r = hexstrike(s, evasion=True).run("recon", "172.16.10.10")
    assert r.structured["evasion_applied"] and len(s.requests) == 2


@pytest.mark.parametrize("bad", ["file:///x", "http://u:p@h:1", "http://h:0", "ftp://h", "http://0.0.0.0:8888", ""])
def test_hexstrike_rejects_invalid_urls_at_construction(bad):
    with pytest.raises(BackendError):
        HexStrikeExecutor(LAB, base_url=bad)


def test_hexstrike_never_contacts_the_backend_for_a_refused_target(serve, tripwire):
    ex = hexstrike("http://127.0.0.1:8888")
    with pytest.raises(PandemoniumRedError):
        ex.run("recon", "8.8.8.8")                    # outside the lab: refused before any I/O
    with pytest.raises(PandemoniumRedError):
        ex.run("recon", "172.16.10.10", additional_args="; rm -rf /")


# --------------------------------------------------------------------------
# 10. backend failures can never create verified findings
# --------------------------------------------------------------------------

def _finding():
    return Finding(target_asset="WEB-01", title="Exposed HTTP service on WEB-01", mitre_technique_id="T1046",
                   exercise_run_id="run-0001",
                   chain=[ChainStep(order=1, target="172.16.10.10", technique="T1046")])


@pytest.mark.parametrize("make", [
    lambda serve, raw: f"http://127.0.0.1:{closed_port()}",                           # nothing listening
    lambda serve, raw: serve(reply(b"oops", 500)),                                    # server error
    lambda serve, raw: serve(reply(b"{ not json")),                                   # garbage
    lambda serve, raw: serve(reply(b'["3000/tcp open http"]')),                       # wrong shape
    lambda serve, raw: serve(jreply({"stdout": "3000/tcp open http"})),               # no status field
    lambda serve, raw: serve(jreply({"success": "true", "stdout": "3000/tcp open http"})),   # wrong type
    lambda serve, raw: raw(lambda c: c.recv(4096)),                                   # hangs up
    lambda serve, raw: serve(redirect_to("http://169.254.169.254/")),                 # redirect to metadata
])
def test_backend_failure_never_verifies_a_finding(serve, raw, make):
    f = _finding()
    default_registry().verify(f, hexstrike(make(serve, raw)))
    assert f.is_verified is False and f.exploit_status != "verified" and not f.verified_poc


def test_the_same_harness_does_verify_when_the_backend_is_healthy(serve):
    f = _finding()
    default_registry().verify(f, hexstrike(serve(jreply(OK_SCAN))))
    assert f.is_verified is True


def test_campaign_against_a_dead_backend_publishes_nothing(tmp_path, serve):
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps({"assets": [
        {"asset_id": "WEB-01", "ip_or_url": "http://172.16.10.10:3000", "criticality_tier": "high"}]}))
    gw = Gateway("run-0001", mode="standalone", fixture=fixture, allowlist=LAB, out_dir=tmp_path / "out")
    res = Campaign(gw, hexstrike(f"http://127.0.0.1:{closed_port()}")).run_round()
    assert (res.verified, res.published) == (0, 0) and not list((tmp_path / "out").glob("*.json"))


def test_integrated_publish_failure_is_not_counted_as_published(tmp_path, serve):
    assets = {"assets": [{"asset_id": "WEB-01", "ip_or_url": "http://172.16.10.10:3000", "criticality_tier": "high"}]}

    def grc(h):
        if h.command == "GET":
            return jreply(assets)(h)
        reply(b"storage down", 500)(h)

    g = serve(grc)
    hx = serve(jreply(OK_SCAN))
    gw = Gateway("run-0001", mode="integrated", base_url=g.url, allowlist=LAB)
    res = Campaign(gw, hexstrike(hx)).run_round()
    assert res.verified == 1 and res.published == 0
    assert any(r["method"] == "POST" for r in g.requests)


def test_integrated_publish_with_a_garbage_ack_is_not_counted(tmp_path, serve):
    assets = {"assets": [{"asset_id": "WEB-01", "ip_or_url": "http://172.16.10.10:3000", "criticality_tier": "high"}]}
    g = serve(lambda h: jreply(assets)(h) if h.command == "GET" else reply(b"<html>not json</html>")(h))
    hx = serve(jreply(OK_SCAN))
    res = Campaign(Gateway("run-0001", mode="integrated", base_url=g.url, allowlist=LAB), hexstrike(hx)).run_round()
    assert res.verified == 1 and res.published == 0


# --------------------------------------------------------------------------
# 11. GRC (gateway.py)
# --------------------------------------------------------------------------

PROFILES = {"assets": [{"asset_id": "WEB-01", "ip_or_url": "http://172.16.10.10:3000", "criticality_tier": "high"},
                       {"asset_id": "DC-01", "ip_or_url": "10.10.30.10", "criticality_tier": "critical"}]}


def test_grc_asset_profile_contract(serve):
    s = serve(jreply(PROFILES))
    gw = Gateway("run-0001", mode="integrated", base_url=s.url)
    targets = gw.prioritized_targets(in_scope_only=False)
    assert [t.asset_id for t in targets] == ["DC-01", "WEB-01"]
    r = s.requests[0]
    assert (r["method"], r["path"]) == ("GET", "/api/v1/assets/profile")
    assert "authorization" not in r["headers"] and r["body"] == b""


def test_grc_publish_contract_end_to_end(serve, tmp_path):
    assets = {"assets": [{"asset_id": "WEB-01", "ip_or_url": "http://172.16.10.10:3000", "criticality_tier": "high"}]}
    g = serve(lambda h: jreply(assets)(h) if h.command == "GET" else jreply({"stored": True}, 201)(h))
    hx = serve(jreply(OK_SCAN))
    gw = Gateway("run-0001", mode="integrated", base_url=g.url, allowlist=LAB)
    res = Campaign(gw, hexstrike(hx)).run_round()
    assert (res.verified, res.published) == (1, 1)
    post = next(r for r in g.requests if r["method"] == "POST")
    assert post["path"] == "/api/v1/findings"
    assert post["headers"]["content-type"] == "application/json" and "authorization" not in post["headers"]
    body = json.loads(post["body"])
    assert body["exercise_run_id"] == "run-0001" and body["provenance"] == "verified"
    assert body["target_asset"] == "WEB-01" and body["exploit_status"] == "verified"


def test_grc_unreachable_is_a_clear_structured_error():
    port = closed_port()
    gw = Gateway("run-0001", mode="integrated", base_url=f"http://127.0.0.1:{port}")
    with pytest.raises(GatewayError) as exc:
        gw.get_profiles()
    e = exc.value
    assert f"cannot reach GRC at http://127.0.0.1:{port}" in str(e) and "mode='standalone'" in str(e)
    assert (e.service, e.kind) == ("GRC", "unavailable")


@pytest.mark.parametrize("handler,kind", [
    (reply(b"nope", 500), "http_error"), (reply(b"nope", 401), "http_error"),
    (reply(b"<html>"), "malformed_response"), (reply(b"\xff"), "malformed_response"),
])
def test_grc_errors_are_structured(serve, handler, kind):
    gw = Gateway("run-0001", mode="integrated", base_url=serve(handler).url)
    with pytest.raises(GatewayError) as exc:
        gw.get_profiles()
    assert exc.value.kind == kind and exc.value.service == "GRC"


@pytest.mark.parametrize("data", ["a string", 5, [1, 2], [["x"]], {"assets": "nope"}, {"assets": [1]}, None])
def test_grc_malformed_asset_shape_is_an_error(serve, data):
    gw = Gateway("run-0001", mode="integrated", base_url=serve(jreply(data)).url)
    with pytest.raises(GatewayError):
        gw.get_profiles()


def test_grc_accepts_a_bare_list_and_a_single_object(serve):
    one = {"asset_id": "A", "ip_or_url": "10.0.0.1", "criticality_tier": "low"}
    assert [p.asset_id for p in Gateway("r", base_url=serve(jreply([one])).url).get_profiles()] == ["A"]
    assert [p.asset_id for p in Gateway("r", base_url=serve(jreply(one)).url).get_profiles()] == ["A"]


def test_grc_timeout_is_an_error(raw):
    s = raw(lambda c: (c.recv(4096), time.sleep(5)))
    gw = Gateway("run-0001", mode="integrated", base_url=s.url)
    gw._grc().read_timeout = gw._grc().total_timeout = 0.4
    t0 = time.monotonic()
    with pytest.raises(GatewayError) as exc:
        gw.get_profiles()
    assert exc.value.kind == "timeout" and time.monotonic() - t0 < 3


def test_grc_oversized_response_is_an_error(serve):
    gw = Gateway("run-0001", mode="integrated", base_url=serve(reply(b"x" * 5000)).url)
    gw._grc().max_response_bytes = 1000
    with pytest.raises(GatewayError) as exc:
        gw.get_profiles()
    assert exc.value.kind == "response_too_large"


def test_grc_invalid_url_fails_only_when_used():
    gw = Gateway("run-0001", mode="integrated", base_url="file:///etc/passwd")
    with pytest.raises(GatewayError) as exc:
        gw.get_profiles()
    assert exc.value.kind == "invalid_url"


def test_grc_url_change_rebuilds_the_client(serve):
    a, b = serve(jreply(PROFILES)), serve(jreply({"assets": []}))
    gw = Gateway("run-0001", mode="integrated", base_url=a.url)
    assert len(gw.get_profiles()) == 2
    gw.base_url = b.url
    assert gw.get_profiles() == [] and len(b.requests) == 1


def test_standalone_mode_never_touches_the_network_even_with_bad_urls(tmp_path, tripwire):
    fixture = tmp_path / "assets.json"
    fixture.write_text(json.dumps(PROFILES))
    gw = Gateway("run-0001", mode="standalone", base_url="not a url", fixture=fixture, out_dir=tmp_path / "out")
    assert len(gw.prioritized_targets(in_scope_only=False)) == 2
    assert Gateway("run-0001", mode="standalone").get_profiles()          # built-in lab assets


def test_demo_runs_with_no_backend_services_and_no_network(tripwire, monkeypatch, capsys, tmp_path):
    for env, url in ((cli.HEXSTRIKE_ENV, "http://127.0.0.1:1"), (cli.GRC_ENV, "http://127.0.0.1:2"),
                     (cli.OLLAMA_ENV, "http://127.0.0.1:3")):
        monkeypatch.setenv(env, url)
    monkeypatch.chdir(tmp_path)
    assert cli.main(["demo"]) == 0
    assert "Traceback" not in capsys.readouterr().err


def test_run_demo_with_every_service_url_set_to_a_dead_port(tripwire, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["run", "--demo", "--hexstrike", "http://127.0.0.1:1", "--ollama", "http://127.0.0.1:3",
                     "--brain", "llm", "--grc", "http://127.0.0.1:2"]) == 0


# --------------------------------------------------------------------------
# 12. Ollama (planner.py)
# --------------------------------------------------------------------------

ASSET = AssetProfile("WEB-01", "http://172.16.10.10:3000", "high")
MOVE = {"tool": "nmap", "technique": "t1046", "title": "Scan", "stride_category": "Info", "rationale": "why"}


def ollama_handler(tags=None, generate=None):
    def h(h_):
        if h_.path == "/api/tags":
            return jreply(tags if tags is not None else {"models": [{"name": "llama3:latest"}]})(h_)
        if h_.path == "/api/generate":
            return jreply(generate if generate is not None else {"response": json.dumps(MOVE)})(h_)
        reply(b"", 404)(h_)
    return h


def test_ollama_available_and_request_contract(serve):
    s = serve(ollama_handler())
    assert LLMPlanner(base_url=s.url).available() is True
    assert (s.requests[0]["method"], s.requests[0]["path"]) == ("GET", "/api/tags")


def test_ollama_available_matches_model_name_only(serve):
    s = serve(ollama_handler(tags={"models": [{"name": "mistral:7b"}]}))
    assert LLMPlanner(model="llama3", base_url=s.url).available() is False


@pytest.mark.parametrize("handler", [reply(b"x", 500), reply(b"not json"), reply(b"[]"), reply(b'{"models": 5}'),
                                     reply(b'{"models": [5]}'), reply(b""), reply(b'{"nomodels": []}')])
def test_ollama_available_is_false_for_a_bad_service(serve, handler):
    assert LLMPlanner(base_url=serve(handler).url).available() is False


def test_ollama_available_is_false_when_down():
    assert LLMPlanner(base_url=f"http://127.0.0.1:{closed_port()}").available() is False


def test_ollama_unavailable_does_not_use_urlopen(monkeypatch):
    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: pytest.fail("urlopen used"))
    assert LLMPlanner(base_url=f"http://127.0.0.1:{closed_port()}").available() is False


def test_ollama_generate_contract_and_parsing(serve):
    s = serve(ollama_handler())
    action = LLMPlanner(model="llama3", base_url=s.url).propose(ASSET, [])
    assert action.technique == "T1046" and action.target == "http://172.16.10.10:3000"
    req = s.requests[0]
    assert (req["method"], req["path"]) == ("POST", "/api/generate")
    body = json.loads(req["body"])
    assert body["model"] == "llama3" and body["stream"] is False and body["format"] == "json"
    assert "WEB-01" in body["prompt"] and req["headers"]["content-type"] == "application/json"


@pytest.mark.parametrize("handler", [
    reply(b"down", 503), reply(b"not json"), reply(b"[]"), reply(b""), jreply({"response": 5}),
    jreply({"nothing": 1}), jreply({"response": "not json at all"}), jreply({"response": "[]"}),
    jreply({"response": json.dumps({"tool": "nmap"})}),             # missing technique
])
def test_ollama_bad_replies_yield_no_proposal_never_a_wrong_one(serve, handler):
    assert LLMPlanner(base_url=serve(handler).url).propose(ASSET, []) is None


def test_ollama_down_and_timeout_yield_no_proposal(raw):
    assert LLMPlanner(base_url=f"http://127.0.0.1:{closed_port()}").propose(ASSET, []) is None
    silent = raw(lambda c: (c.recv(4096), time.sleep(5)))
    pl = LLMPlanner(base_url=silent.url, timeout=1)
    t0 = time.monotonic()
    assert pl.propose(ASSET, []) is None and time.monotonic() - t0 < 4


def test_ollama_oversized_reply_yields_no_proposal(serve):
    pl = LLMPlanner(base_url=serve(reply(b"x" * 5000)).url)
    pl._client.max_response_bytes = 1000
    assert pl.propose(ASSET, []) is None


def test_fallback_planner_uses_the_rules_when_ollama_misbehaves(serve):
    fb = FallbackPlanner(LLMPlanner(base_url=serve(reply(b"garbage")).url), RulePlanner())
    assert fb.propose(ASSET, []) is not None


@pytest.mark.parametrize("bad", ["file:///x", "http://u:p@h:1", "http://h:0", "gopher://h", "http://0.0.0.0:11434"])
def test_ollama_rejects_invalid_urls_at_construction(bad):
    with pytest.raises(BackendError):
        LLMPlanner(base_url=bad)


def test_ollama_host_docker_internal_default_works(serve, dns, spy):
    s = serve(ollama_handler())
    dns.answers["host.docker.internal"] = [["127.0.0.1"]]
    assert LLMPlanner(base_url=f"http://host.docker.internal:{s.port}").available() is True
    assert s.requests[0]["headers"]["host"] == f"host.docker.internal:{s.port}"


# --------------------------------------------------------------------------
# 13. structure: nothing bypasses the shared client
# --------------------------------------------------------------------------

def test_backend_modules_share_one_transport():
    for name in ("executor.py", "gateway.py", "planner.py"):
        src = (ROOT / "pandemonium_red" / name).read_text(encoding="utf-8")
        assert "BackendClient" in src and "http.client" not in src and "socket" not in src


def test_attack_engines_do_not_use_the_backend_client():
    for path in (ROOT / "pandemonium_red" / "engines").glob("*.py"):
        src = path.read_text(encoding="utf-8")
        assert "from ..backend" not in src and "import backend" not in src, path.name
