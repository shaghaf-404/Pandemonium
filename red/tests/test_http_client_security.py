"""TASK 009 — the shared HTTP client enforces the target policy on every request.

Only local controlled servers and mocks are used; nothing leaves the machine.
A tripwire fails the test if a refused request ever opens a socket.
"""
from __future__ import annotations

import collections
import ipaddress
import json
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pandemonium_red.allowlist import Allowlist, ApprovedDestination  # noqa: E402
from pandemonium_red.engines import http as http_mod  # noqa: E402
from pandemonium_red.engines.budget import BudgetExceeded, RequestBudget  # noqa: E402
from pandemonium_red.engines.context import ApplicationContext  # noqa: E402
from pandemonium_red.engines.http import (  # noqa: E402
    HttpClient, HttpPolicyError, HttpTimeoutError, RedirectError, ResponseTooLargeError,
)
from pandemonium_red.engines.session import SessionManager, SyntheticAccount  # noqa: E402
from pandemonium_red.exceptions import TargetNotAllowedError  # noqa: E402
from pandemonium_red.target import InvalidTargetError  # noqa: E402

REAL_GETADDRINFO = socket.getaddrinfo


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def client(entries=("127.0.0.1/32",), hostnames=None, resolve=True, **kw) -> HttpClient:
    al = Allowlist.from_entries(list(entries), hostnames=hostnames, resolve=resolve)
    return HttpClient(al, RequestBudget(), **kw)


class Srv:
    """A tiny controlled HTTP(S) server. ``handler(h)`` serves every request."""

    def __init__(self, handler, family=socket.AF_INET, tls_ctx=None, http11=False):
        self.requests: list[dict] = []
        self.stop = threading.Event()
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1" if http11 else "HTTP/1.0"

            def _serve(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                outer.requests.append({"method": self.command, "path": self.path,
                                       "headers": {k.lower(): v for k, v in self.headers.items()},
                                       "body": body})
                handler(self)

            do_GET = do_POST = do_HEAD = do_PUT = _serve

            def log_message(self, *a):
                pass

        class S(ThreadingHTTPServer):
            address_family = family
            daemon_threads = True

        self.httpd = S(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0), H)
        if tls_ctx is not None:
            self.httpd.socket = tls_ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=lambda: self.httpd.serve_forever(poll_interval=0.02), daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def serve():
    made: list[Srv] = []

    def _make(handler, **kw):
        s = Srv(handler, **kw)
        made.append(s)
        return s

    yield _make
    for s in made:
        s.close()


def ok(body=b"ok", status=200, headers=None):
    def handler(h):
        h.send_response(status)
        for k, v in (headers or {}).items():
            h.send_header(k, v)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        if h.command != "HEAD":
            h.wfile.write(body)
    return handler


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
    """Scripted DNS: ``answers[host]`` is a list of answers, one per lookup."""

    def __init__(self, monkeypatch):
        self.answers: dict[str, list[list[str]]] = {}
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
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (ip, port or 0)) for ip in ips]


@pytest.fixture
def dns(monkeypatch):
    return FakeDNS(monkeypatch)


def have_ipv6() -> bool:
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind(("::1", 0))
        s.close()
        return True
    except OSError:
        return False


needs_ipv6 = pytest.mark.skipif(not have_ipv6(), reason="IPv6 loopback unavailable")


# --------------------------------------------------------------------------
# 1. invalid targets are rejected before any network activity
# --------------------------------------------------------------------------

BAD_URLS = [
    "file:///etc/passwd",
    "file://127.0.0.1/etc/passwd",
    "ftp://127.0.0.1/",
    "gopher://127.0.0.1:70/",
    "data:text/plain,hi",
    "javascript:alert(1)",
    "//127.0.0.1/",
    "127.0.0.1",
    "/relative",
    "http://user:pw@127.0.0.1/",
    "http://127.0.0.1@evil.example/",
    "http://evil.example\\@127.0.0.1/",
    "http://127.0.0.1%2f.evil.example/",
    "http://0x7f000001/",
    "http://127.1/",
    "http://2130706433/",
    "http://127.000.000.001/",
    "http://127.0.0.1:99999/",
    "http://127.0.0.1:0/",
    "http://127.0.0.1\r\nX-Evil: 1/",
    "http://127.0.0.1/ path",
    "http://127.0.0.1/p\r\nX-Evil: 1",
    "http://127.0.0.1/\x00",
    "http://127.0.0.1/é",
    "http://[::1%25eth0]/",
    "http://",
    "https://",
    "",
]


@pytest.mark.parametrize("url", BAD_URLS)
def test_invalid_url_is_rejected_before_any_network_activity(tripwire, url):
    c = client()
    with pytest.raises(TargetNotAllowedError):
        c.get(url)
    assert c.budget.used == 0


@pytest.mark.parametrize("bad", [None, 7, b"http://127.0.0.1/", ["http://127.0.0.1/"]])
def test_non_string_url_is_rejected(tripwire, bad):
    with pytest.raises(TargetNotAllowedError):
        client().get(bad)


@pytest.mark.parametrize("method", ["GE T", "GET\r\nX: y", "", "G", "TOOLONGMETHOD", "GET/1.1", None])
def test_bad_method_is_rejected(tripwire, method):
    with pytest.raises(HttpPolicyError):
        client().request(method, "http://127.0.0.1/")


def test_invalid_target_error_is_a_refusal():
    with pytest.raises(InvalidTargetError):
        client().get("file:///etc/passwd")


# --------------------------------------------------------------------------
# 2. disallowed destinations
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "http://8.8.8.8/", "http://10.0.0.1:8080/", "http://169.254.169.254/latest/meta-data/",
    "http://127.0.0.2/", "http://[::1]/", "http://[2001:db8::1]:8080/",
    "http://[::ffff:127.0.0.1]/",     # IPv4-mapped IPv6 is not silently treated as 127.0.0.1
    "https://192.168.100.5/",
])
def test_disallowed_ip_destinations_are_refused(tripwire, url):
    c = client(("127.0.0.1/32", "172.16.10.0/24"))
    with pytest.raises(TargetNotAllowedError):
        c.get(url)
    assert c.budget.used == 0


def test_hostname_resolving_outside_the_lab_is_refused(tripwire, dns):
    dns.answers["evil.example"] = [["8.8.8.8"]]
    with pytest.raises(TargetNotAllowedError):
        client().get("http://evil.example/")


def test_hostname_with_one_bad_address_is_refused(tripwire, dns):
    dns.answers["mixed.test"] = [["127.0.0.1", "8.8.8.8"]]
    with pytest.raises(TargetNotAllowedError):
        client().get("http://mixed.test/")


def test_unresolvable_hostname_is_refused(tripwire, monkeypatch):
    def nxdomain(host, *a, **k):
        raise socket.gaierror(-2, "Name or service not known")
    monkeypatch.setattr(socket, "getaddrinfo", nxdomain)
    with pytest.raises(TargetNotAllowedError):
        client().get("http://nowhere.test/")


def test_unlisted_name_refused_when_resolution_is_disabled(tripwire):
    with pytest.raises(TargetNotAllowedError):
        client(resolve=False).get("http://unlisted.lab/")


def test_budget_is_still_enforced(serve):
    s = serve(ok())
    c = HttpClient(Allowlist.from_entries(["127.0.0.1/32"]), RequestBudget(max_requests=2))
    c.get(f"http://127.0.0.1:{s.port}/")
    c.get(f"http://127.0.0.1:{s.port}/")
    with pytest.raises(BudgetExceeded):
        c.get(f"http://127.0.0.1:{s.port}/")
    assert len(s.requests) == 2


def test_allowlist_approve_returns_the_judged_ips(dns):
    dns.answers["lab.test"] = [["127.0.0.1", "127.0.0.1"]]
    al = Allowlist.from_entries(["127.0.0.1/32"])
    ap = al.approve("http://lab.test:80/x")
    assert isinstance(ap, ApprovedDestination)
    assert ap.host == "lab.test"
    assert ap.ips == (ipaddress.ip_address("127.0.0.1"),)
    assert al.check("http://lab.test") == "lab.test"      # check() is unchanged
    assert al.approve("127.0.0.1").ips == (ipaddress.ip_address("127.0.0.1"),)
    assert Allowlist.from_entries([], hostnames=["a.lab"], resolve=False).approve("a.lab").ips == ()


# --------------------------------------------------------------------------
# 3. direct calls to lower-level methods cannot bypass validation
# --------------------------------------------------------------------------

def test_no_raw_opener_is_exposed():
    c = client()
    assert not hasattr(c, "_opener")
    assert not hasattr(http_mod, "_NoAutoRedirect")


def test_transport_rejects_unapproved_requests(tripwire):
    c = client()
    with pytest.raises(TypeError):
        c._send("http://8.8.8.8/", "GET", {}, None)
    with pytest.raises(TypeError):
        c._send(object(), "GET", {}, None)
    parsed = http_mod._parse_request_url("http://8.8.8.8/")
    with pytest.raises(HttpPolicyError):
        http_mod._Approved(object(), parsed, ())           # cannot be forged without the gate
    with pytest.raises(TypeError):
        c._send(parsed, "GET", {}, None)


def test_public_surface_goes_through_the_gate(monkeypatch, tripwire):
    """get/post/request all authorize before the transport is reached."""
    c = client()
    reached = []
    monkeypatch.setattr(c, "_send", lambda *a, **k: reached.append(1))
    for call in (lambda: c.get("http://8.8.8.8/"), lambda: c.post("http://8.8.8.8/", data="x"),
                 lambda: c.request("PUT", "http://8.8.8.8/")):
        with pytest.raises(TargetNotAllowedError):
            call()
    assert reached == []


def test_http_module_does_not_use_urllib_request():
    src = pathlib.Path(http_mod.__file__).read_text(encoding="utf-8")
    assert "urllib.request" not in src and "urlopen" not in src


# --------------------------------------------------------------------------
# 4/5. redirects
# --------------------------------------------------------------------------

def redirector(location, status=302):
    return ok(b"", status=status, headers={"Location": location})


def test_redirects_are_not_followed_by_default(serve):
    s = serve(redirector("/next"))
    r = client().get(f"http://127.0.0.1:{s.port}/")
    assert r.status == 302 and r.header("location") == "/next"
    assert len(s.requests) == 1


def test_follows_a_legitimate_relative_redirect(serve):
    def h(h_):
        (ok(b"landed") if h_.path == "/next" else redirector("/next"))(h_)
    s = serve(h)
    c = client(follow_redirects=True)
    r = c.get(f"http://127.0.0.1:{s.port}/start")
    assert (r.status, r.body) == (200, "landed")
    assert r.url == f"http://127.0.0.1:{s.port}/next"
    assert c.budget.used == 2          # every hop spends budget


def test_follows_redirect_to_another_allowed_origin(serve):
    b = serve(ok(b"B"))
    a = serve(redirector(f"http://127.0.0.1:{b.port}/b"))
    r = client(follow_redirects=True).get(f"http://127.0.0.1:{a.port}/")
    assert r.body == "B"


@pytest.mark.parametrize("target", [
    "http://8.8.8.8/", "http://10.1.2.3:8080/x", "http://169.254.169.254/latest/",
    "http://127.0.0.2:1/", "http://[::1]:1/",
])
def test_redirect_to_unauthorized_destination_is_refused(serve, spy, target):
    s = serve(redirector(target))
    c = client(follow_redirects=True)
    with pytest.raises(TargetNotAllowedError):
        c.get(f"http://127.0.0.1:{s.port}/")
    assert spy == [(("127.0.0.1",), s.port)]       # never connected to the second hop
    assert c.budget.used == 1


@pytest.mark.parametrize("target", [
    "file:///etc/passwd", "file://127.0.0.1/etc/passwd", "ftp://127.0.0.1/", "gopher://127.0.0.1/",
    "http://127.0.0.1@evil.example/", "http://0x7f000001/", "http://127.1/", "javascript:1",
    "http://127.0.0.1:1/a b", "http://127.0.0.1:1/\\x",
])
def test_redirect_to_invalid_target_is_refused(serve, spy, target):
    s = serve(redirector(target))
    with pytest.raises(RedirectError):
        client(follow_redirects=True).get(f"http://127.0.0.1:{s.port}/")
    assert len(spy) == 1 and len(s.requests) == 1


def test_redirect_with_unauthorised_scheme_is_refused_even_if_host_is_allowed(serve):
    s = serve(redirector("ftp://127.0.0.1/"))
    with pytest.raises(RedirectError):
        client(follow_redirects=True).get(f"http://127.0.0.1:{s.port}/")


def _canned(client_obj, responses, seen):
    """Replace the transport with canned responses; the policy gate stays real."""
    it = iter(responses)

    def fake_send(approved, method, headers, body):
        seen.append({"url": approved.parsed.origin + approved.parsed.target, "method": method,
                     "headers": dict(headers), "body": body})
        status, hdrs = next(it)
        return status, hdrs, "", 0.0

    client_obj._send = fake_send


def test_https_to_http_downgrade_is_refused():
    c = client(follow_redirects=True)
    seen: list = []
    _canned(c, [(302, {"Location": "http://127.0.0.1:8080/"})], seen)
    with pytest.raises(RedirectError, match="downgrade"):
        c.get("https://127.0.0.1/")
    assert len(seen) == 1


def test_http_to_https_upgrade_is_allowed():
    c = client(follow_redirects=True)
    seen: list = []
    _canned(c, [(301, {"Location": "https://127.0.0.1/"}), (200, {})], seen)
    assert c.get("http://127.0.0.1/").status == 200
    assert [s["url"] for s in seen] == ["http://127.0.0.1/", "https://127.0.0.1/"]


def test_redirect_loop_between_two_urls_is_detected():
    c = client(follow_redirects=True, max_redirects=10)
    seen: list = []
    _canned(c, [(302, {"Location": "/b"}), (302, {"Location": "/a"}), (302, {"Location": "/b"})], seen)
    with pytest.raises(RedirectError, match="loop"):
        c.get("http://127.0.0.1/a")
    assert len(seen) == 2            # /a, /b — the hop back to /a is refused before it is sent


def test_self_redirect_is_a_loop():
    c = client(follow_redirects=True, max_redirects=10)
    _canned(c, [(302, {"Location": "http://127.0.0.1/a"})] * 3, [])
    with pytest.raises(RedirectError, match="loop"):
        c.get("http://127.0.0.1/a")


def test_excessive_redirects_are_refused_not_returned():
    c = client(follow_redirects=True, max_redirects=3)
    seen: list = []
    _canned(c, [(302, {"Location": f"/p{i}"}) for i in range(10)], seen)
    with pytest.raises(RedirectError, match="more than 3"):
        c.get("http://127.0.0.1/start")
    assert len(seen) == 4            # the original request plus exactly 3 hops


def test_exactly_max_redirects_is_fine():
    c = client(follow_redirects=True, max_redirects=2)
    seen: list = []
    _canned(c, [(302, {"Location": "/1"}), (302, {"Location": "/2"}), (200, {})], seen)
    assert c.get("http://127.0.0.1/0").status == 200


def test_redirect_without_location_returns_the_response():
    c = client(follow_redirects=True)
    _canned(c, [(302, {})], [])
    assert c.get("http://127.0.0.1/").status == 302


def test_credentials_do_not_follow_a_cross_origin_redirect():
    c = client(entries=("127.0.0.1/32", "127.0.0.2/32"), follow_redirects=True)
    seen: list = []
    _canned(c, [(302, {"Location": "http://127.0.0.2/x"}), (200, {})], seen)
    c.get("http://127.0.0.1/", headers={"Authorization": "Bearer t", "Cookie": "a=b", "X-Keep": "1"})
    first, second = seen[0]["headers"], seen[1]["headers"]
    assert first["Authorization"] == "Bearer t" and first["Cookie"] == "a=b"
    assert "Authorization" not in second and "Cookie" not in second
    assert second["X-Keep"] == "1"


def test_credentials_are_kept_on_a_same_origin_redirect():
    c = client(follow_redirects=True)
    seen: list = []
    _canned(c, [(302, {"Location": "/x"}), (200, {})], seen)
    c.get("http://127.0.0.1/", headers={"Authorization": "Bearer t"})
    assert seen[1]["headers"]["Authorization"] == "Bearer t"


@pytest.mark.parametrize("status,method,expect_method,expect_body", [
    (303, "POST", "GET", None), (302, "POST", "GET", None), (301, "POST", "GET", None),
    (307, "POST", "POST", b"a=1"), (308, "POST", "POST", b"a=1"), (302, "GET", "GET", None),
])
def test_redirect_method_and_body_handling(status, method, expect_method, expect_body):
    c = client(follow_redirects=True)
    seen: list = []
    _canned(c, [(status, {"Location": "/n"}), (200, {})], seen)
    c.request(method, "http://127.0.0.1/", data="a=1" if method == "POST" else None)
    assert seen[1]["method"] == expect_method
    assert seen[1]["body"] == expect_body
    if expect_body is None:
        assert "Content-Type" not in seen[1]["headers"]


# --------------------------------------------------------------------------
# 6. DNS rebinding: the connected destination is the approved destination
# --------------------------------------------------------------------------

def test_connection_is_pinned_to_the_approved_ip_when_dns_changes(serve, dns, spy):
    s = serve(ok(b"lab"))
    # 1st answer is in scope, every later answer points at an address outside it.
    dns.answers["lab.test"] = [["127.0.0.1"], ["203.0.113.66"]]
    r = client().get(f"http://lab.test:{s.port}/page")
    assert (r.status, r.body) == (200, "lab")
    assert dns.calls["lab.test"] == 1                     # resolved exactly once
    assert spy == [(("127.0.0.1",), s.port)]              # connected to what was approved
    assert s.requests[0]["headers"]["host"] == f"lab.test:{s.port}"   # Host is the name


def test_rebinding_to_an_outside_address_never_connects(tripwire, dns):
    # The validation answer is already outside the lab: refused, nothing is opened.
    dns.answers["rebind.test"] = [["203.0.113.66"], ["127.0.0.1"]]
    with pytest.raises(TargetNotAllowedError):
        client().get("http://rebind.test:8080/")
    assert dns.calls["rebind.test"] == 1


def test_a_later_dns_answer_is_judged_not_trusted(serve, dns, spy):
    s = serve(ok(b"x"))
    dns.answers["flip.test"] = [["127.0.0.1"], ["8.8.8.8"]]
    c = client()
    assert c.get(f"http://flip.test:{s.port}/").status == 200
    # The next request is a new decision on the new answer, which is outside the lab.
    with pytest.raises(TargetNotAllowedError):
        c.get(f"http://flip.test:{s.port}/")
    assert dns.calls["flip.test"] == 2                    # one lookup per request, never two
    assert spy == [(("127.0.0.1",), s.port)]              # nothing was ever opened to 8.8.8.8
    assert len(s.requests) == 1


def test_each_redirect_hop_is_resolved_and_judged_once(serve, dns, spy):
    b = serve(ok(b"B"))
    a = serve(redirector(f"http://hop2.test:{b.port}/"))
    dns.answers["hop1.test"] = [["127.0.0.1"], ["8.8.8.8"]]
    dns.answers["hop2.test"] = [["127.0.0.1"], ["8.8.8.8"]]
    r = client(follow_redirects=True).get(f"http://hop1.test:{a.port}/")
    assert r.body == "B"
    assert dns.calls == {"hop1.test": 1, "hop2.test": 1}
    assert spy == [(("127.0.0.1",), a.port), (("127.0.0.1",), b.port)]


def test_redirect_to_a_name_that_resolves_outside_is_refused(serve, dns, spy):
    a = serve(redirector("http://later.test:1/"))
    dns.answers["later.test"] = [["8.8.8.8"]]
    with pytest.raises(TargetNotAllowedError):
        client(follow_redirects=True).get(f"http://127.0.0.1:{a.port}/")
    assert len(spy) == 1


def test_name_allowed_by_listing_is_resolved_once_and_pinned(serve, dns, spy):
    s = serve(ok(b"named"))
    dns.answers["app-01.lab"] = [["127.0.0.1"], ["8.8.8.8"]]
    c = client(entries=(), hostnames=["app-01.lab"], resolve=False)
    assert c.get(f"http://app-01.lab:{s.port}/").body == "named"
    assert dns.calls["app-01.lab"] == 1
    assert spy == [(("127.0.0.1",), s.port)]


def test_dns_failure_for_a_listed_name_is_a_refusal(tripwire, monkeypatch):
    def nxdomain(host, *a, **k):
        raise socket.gaierror(-2, "no such host")
    monkeypatch.setattr(socket, "getaddrinfo", nxdomain)
    with pytest.raises(TargetNotAllowedError):
        client(entries=(), hostnames=["gone.lab"], resolve=False).get("http://gone.lab/")


def test_transport_never_resolves_names(monkeypatch, serve):
    """Even a hostname that resolves nowhere cannot be reached by name: the
    socket layer is only ever handed IP literals."""
    s = serve(ok())
    seen_hosts: list[str] = []
    real_cc = socket.create_connection

    def cc(address, *a, **k):
        seen_hosts.append(address[0])
        ipaddress.ip_address(address[0])      # raises ValueError if it is not an IP literal
        return real_cc(address, *a, **k)

    monkeypatch.setattr(socket, "create_connection", cc)
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, *a, **k: REAL_GETADDRINFO("127.0.0.1", p, *a, **k)
                        if h == "pin.test" else REAL_GETADDRINFO(h, p, *a, **k))
    client().get(f"http://pin.test:{s.port}/")
    assert seen_hosts == ["127.0.0.1"]


# --------------------------------------------------------------------------
# 7. IPv4 and IPv6
# --------------------------------------------------------------------------

def test_ipv4_literal(serve):
    s = serve(ok(b"v4"))
    assert client().get(f"http://127.0.0.1:{s.port}/").body == "v4"
    assert s.requests[0]["headers"]["host"] == f"127.0.0.1:{s.port}"


@needs_ipv6
def test_ipv6_literal_and_host_header(serve):
    s = serve(ok(b"v6"), family=socket.AF_INET6)
    r = client(entries=("::1/128",)).get(f"http://[::1]:{s.port}/p?q=1")
    assert r.body == "v6"
    assert s.requests[0]["headers"]["host"] == f"[::1]:{s.port}"
    assert s.requests[0]["path"] == "/p?q=1"


@needs_ipv6
def test_ipv6_is_refused_when_only_ipv4_is_allowed(tripwire):
    with pytest.raises(TargetNotAllowedError):
        client(("127.0.0.1/32",)).get("http://[::1]:80/")


@needs_ipv6
def test_name_with_ipv4_and_ipv6_answers_falls_back_across_approved_ips(serve, dns, spy):
    s = serve(ok(b"six"), family=socket.AF_INET6)         # nothing listens on 127.0.0.1:port
    dns.answers["dual.test"] = [["127.0.0.1", "::1"]]
    r = client(entries=("127.0.0.1/32", "::1/128")).get(f"http://dual.test:{s.port}/")
    assert r.body == "six"
    assert spy == [(("127.0.0.1", "::1"), s.port)]        # only approved addresses were tried


@needs_ipv6
def test_ipv6_name_with_a_disallowed_extra_address_is_refused(tripwire, dns):
    dns.answers["dual.test"] = [["::1", "2001:db8::5"]]
    with pytest.raises(TargetNotAllowedError):
        client(entries=("::1/128",)).get("http://dual.test/")


# --------------------------------------------------------------------------
# 8. timeouts
# --------------------------------------------------------------------------

def test_silent_server_times_out(serve):
    s = serve(lambda h: s_wait(s))
    t0 = time.monotonic()
    with pytest.raises(HttpTimeoutError) as ei:
        client(timeout=0.3, total_timeout=5).get(f"http://127.0.0.1:{s.port}/")
    assert time.monotonic() - t0 < 3
    assert isinstance(ei.value, TimeoutError)             # also catchable as the builtin


def s_wait(srv):
    srv.stop.wait(10)


def test_slow_drip_response_hits_the_total_deadline(serve):
    def drip(h):
        h.send_response(200)
        h.send_header("Content-Length", "100000")
        h.end_headers()
        try:
            while not s.stop.is_set():
                h.wfile.write(b"x")
                h.wfile.flush()
                time.sleep(0.05)
        except OSError:
            pass
    s = serve(drip)
    t0 = time.monotonic()
    with pytest.raises(HttpTimeoutError):
        # each read succeeds within `timeout`, so only the total limit can stop it
        client(timeout=2, total_timeout=0.6).get(f"http://127.0.0.1:{s.port}/")
    assert time.monotonic() - t0 < 4


def test_slow_headers_hit_the_total_deadline(serve):
    def slow_headers(h):
        try:
            h.wfile.write(b"HTTP/1.0 200 OK\r\n")
            for i in range(100):
                if s.stop.is_set():
                    return
                h.wfile.write(f"X-{i}: y\r\n".encode())
                h.wfile.flush()
                time.sleep(0.05)
        except OSError:
            pass
    s = serve(slow_headers)
    t0 = time.monotonic()
    with pytest.raises(HttpTimeoutError):
        client(timeout=2, total_timeout=0.5).get(f"http://127.0.0.1:{s.port}/")
    assert time.monotonic() - t0 < 4


def test_connection_refused_is_an_oserror():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()                                          # nothing listens here any more
    with pytest.raises(OSError):
        client().get(f"http://127.0.0.1:{port}/")


# --------------------------------------------------------------------------
# 9. response size limits
# --------------------------------------------------------------------------

def test_oversized_response_is_refused(serve):
    s = serve(ok(b"A" * 5000))
    with pytest.raises(ResponseTooLargeError):
        client(max_response_bytes=1000).get(f"http://127.0.0.1:{s.port}/")


def test_declared_huge_content_length_is_refused_without_reading(serve):
    def liar(h):
        h.send_response(200)
        h.send_header("Content-Length", str(10 ** 9))
        h.end_headers()
        h.wfile.flush()
        s.stop.wait(5)
    s = serve(liar)
    t0 = time.monotonic()
    with pytest.raises(ResponseTooLargeError):
        client(max_response_bytes=1024).get(f"http://127.0.0.1:{s.port}/")
    assert time.monotonic() - t0 < 3


def test_oversized_chunked_response_without_length_is_refused(serve):
    def chunked(h):
        h.send_response(200)
        h.send_header("Transfer-Encoding", "chunked")
        h.end_headers()
        try:
            for _ in range(100):
                h.wfile.write(b"1000\r\n" + b"B" * 4096 + b"\r\n")
            h.wfile.write(b"0\r\n\r\n")
        except OSError:
            pass
    s = serve(chunked, http11=True)
    with pytest.raises(ResponseTooLargeError):
        client(max_response_bytes=10_000).get(f"http://127.0.0.1:{s.port}/")


def test_oversized_connection_close_response_without_length_is_refused(serve):
    def stream(h):
        h.send_response(200)
        h.end_headers()
        try:
            for _ in range(200):
                h.wfile.write(b"C" * 4096)
        except OSError:
            pass
    s = serve(stream)
    with pytest.raises(ResponseTooLargeError):
        client(max_response_bytes=10_000).get(f"http://127.0.0.1:{s.port}/")


def test_response_exactly_at_the_limit_is_accepted(serve):
    s = serve(ok(b"D" * 1000))
    assert len(client(max_response_bytes=1000).get(f"http://127.0.0.1:{s.port}/").body) == 1000


def test_large_error_page_is_also_bounded(serve):
    s = serve(ok(b"E" * 5000, status=500))
    with pytest.raises(ResponseTooLargeError):
        client(max_response_bytes=1000).get(f"http://127.0.0.1:{s.port}/")


def test_default_limit_is_reasonable():
    assert 1024 * 1024 <= http_mod.DEFAULT_MAX_RESPONSE_BYTES <= 64 * 1024 * 1024
    assert 0 < http_mod.DEFAULT_TOTAL_TIMEOUT <= 120


# --------------------------------------------------------------------------
# 10. legitimate behaviour is unchanged
# --------------------------------------------------------------------------

def test_get_with_query_string_and_encoded_payload(serve):
    s = serve(ok(b"hi", headers={"X-Thing": "1", "Server": "lab"}))
    r = client().get(f"http://127.0.0.1:{s.port}/search?q=%27%20OR%201%3D1--&n=%3Cscript%3E#frag")
    assert r.status == 200 and r.body == "hi"
    assert r.header("x-thing") == "1" and r.header("SERVER") == "lab"
    assert s.requests[0]["path"] == "/search?q=%27%20OR%201%3D1--&n=%3Cscript%3E"   # fragment not sent
    assert r.elapsed >= 0


def test_default_headers_match_what_urllib_sent(serve):
    s = serve(ok())
    client().get(f"http://127.0.0.1:{s.port}/")
    h = s.requests[0]["headers"]
    assert h["user-agent"].startswith("Python-urllib/")
    assert h["connection"] == "close" and h["accept-encoding"] == "identity"


def test_origin_only_and_query_only_urls(serve):
    s = serve(ok())
    c = client()
    c.get(f"http://127.0.0.1:{s.port}")
    c.get(f"http://127.0.0.1:{s.port}?a=1")
    assert [r["path"] for r in s.requests] == ["/", "/?a=1"]


def test_post_form_and_json_and_custom_headers(serve):
    s = serve(ok(b"{}"))
    c = client()
    c.post(f"http://127.0.0.1:{s.port}/login", data="u=a&p=b")
    c.post(f"http://127.0.0.1:{s.port}/api", data=json.dumps({"a": 1}),
           headers={"Content-Type": "application/json", "X-Test": "yes"})
    c.request("put", f"http://127.0.0.1:{s.port}/r", data=b"\x00\x01")
    f, j, p = s.requests
    assert f["method"] == "POST" and f["body"] == b"u=a&p=b"
    assert f["headers"]["content-type"] == "application/x-www-form-urlencoded"
    assert j["headers"]["content-type"] == "application/json" and j["headers"]["x-test"] == "yes"
    assert p["method"] == "PUT" and p["body"] == b"\x00\x01"


def test_4xx_and_5xx_are_returned_not_raised(serve):
    s = serve(lambda h: ok(b"nope", status=404 if h.path == "/missing" else 500)(h))
    c = client()
    assert c.get(f"http://127.0.0.1:{s.port}/missing").status == 404
    r = c.get(f"http://127.0.0.1:{s.port}/boom")
    assert r.status == 500 and r.body == "nope"


def test_head_request_and_non_utf8_body(serve):
    s = serve(ok(b"\xff\xfebad"))
    c = client()
    assert c.request("HEAD", f"http://127.0.0.1:{s.port}/").body == ""
    assert c.get(f"http://127.0.0.1:{s.port}/").body.endswith("bad")


def test_auth_context_headers_are_sent(serve):
    from pandemonium_red.engines.session import AuthContext
    s = serve(ok())
    client().get(f"http://127.0.0.1:{s.port}/", auth=AuthContext("u", {"Authorization": "Bearer abc"}))
    assert s.requests[0]["headers"]["authorization"] == "Bearer abc"


def test_session_login_and_crawl_still_work(serve):
    page = b'<a href="/a?x=1">a</a><form action="/f" method="post"><input name="q"></form>'

    def h(h_):
        if h_.path == "/login":
            ok(b'{"token": "tok"}', headers={"Set-Cookie": "sid=9; Path=/"})(h_)
        else:
            ok(page, headers={"Server": "lab/1"})(h_)
    s = serve(h)
    c = client()
    sm = SessionManager()
    sm.add_account(SyntheticAccount("alice", "pw"))
    ctx = sm.login(c, f"http://127.0.0.1:{s.port}/login", "alice")
    assert ctx.headers["Authorization"] == "Bearer tok" and "sid=9" in ctx.headers["Cookie"]
    app = ApplicationContext(asset_id="WEB-01", base_url=f"http://127.0.0.1:{s.port}/").crawl(c)
    assert app.tech == ["lab/1"] and app.endpoints_with_params()


def test_crawl_swallows_policy_refusals_without_network(tripwire):
    app = ApplicationContext(asset_id="WEB-01", base_url="http://8.8.8.8/").crawl(client())
    assert app.endpoints == [] and app.headers == {}


# -- proxies ---------------------------------------------------------------

def test_environment_proxies_are_ignored(serve, monkeypatch):
    proxy = serve(ok(b"PROXY"))
    target = serve(ok(b"TARGET"))
    for var in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(var, f"http://127.0.0.1:{proxy.port}")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    assert client().get(f"http://127.0.0.1:{target.port}/").body == "TARGET"
    assert proxy.requests == []


# -- TLS -------------------------------------------------------------------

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


def _tls_server(serve, tls_material, sni_log):
    key, crt = tls_material
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    ctx.sni_callback = lambda sock, name, c: sni_log.append(name)
    return serve(ok(b"secure"), tls_ctx=ctx)


def _trusting(tls_material):
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(tls_material[1])
    return ctx


def test_tls_verifies_the_hostname_and_sends_sni_while_pinned(serve, dns, spy, tls_material):
    sni: list = []
    s = _tls_server(serve, tls_material, sni)
    dns.answers["lab.test"] = [["127.0.0.1"], ["8.8.8.8"]]
    r = client(ssl_context=_trusting(tls_material)).get(f"https://lab.test:{s.port}/")
    assert r.body == "secure"
    assert sni == ["lab.test"]                            # SNI is the name, not the IP
    assert spy == [(("127.0.0.1",), s.port)]              # but the socket went to the pinned IP
    assert s.requests[0]["headers"]["host"] == f"lab.test:{s.port}"
    assert dns.calls["lab.test"] == 1


def test_tls_rejects_a_certificate_for_another_name(serve, dns, tls_material):
    s = _tls_server(serve, tls_material, [])
    dns.answers["other.test"] = [["127.0.0.1"]]           # same server, but the cert is for lab.test
    with pytest.raises(ssl.SSLCertVerificationError):
        client(ssl_context=_trusting(tls_material)).get(f"https://other.test:{s.port}/")
    assert s.requests == []


def test_tls_rejects_an_untrusted_certificate_by_default(serve, tls_material):
    s = _tls_server(serve, tls_material, [])
    with pytest.raises(ssl.SSLError):
        client().get(f"https://127.0.0.1:{s.port}/")      # default context does not trust it
    assert s.requests == []


def test_tls_to_an_ip_literal_checks_the_ip_san(serve, tls_material):
    s = _tls_server(serve, tls_material, [])
    assert client(ssl_context=_trusting(tls_material)).get(f"https://127.0.0.1:{s.port}/").body == "secure"


def test_default_ssl_context_verifies_certificates():
    c = client()
    assert c._ssl_context.verify_mode == ssl.CERT_REQUIRED and c._ssl_context.check_hostname


# -- IPv6 without needing an IPv6 stack: a socketpair stands in for the peer --

class FakePeer:
    """Replaces ``socket.create_connection``: records the address, serves one canned reply."""

    def __init__(self, monkeypatch, refuse=()):
        self.addresses: list[tuple] = []
        self.request = b""
        self.refuse = set(refuse)
        monkeypatch.setattr(socket, "create_connection", self)

    def __call__(self, address, timeout=None, *a, **k):
        self.addresses.append((address[0], address[1]))
        if address[0] in self.refuse:
            raise ConnectionRefusedError(111, "refused")
        mine, theirs = socket.socketpair()

        def serve():
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = theirs.recv(4096)
                if not chunk:
                    break
                buf += chunk
            self.request = buf
            theirs.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nv6")
            theirs.close()

        threading.Thread(target=serve, daemon=True).start()
        return mine


def test_ipv6_literal_is_connected_as_a_bare_address_with_a_bracketed_host_header(monkeypatch):
    peer = FakePeer(monkeypatch)
    r = client(entries=("2001:db8::/32",)).get("http://[2001:db8::7]:8080/p?q=1")
    assert r.body == "v6"
    assert peer.addresses == [("2001:db8::7", 8080)]      # no brackets, no DNS
    head = peer.request.split(b"\r\n")
    assert head[0] == b"GET /p?q=1 HTTP/1.1"
    assert b"Host: [2001:db8::7]:8080" in head


def test_ipv6_default_port_omits_the_port_in_host_header(monkeypatch):
    peer = FakePeer(monkeypatch)
    client(entries=("2001:db8::/32",)).get("http://[2001:db8::7]/")
    assert peer.addresses == [("2001:db8::7", 80)]
    assert b"Host: [2001:db8::7]" in peer.request.split(b"\r\n")


def test_dual_stack_name_connects_only_to_approved_addresses_in_order(monkeypatch, dns):
    peer = FakePeer(monkeypatch, refuse={"192.0.2.1"})
    dns.answers["dual.test"] = [["192.0.2.1", "2001:db8::9"], ["198.51.100.99"]]
    c = client(entries=("192.0.2.0/24", "2001:db8::/32"))
    assert c.get("http://dual.test:81/").body == "v6"
    assert peer.addresses == [("192.0.2.1", 81), ("2001:db8::9", 81)]   # v4 refused -> v6 fallback
    assert dns.calls["dual.test"] == 1


def test_ipv6_zone_ids_and_unbracketed_ipv6_are_refused(tripwire):
    for url in ("http://[fe80::1%25eth0]/", "http://[fe80::1%eth0]/", "http://::1/", "http://[::1/",
                "http://[::g]/"):
        with pytest.raises(TargetNotAllowedError):
            client(entries=("::/0",)).get(url)
