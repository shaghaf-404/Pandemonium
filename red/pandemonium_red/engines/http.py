"""A reusable, safety-enforcing HTTP client and response parser.

Every request passes through the same gates, on **every hop**, before any
network activity:

1. **URL/target validation** — the URL is parsed once, strictly, here. Only
   ``http``/``https`` are accepted (no ``file://``, ``ftp://``), and the
   origin (``scheme://host[:port]``) must pass :func:`target.validate_target`
   (no userinfo, ``%``-escapes, odd IPv4 spellings, ...). The connection is
   then made to the host/port *we* parsed, never to a second parse of the URL.
2. **Allowlist** — :meth:`Allowlist.approve` judges the destination and returns
   the exact IP addresses it approved.
3. **Request budget** — a run stays bounded.

The connection is **pinned** to those approved IPs: the socket is opened to the
IP literal, so no second DNS lookup can change where the request goes
(DNS-rebinding TOCTOU). ``Host`` is the original hostname and TLS verifies the
certificate and sends SNI for the original hostname, not the IP. Environment
proxies (``HTTP_PROXY`` etc.) are deliberately **not** used: a proxy would
resolve and connect to the destination itself, outside the policy.

Redirects are not followed unless the caller opts in; each hop is then fully
re-validated, ``https`` -> ``http`` downgrades and loops are refused, and
credentials/bodies do not follow a redirect to another origin.

Responses are bounded (size and wall-clock time). Stdlib only, so engines run
offline against local fixtures.
"""
from __future__ import annotations

import http.client
import re
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from ..allowlist import Allowlist, ApprovedDestination, resolve_ips
from ..exceptions import PandemoniumRedError, TargetNotAllowedError
from ..target import InvalidTargetError, validate_target
from .budget import RequestBudget

DEFAULT_MAX_RESPONSE_BYTES = 5 * 1024 * 1024
DEFAULT_TOTAL_TIMEOUT = 30.0
MAX_URL_LENGTH = 8192

_REDIRECT_STATUSES = (301, 302, 303, 307, 308)
_CREDENTIAL_HEADERS = {"authorization", "cookie", "proxy-authorization"}
_BODY_HEADERS = {"content-type", "content-length", "content-encoding", "transfer-encoding"}
_URL_RE = re.compile(r"(https?)://([^/?#]*)([^#]*)(?:#.*)?", re.IGNORECASE)
_METHOD_RE = re.compile(r"[A-Z]{3,10}")
_USER_AGENT = "Python-urllib/%d.%d" % sys.version_info[:2]


class HttpPolicyError(PandemoniumRedError):
    """The HTTP client refused or aborted a request on a safety rule."""


class RedirectError(HttpPolicyError):
    """A redirect was refused (loop, too many hops, TLS downgrade, bad target)."""


class ResponseTooLargeError(HttpPolicyError):
    """The response exceeded the configured size limit."""


class HttpTimeoutError(HttpPolicyError, TimeoutError):
    """The request did not finish within its total time limit."""


class Headers(dict):
    """A header mapping that keeps the original, possibly repeated, header pairs.

    A plain ``dict`` collapses ``Set-Cookie`` when a response sets several cookies,
    which would make cookie-attribute analysis unreliable. ``pairs`` preserves every
    line; the mapping itself keeps the last value per name (``dict.getheaders()``
    semantics) so existing callers are unchanged.
    """

    def __init__(self, pairs) -> None:
        super().__init__()
        self.pairs: tuple = tuple(pairs or ())
        for key, value in self.pairs:
            self[key] = value


@dataclass
class Response:
    status: int
    headers: dict
    body: str
    url: str
    elapsed: float = 0.0

    @property
    def header_pairs(self) -> tuple:
        pairs = getattr(self.headers, "pairs", None)
        if pairs is None:
            pairs = tuple(self.headers.items())
        return tuple(pairs)

    def header(self, name: str, default: str = "") -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default

    def header_values(self, name: str) -> list[str]:
        """Every value seen for ``name`` (e.g. all ``Set-Cookie`` lines)."""
        return [v for k, v in self.header_pairs if k.lower() == name.lower()]


# --- URL parsing (the one and only parse) ----------------------------------

@dataclass(frozen=True)
class _ParsedUrl:
    scheme: str
    host: str          # canonical: lowercase name / dotted-quad / compressed IPv6
    port: int
    origin: str        # scheme://host[:port], canonical, validated
    target: str        # request-target: path plus optional query, never empty


def _refuse(url, reason: str) -> InvalidTargetError:
    return InvalidTargetError(url[:200] if isinstance(url, str) else repr(url)[:200], reason)


def _parse_request_url(url) -> _ParsedUrl:
    """Strictly parse an absolute http(s) URL, or raise ``InvalidTargetError``.

    The origin goes through :func:`validate_target`, the same rules every other
    Red entry point uses. Engines legitimately send paths and query strings
    (which ``validate_target`` forbids for *targets*), so those are checked
    separately: printable ASCII only, no whitespace/control characters, no
    backslashes. The fragment is never sent and is dropped.
    """
    if not isinstance(url, str):
        raise _refuse(url, "URL must be a string")
    if not url or len(url) > MAX_URL_LENGTH:
        raise _refuse(url, "empty or over-long URL")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in url):
        raise _refuse(url, "whitespace, control or non-ASCII characters are not allowed")
    if "\\" in url:
        raise _refuse(url, "backslashes are not allowed")
    m = _URL_RE.fullmatch(url)
    if m is None:
        raise _refuse(url, "only absolute http:// and https:// URLs are accepted")
    scheme, authority, rest = m.group(1).lower(), m.group(2), m.group(3)
    vt = validate_target(f"{scheme}://{authority}")   # raises InvalidTargetError
    if rest == "":
        target = "/"
    elif rest.startswith("?"):
        target = "/" + rest
    else:
        target = rest   # starts with "/" because the authority stopped at it
    port = vt.port if vt.port is not None else (443 if scheme == "https" else 80)
    return _ParsedUrl(scheme, vt.host, port, vt.canonical, target)


# --- policy token: the transport only accepts what the gate produced -------

_GATE = object()


class _Approved:
    """A request that passed every gate. Only :meth:`HttpClient._authorize` builds one."""

    __slots__ = ("parsed", "ips")

    def __init__(self, gate, parsed: _ParsedUrl, ips: tuple) -> None:
        if gate is not _GATE:
            raise HttpPolicyError("_Approved can only be created by the policy gate")
        self.parsed = parsed
        self.ips = ips


# --- pinned transport ------------------------------------------------------

def _connect_pinned(ips, port: int, timeout: float, deadline: float) -> socket.socket:
    """Open a TCP connection to one of the approved IP literals (no DNS)."""
    last: Exception | None = None
    for ip in ips:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise HttpTimeoutError("request exceeded its total time limit while connecting")
        try:
            sock = socket.create_connection((str(ip), port), timeout=min(timeout, remaining))
        except OSError as exc:
            last = exc
            continue
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:  # pragma: no cover - best effort
            pass
        return sock
    raise last if last is not None else OSError("no approved address to connect to")


def _check_deadline(deadline: float) -> None:
    # The watchdog can fire before a socket exists to abort; catch that here.
    if time.monotonic() >= deadline:
        raise HttpTimeoutError("request exceeded its total time limit")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, *, ips, timeout, deadline):
        super().__init__(host, port, timeout=timeout)
        self._ips, self._deadline = ips, deadline
        self.live_sock = None    # kept for the watchdog: http.client drops .sock once a response starts

    def connect(self):
        self.sock = self.live_sock = _connect_pinned(self._ips, self.port, self.timeout, self._deadline)
        _check_deadline(self._deadline)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to the pinned IP but verifies TLS against the *hostname*."""

    def __init__(self, host, port, *, ips, timeout, deadline, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ips, self._deadline = ips, deadline
        self.live_sock = None

    def connect(self):
        sock = _connect_pinned(self._ips, self.port, self.timeout, self._deadline)
        try:
            # server_hostname drives both SNI and certificate hostname checking.
            self.sock = self.live_sock = self._context.wrap_socket(sock, server_hostname=self.host)
            _check_deadline(self._deadline)
        except BaseException:
            sock.close()
            raise


def _abort(conn) -> None:
    sock = getattr(conn, "live_sock", None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class HttpClient:
    """Allowlist-, budget- and pinning-enforced HTTP client.

    Public interface: ``request`` / ``get`` / ``post`` (unchanged). There is no
    lower-level public method; the transport (:meth:`_send`) accepts only a
    request the policy gate approved.
    """

    def __init__(
        self,
        allowlist: Allowlist,
        budget: RequestBudget,
        timeout: float = 10.0,
        follow_redirects: bool = False,
        max_redirects: int = 3,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        total_timeout: float = DEFAULT_TOTAL_TIMEOUT,
        ssl_context: ssl.SSLContext | None = None,
        default_headers: dict | None = None,
    ) -> None:
        self.allowlist = allowlist
        self.budget = budget
        self.timeout = timeout
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        self.max_response_bytes = max_response_bytes
        self.total_timeout = total_timeout
        self._ssl_context = ssl_context or ssl.create_default_context()
        # Exercise correlation tags (X-Exercise-Run-ID, X-Attack-Stage). They only
        # add headers to an already-authorized request; per-call headers win.
        self.default_headers = dict(default_headers or {})

    # -- the policy gate ----------------------------------------------------

    def _authorize(self, url: str) -> _Approved:
        """Validate, approve and budget one hop. Nothing touches the network."""
        parsed = _parse_request_url(url)                       # InvalidTargetError
        approved: ApprovedDestination = self.allowlist.approve(parsed.origin)
        ips = approved.ips
        if not ips:
            # Allowed by name only (resolve=False): resolve exactly once, here,
            # and pin that answer; the transport never resolves again.
            ips = tuple(dict.fromkeys(resolve_ips(parsed.host)))
            if not ips:
                raise TargetNotAllowedError(url, "host resolved to no addresses")
        self.budget.spend(parsed.host)                         # BudgetExceeded
        return _Approved(_GATE, parsed, ips)

    # -- the transport ------------------------------------------------------

    def _send(self, approved: _Approved, method: str, headers: dict, body: bytes | None):
        if not isinstance(approved, _Approved):
            raise TypeError("_send requires a request approved by the policy gate")
        p = approved.parsed
        started = time.monotonic()
        deadline = started + self.total_timeout
        timeout = min(self.timeout, self.total_timeout)
        if p.scheme == "https":
            conn = _PinnedHTTPSConnection(p.host, p.port, ips=approved.ips, timeout=timeout,
                                          deadline=deadline, context=self._ssl_context)
        else:
            conn = _PinnedHTTPConnection(p.host, p.port, ips=approved.ips, timeout=timeout,
                                         deadline=deadline)
        expired = threading.Event()

        def _on_deadline() -> None:
            expired.set()
            _abort(conn)

        watchdog = threading.Timer(self.total_timeout, _on_deadline)
        watchdog.daemon = True
        watchdog.start()
        try:
            try:
                conn.request(method, p.target, body=body, headers=headers)
                resp = conn.getresponse()
                declared = resp.getheader("Content-Length")
                if declared is not None and declared.strip().isdigit() \
                        and int(declared) > self.max_response_bytes:
                    raise ResponseTooLargeError(
                        f"response declares {int(declared)} bytes; limit is {self.max_response_bytes}")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.max_response_bytes:
                        raise ResponseTooLargeError(
                            f"response exceeded the {self.max_response_bytes}-byte limit")
                    chunks.append(chunk)
                status, resp_headers = resp.status, Headers(resp.getheaders())
            except HttpPolicyError:
                raise
            except (OSError, http.client.HTTPException) as exc:
                if expired.is_set() or isinstance(exc, TimeoutError):
                    raise HttpTimeoutError(
                        f"request timed out (limit {self.timeout}s per operation, "
                        f"{self.total_timeout}s total)") from exc
                raise
            if expired.is_set():
                raise HttpTimeoutError(f"request exceeded {self.total_timeout}s total")
        finally:
            watchdog.cancel()
            conn.close()
        raw = b"".join(chunks).decode("utf-8", "replace")
        return status, resp_headers, raw, time.monotonic() - started

    # -- public API ---------------------------------------------------------

    def request(
        self,
        method: str,
        url: str,
        headers: dict | None = None,
        data: bytes | str | None = None,
        auth=None,
    ) -> Response:
        method = method.upper() if isinstance(method, str) else method
        if not isinstance(method, str) or not _METHOD_RE.fullmatch(method):
            raise HttpPolicyError(f"invalid HTTP method {method!r}")
        hdrs = {**self.default_headers, **dict(headers or {})}
        if auth is not None:
            hdrs.update(getattr(auth, "headers", {}) or {})
        body = data.encode("utf-8") if isinstance(data, str) else data

        current = url
        seen: set = set()
        hops = 0
        while True:
            # --- the safety gates, on EVERY hop, before any network I/O ---
            approved = self._authorize(current)
            seen.add((method, current))
            sent = self._with_defaults(hdrs, body)
            status, resp_headers, raw, elapsed = self._send(approved, method, sent, body)
            response = Response(status, resp_headers, raw, current, elapsed)

            if not (self.follow_redirects and status in _REDIRECT_STATUSES):
                return response
            location = response.header("Location")
            if not location:
                return response

            # --- redirects: never silently cross scope --------------------
            if hops >= self.max_redirects:
                raise RedirectError(f"more than {self.max_redirects} redirects (last: {current[:200]})")
            nxt = urljoin(current, location)
            try:
                nxt_parsed = _parse_request_url(nxt)       # same strict rules as hop 0
            except InvalidTargetError as exc:
                raise RedirectError(f"redirect to an invalid target refused: {exc}") from exc
            if approved.parsed.scheme == "https" and nxt_parsed.scheme != "https":
                raise RedirectError("redirect from https to http refused (TLS downgrade)")
            if nxt_parsed.origin != approved.parsed.origin:     # cross-origin hop
                hdrs = {k: v for k, v in hdrs.items() if k.lower() not in _CREDENTIAL_HEADERS}
            if status == 303 or (status in (301, 302) and method not in ("GET", "HEAD")):
                method, body = "GET", None
                hdrs = {k: v for k, v in hdrs.items() if k.lower() not in _BODY_HEADERS}
            if (method, nxt) in seen:
                raise RedirectError(f"redirect loop detected at {nxt[:200]}")
            current = nxt
            hops += 1
            # loop: the next hop is re-authorized (allowlist, IPs, budget) from scratch

    @staticmethod
    def _with_defaults(headers: dict, body: bytes | None) -> dict:
        """Add the headers urllib used to add, so traffic is unchanged."""
        out = dict(headers)
        names = {k.lower() for k in out}
        if "user-agent" not in names:
            out["User-Agent"] = _USER_AGENT
        if "connection" not in names:
            out["Connection"] = "close"
        if body is not None and "content-type" not in names:
            out["Content-Type"] = "application/x-www-form-urlencoded"
        return out

    def get(self, url, **kw) -> Response:
        return self.request("GET", url, **kw)

    def post(self, url, data=None, **kw) -> Response:
        return self.request("POST", url, data=data, **kw)


# --- response parsing -----------------------------------------------------

class _LinkFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "fields": [],
                "hidden": {},
            }
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = a.get("name")
            if name:
                self._form["fields"].append(name)
                if tag == "input" and (a.get("type") or "").lower() == "hidden":
                    self._form["hidden"][name] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


class ResponseParser:
    """Small helpers engines use to understand responses natively."""

    @staticmethod
    def links(html: str, base_url: str = "") -> list[str]:
        p = _LinkFormParser()
        p.feed(html or "")
        return [urljoin(base_url, h) for h in p.links] if base_url else p.links

    @staticmethod
    def forms(html: str) -> list[dict]:
        p = _LinkFormParser()
        p.feed(html or "")
        return p.forms

    @staticmethod
    def query_params(url: str) -> list[str]:
        from urllib.parse import parse_qs
        return list(parse_qs(urlparse(url).query).keys())

    @staticmethod
    def reflected_contexts(body: str, marker: str) -> list[str]:
        """Classify where ``marker`` is reflected: html / attribute / script / none.

        This is the basis of context-aware XSS testing: a marker reflected
        inside a <script> block is executable; one HTML-encoded in text is not.
        """
        if not body or marker not in body:
            return []
        contexts: list[str] = []
        low = body
        idx = 0
        while True:
            at = low.find(marker, idx)
            if at < 0:
                break
            before = low[:at]
            script_open = before.rfind("<script")
            script_close = before.rfind("</script>")
            if script_open > script_close:
                contexts.append("script")
            elif before.rstrip().endswith("=") or before.rstrip().endswith('="') \
                    or before.rstrip().endswith("='"):
                contexts.append("attribute")
            else:
                last_lt = before.rfind("<")
                last_gt = before.rfind(">")
                contexts.append("tag" if last_lt > last_gt else "html")
            idx = at + len(marker)
        return contexts
