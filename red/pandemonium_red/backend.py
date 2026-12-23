"""Secure client for Red's *backend services*: HexStrike, GRC and Ollama.

These are operator-configured endpoints (``PANDEMO_HEXSTRIKE_URL``,
``PANDEMO_GRC_URL``, ``PANDEMO_OLLAMA_URL`` or the matching CLI flags). They are
**not** attack targets, so they have their own trust model, deliberately separate
from the attack-target policy in :mod:`pandemonium_red.target` /
:mod:`pandemonium_red.allowlist` / :class:`pandemonium_red.engines.http.HttpClient`:

* loopback, RFC 1918 / ULA private addresses, Docker bridge addresses and
  ``host.docker.internal`` are **allowed** (that is where these services live);
* the lab allowlist does **not** apply (it describes what may be attacked);
* a small set of destinations that are never a service are refused anyway
  (unspecified, multicast, link-local incl. the cloud metadata address, reserved);
* everything else about the transport is as strict as the attack client: one strict
  URL parse, no userinfo, http(s) only, validated port, DNS resolved once per hop
  and the connection pinned to the checked address, correct ``Host``/SNI/certificate
  verification, no proxies, connect + total timeouts, a response-size cap, safe
  redirects and secret redaction in every error.

Trust assumption (stated plainly): the *operator* chooses the endpoint, and DNS for a
configured name is trusted to be theirs. Pinning removes the check-then-connect gap
(so a name cannot pass the policy and then resolve elsewhere for the actual
connection) but it cannot stop an operator-controlled name from legitimately moving
to another private address. The network (firewall, Docker network) remains the
last line of defence. See the README, "Backend service communication".

Standard library only.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from urllib.parse import urljoin

from .engines.http import (
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    _abort,
)
from .exceptions import PandemoniumRedError

DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
DEFAULT_CONNECT_TIMEOUT = 5.0
DEFAULT_TOTAL_TIMEOUT = 30.0
MAX_URL_LENGTH = 2048
MAX_ERROR_DETAIL = 500

_REDIRECT_STATUSES = (301, 302, 303, 307, 308)
_USER_AGENT = "pandemonium-red-backend/1"
_SENSITIVE_HEADER = re.compile(r"authori[sz]ation|cookie|token|secret|api[-_]?key|password", re.IGNORECASE)
_BODY_HEADERS = {"content-type", "content-length", "content-encoding", "transfer-encoding"}
_REDACTED = "[REDACTED]"

_URL_RE = re.compile(r"(https?)://([^/?#]*)([^?#]*)(\?[^#]*)?", re.IGNORECASE)
_LABEL_RE = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
_PORT_RE = re.compile(r"[0-9]{1,5}")
_PATH_RE = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*")
_QUERY_RE = re.compile(r"\?[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*")
_METHOD_RE = re.compile(r"[A-Z]{3,10}")


# --- errors ----------------------------------------------------------------

class BackendError(PandemoniumRedError):
    """A backend-service problem. Structured: ``service``, ``kind``, ``status``, ``url``.

    ``url`` is the sanitized endpoint (never userinfo, never a header), and no
    message contains a credential: see :class:`_Redactor`.
    """

    kind = "error"

    def __init__(self, service: str, message: str, *, status: int | None = None,
                 url: str | None = None) -> None:
        super().__init__(message)
        self.service = service
        self.status = status
        self.url = url

    def to_dict(self) -> dict:
        return {"service": self.service, "kind": self.kind, "status": self.status,
                "url": self.url, "message": str(self)}


class BackendURLError(BackendError, ValueError):
    """The configured URL is not a valid backend endpoint."""
    kind = "invalid_url"


class BackendPolicyError(BackendError):
    """The destination is one a backend service is never allowed to be."""
    kind = "destination_refused"


class BackendUnavailableError(BackendError):
    """The service could not be reached (resolution, refusal, reset, TLS)."""
    kind = "unavailable"


class BackendTimeoutError(BackendError, TimeoutError):
    """A connect/read or total-time limit was hit."""
    kind = "timeout"


class BackendResponseTooLargeError(BackendError):
    """The response exceeded the size limit."""
    kind = "response_too_large"


class BackendHTTPError(BackendError):
    """The service answered with an error status (>= 400, or an unexpected one)."""
    kind = "http_error"


class BackendRedirectError(BackendError):
    """A redirect was refused or could not be followed safely."""
    kind = "redirect_refused"


class BackendProtocolError(BackendError):
    """The service answered, but not with what its contract promises."""
    kind = "malformed_response"


def backend_failure(exc_cls, exc: BackendError, hint: str = ""):
    """Build the caller's own error type (``ExecutorError``/``GatewayError``) from a
    :class:`BackendError`, keeping its structure as attributes. Use as
    ``raise backend_failure(GatewayError, exc, hint) from exc``."""
    text = str(exc)
    if hint and isinstance(exc, BackendUnavailableError):
        text = f"{text}; {hint}"
    err = exc_cls(text)
    err.service, err.kind, err.status, err.url = exc.service, exc.kind, exc.status, exc.url
    return err


# --- redaction ---------------------------------------------------------------

class _Redactor:
    """Removes known secret values (and any userinfo) from text before it is shown."""

    def __init__(self) -> None:
        self._secrets: set[str] = set()

    def learn(self, headers: dict | None) -> None:
        for name, value in (headers or {}).items():
            if _SENSITIVE_HEADER.search(str(name)) and isinstance(value, str) and value:
                self._secrets.add(value)
                # "Bearer abc" -> also protect "abc" on its own.
                _, _, rest = value.partition(" ")
                if rest:
                    self._secrets.add(rest)

    def __call__(self, text: str) -> str:
        for secret in sorted(self._secrets, key=len, reverse=True):
            if len(secret) >= 3:
                text = text.replace(secret, _REDACTED)
        return text


def sanitize_url_for_display(url: object) -> str:
    """A URL safe to show: userinfo replaced, query/fragment dropped, length capped."""
    text = url if isinstance(url, str) else repr(url)
    text = re.sub(r"(?i)^([a-z][a-z0-9+.-]*://)[^/?#]*@", r"\1***@", text)
    text = re.split(r"[?#]", text, maxsplit=1)[0]
    return text[:200]


# --- destination policy --------------------------------------------------------

def check_backend_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Return why ``ip`` can never be a backend service, or ``None`` if it may be.

    Loopback, private, ULA, CGNAT and public addresses are all allowed: services
    legitimately run there. Refused: unspecified (``0.0.0.0``/``::``), multicast,
    link-local (``169.254.0.0/16``, ``fe80::/10`` - which includes the cloud metadata
    endpoint) and the IPv4 reserved/broadcast block. An IPv4-mapped IPv6 address is
    judged as the IPv4 address it wraps.
    """
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified:
        return "unspecified address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_link_local:
        return "link-local address (includes cloud metadata endpoints)"
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in ipaddress.ip_network("0.0.0.0/8"):
            return "'this network' address"
        if ip in ipaddress.ip_network("240.0.0.0/4"):
            return "reserved/broadcast address"
    return None


# --- URL parsing ---------------------------------------------------------------

@dataclass(frozen=True)
class BackendEndpoint:
    """A validated backend base URL."""

    service: str
    scheme: str
    host: str          # canonical: lowercase name / dotted-quad / compressed IPv6
    port: int
    base_path: str     # "" or "/prefix" (no trailing slash)

    @property
    def origin(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.scheme == "https" else 80
        port = "" if self.port == default else f":{self.port}"
        return f"{self.scheme}://{host}{port}"

    @property
    def url(self) -> str:
        return self.origin + self.base_path

    @property
    def literal_ip(self):
        try:
            return ipaddress.ip_address(self.host)
        except ValueError:
            return None


def _bad(service: str, url: object, reason: str) -> BackendURLError:
    shown = sanitize_url_for_display(url)
    return BackendURLError(service, f"invalid {service} URL {shown!r}: {reason}", url=shown)


def _parse(service: str, url: object, *, allow_query: bool):
    """The one URL parse. Returns ``(endpoint, path_and_query)``; raises ``BackendURLError``."""
    if not isinstance(url, str):
        raise _bad(service, url, "must be a string")
    if not url or len(url) > MAX_URL_LENGTH:
        raise _bad(service, url, "empty or over-long")
    if any(ord(c) < 0x21 or ord(c) > 0x7E for c in url):
        raise _bad(service, url, "whitespace, control or non-ASCII characters are not allowed")
    if "\\" in url:
        raise _bad(service, url, "backslashes are not allowed")
    if "#" in url:
        if not allow_query:
            raise _bad(service, url, "a fragment is not allowed")
        url = url.split("#", 1)[0]
    m = _URL_RE.fullmatch(url)
    if m is None:
        raise _bad(service, url, "only absolute http:// and https:// URLs are accepted")
    scheme, authority, rest, query = m.group(1).lower(), m.group(2), m.group(3), m.group(4) or ""
    if query and not allow_query:
        raise _bad(service, url, "a query string is not allowed")
    if "@" in authority:
        raise _bad(service, url, "credentials in the URL (userinfo) are not allowed")
    if not authority:
        raise _bad(service, url, "missing host")

    # host / port
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            raise _bad(service, url, "unterminated IPv6 literal")
        host_text, after = authority[1:end], authority[end + 1:]
        if after and not after.startswith(":"):
            raise _bad(service, url, "garbage after the IPv6 literal")
        port_text = after[1:] if after else None
        try:
            ip = ipaddress.IPv6Address(host_text)
        except ValueError:
            raise _bad(service, url, "invalid IPv6 literal") from None
        host = str(ip)
    else:
        if authority.count(":") > 1:
            raise _bad(service, url, "IPv6 addresses must be written in [brackets]")
        host_text, sep, port_text = authority.partition(":")
        port_text = port_text if sep else None
        host = _canonical_host(service, url, host_text)
    if port_text is None:
        port = 443 if scheme == "https" else 80
    else:
        if not _PORT_RE.fullmatch(port_text):
            raise _bad(service, url, "invalid port (digits only, 1-65535)")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise _bad(service, url, "port out of range (1-65535)")

    # path and query
    if rest and not _PATH_RE.fullmatch(rest):
        raise _bad(service, url, "invalid characters in the path")
    if query and not _QUERY_RE.fullmatch(query):
        raise _bad(service, url, "invalid characters in the query")
    if any(seg in (".", "..") for seg in rest.split("/")):
        raise _bad(service, url, "dot segments are not allowed in the path")

    endpoint = BackendEndpoint(service, scheme, host, port, "" if allow_query else rest.rstrip("/"))
    ip = endpoint.literal_ip
    if ip is not None:
        reason = check_backend_address(ip)
        if reason:
            raise BackendPolicyError(service, f"{service} endpoint {host} refused: {reason}",
                                     url=sanitize_url_for_display(url))
    return endpoint, (rest or "/") + query


def _canonical_host(service: str, url: str, host: str) -> str:
    if not host:
        raise _bad(service, url, "missing host")
    if len(host) > 253 or host.endswith("."):
        raise _bad(service, url, "invalid host name")
    labels = host.split(".")
    if not all(_LABEL_RE.fullmatch(label) for label in labels):
        raise _bad(service, url, "invalid host name")
    last = labels[-1]
    if last.isdigit() or last.lower().startswith("0x"):
        # Looks numeric: it must be a *strict* dotted quad, never a legacy
        # decimal/octal/hex spelling that a resolver would reinterpret.
        try:
            return str(ipaddress.IPv4Address(host))
        except ValueError:
            raise _bad(service, url, "ambiguous numeric host (use a dotted-quad IPv4 address)") from None
    return host.lower()


def parse_backend_url(url: object, service: str = "backend") -> BackendEndpoint:
    """Validate a configured backend base URL and return its canonical form.

    Accepts ``http``/``https``, a name, IPv4 or bracketed IPv6 host, an optional port
    (1-65535) and an optional path prefix. Rejects userinfo, other schemes, queries,
    fragments, control/non-ASCII characters, backslashes, bad ports, ambiguous numeric
    hosts and never-valid destinations (see :func:`check_backend_address`).
    """
    endpoint, _ = _parse(service, url, allow_query=False)
    return endpoint


# --- resolution ------------------------------------------------------------------

def _resolve_host(service: str, endpoint: BackendEndpoint) -> tuple:
    """Resolve once and apply the destination policy to *every* answer."""
    ip = endpoint.literal_ip
    if ip is not None:
        ips = [ip]
    else:
        try:
            infos = socket.getaddrinfo(endpoint.host, endpoint.port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise BackendUnavailableError(
                service, f"cannot reach {service} at {endpoint.url} (cannot resolve host: {exc})",
                url=endpoint.url) from exc
        ips = []
        for info in infos:
            ips.append(ipaddress.ip_address(info[4][0].split("%", 1)[0]))
    ips = list(dict.fromkeys(ips))
    if not ips:
        raise BackendUnavailableError(
            service, f"cannot reach {service} at {endpoint.url} (host resolved to no addresses)",
            url=endpoint.url)
    for candidate in ips:
        reason = check_backend_address(candidate)
        if reason:
            raise BackendPolicyError(
                service, f"{service} host {endpoint.host} resolved to {candidate}: {reason}",
                url=endpoint.url)
    return tuple(ips)


# --- transport (pinned; separates connect and read timeouts) ---------------------

class _BackendHTTPConnection(_PinnedHTTPConnection):
    def __init__(self, *a, read_timeout: float, **kw):
        super().__init__(*a, **kw)
        self._read_timeout = read_timeout

    def connect(self):
        super().connect()
        self.sock.settimeout(self._read_timeout)


class _BackendHTTPSConnection(_PinnedHTTPSConnection):
    def __init__(self, *a, read_timeout: float, **kw):
        super().__init__(*a, **kw)
        self._read_timeout = read_timeout

    def connect(self):
        super().connect()
        self.sock.settimeout(self._read_timeout)


@dataclass
class BackendResponse:
    status: int
    headers: dict
    body: bytes
    url: str

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str, default: str = "") -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default


class BackendClient:
    """HTTP client for one operator-configured backend service.

    Public API: :meth:`request` (bytes in/out) and :meth:`request_json`. There is no
    proxy support: environment proxy variables (``HTTP_PROXY``, ``HTTPS_PROXY``,
    ``ALL_PROXY``, ``NO_PROXY`` ...) are *never* read, and the connection goes directly
    to the checked, pinned address. Redirects are re-validated hop by hop; by default
    they must stay on the same host.
    """

    def __init__(
        self,
        service: str,
        base_url: str,
        *,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
        read_timeout: float | None = None,
        total_timeout: float = DEFAULT_TOTAL_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        follow_redirects: bool = True,
        max_redirects: int = 3,
        allow_cross_host_redirects: bool = False,
        headers: dict | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.service = service
        self.endpoint = parse_backend_url(base_url, service)
        self.connect_timeout = min(connect_timeout, total_timeout)
        self.read_timeout = total_timeout if read_timeout is None else min(read_timeout, total_timeout)
        self.total_timeout = total_timeout
        self.max_response_bytes = max_response_bytes
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        self.allow_cross_host_redirects = allow_cross_host_redirects
        self._headers = dict(headers or {})
        self._redact = _Redactor()
        self._redact.learn(self._headers)
        self._ctx = ssl_context

    @property
    def _ssl_context(self) -> ssl.SSLContext:
        """Verifying context, built on first use (``SSL_CERT_FILE``/system store; never unverified)."""
        if self._ctx is None:
            self._ctx = ssl.create_default_context()
        return self._ctx

    @property
    def base_url(self) -> str:
        return self.endpoint.url

    def __repr__(self) -> str:   # never includes headers
        return f"BackendClient(service={self.service!r}, url={self.endpoint.url!r})"

    # -- one hop ------------------------------------------------------------------

    def _send(self, endpoint: BackendEndpoint, ips: tuple, method: str, target: str,
              headers: dict, body: bytes | None):
        started = time.monotonic()
        deadline = started + self.total_timeout
        common = dict(ips=ips, timeout=min(self.connect_timeout, self.total_timeout),
                      deadline=deadline, read_timeout=self.read_timeout)
        if endpoint.scheme == "https":
            conn = _BackendHTTPSConnection(endpoint.host, endpoint.port, context=self._ssl_context, **common)
        else:
            conn = _BackendHTTPConnection(endpoint.host, endpoint.port, **common)
        expired = threading.Event()

        def _on_deadline() -> None:
            expired.set()
            _abort(conn)

        watchdog = threading.Timer(self.total_timeout, _on_deadline)
        watchdog.daemon = True
        watchdog.start()
        svc, where = self.service, endpoint.url
        try:
            try:
                conn.request(method, target, body=body, headers=headers)
                resp = conn.getresponse()
                declared = resp.getheader("Content-Length")
                if declared is not None and declared.strip().isdigit() \
                        and int(declared) > self.max_response_bytes:
                    raise BackendResponseTooLargeError(
                        svc, f"{svc} response declares {int(declared)} bytes; "
                             f"limit is {self.max_response_bytes}", url=where)
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.max_response_bytes:
                        raise BackendResponseTooLargeError(
                            svc, f"{svc} response exceeded the {self.max_response_bytes}-byte limit",
                            url=where)
                    chunks.append(chunk)
                status, resp_headers = resp.status, dict(resp.getheaders())
            except BackendError:
                raise
            except TimeoutError as exc:   # includes socket.timeout and HttpTimeoutError
                raise BackendTimeoutError(
                    svc, f"{svc} at {where} timed out (connect {self.connect_timeout:g}s, "
                         f"read {self.read_timeout:g}s, total {self.total_timeout:g}s)",
                    url=where) from exc
            except ssl.SSLError as exc:
                raise BackendUnavailableError(
                    svc, f"cannot reach {svc} at {where} (TLS error: {exc.reason or 'handshake failed'})",
                    url=where) from exc
            except (OSError, http.client.HTTPException) as exc:
                if expired.is_set():
                    raise BackendTimeoutError(
                        svc, f"{svc} at {where} exceeded the {self.total_timeout:g}s total time limit",
                        url=where) from exc
                if isinstance(exc, http.client.HTTPException):
                    raise BackendProtocolError(
                        svc, f"{svc} at {where} sent a malformed HTTP response ({type(exc).__name__})",
                        url=where) from exc
                reason = getattr(exc, "strerror", None) or type(exc).__name__
                raise BackendUnavailableError(
                    svc, f"cannot reach {svc} at {where} ({reason})", url=where) from exc
            if expired.is_set():
                raise BackendTimeoutError(
                    svc, f"{svc} at {where} exceeded the {self.total_timeout:g}s total time limit",
                    url=where)
        finally:
            watchdog.cancel()
            conn.close()
        return status, resp_headers, b"".join(chunks)

    # -- request with redirect handling ------------------------------------------

    def request(self, method: str, path: str = "/", *, body: bytes | None = None,
                headers: dict | None = None) -> BackendResponse:
        """Send one request; returns a 2xx response or raises a :class:`BackendError`."""
        method = method.upper() if isinstance(method, str) else method
        if not isinstance(method, str) or not _METHOD_RE.fullmatch(method):
            raise BackendURLError(self.service, f"invalid HTTP method {method!r}")
        path_part, _, query_part = path.partition("?") if isinstance(path, str) else ("", "", "")
        if not isinstance(path, str) or not path.startswith("/") or not _PATH_RE.fullmatch(path_part) \
                or (query_part and not _QUERY_RE.fullmatch("?" + query_part)) \
                or any(seg in (".", "..") for seg in path_part.split("/")):
            raise BackendURLError(self.service, f"invalid {self.service} request path {sanitize_url_for_display(path)!r}")

        hdrs = {**self._headers, **(headers or {})}
        self._redact.learn(hdrs)
        for name, value in hdrs.items():
            if not isinstance(name, str) or not isinstance(value, str) \
                    or any(c in name + value for c in "\r\n\0"):
                raise BackendURLError(self.service, f"invalid {self.service} request header")

        current = self.endpoint.url + path
        seen = set()
        hops = 0
        while True:
            endpoint, target = _parse(self.service, current, allow_query=True)
            ips = _resolve_host(self.service, endpoint)     # resolved once, pinned below
            seen.add((method, current))
            sent = {"Accept": "application/json", "User-Agent": _USER_AGENT,
                    "Connection": "close", **hdrs}
            status, resp_headers, raw = self._send(endpoint, ips, method, target, sent, body)
            response = BackendResponse(status, resp_headers, raw, current)

            if 200 <= status < 300:
                return response
            if status in _REDIRECT_STATUSES:
                nxt = self._redirect_target(current, response, hops)
                current, method, body, hdrs = self._next_hop(nxt, endpoint, status, method, body, hdrs, seen)
                hops += 1
                continue
            detail = self._redact(response.text.strip())[:MAX_ERROR_DETAIL]
            raise BackendHTTPError(
                self.service, f"{self.service} {status} on {sanitize_url_for_display(current)}: {detail}",
                status=status, url=self.endpoint.url)

    def _redirect_target(self, current, response, hops) -> str:
        shown = sanitize_url_for_display(current)
        location = response.header("Location")
        if not self.follow_redirects:
            raise BackendRedirectError(
                self.service, f"{self.service} redirected {shown} (HTTP {response.status}); "
                              "redirects are not followed", status=response.status, url=self.endpoint.url)
        if not location:
            raise BackendRedirectError(
                self.service, f"{self.service} sent HTTP {response.status} without a Location",
                status=response.status, url=self.endpoint.url)
        if hops >= self.max_redirects:
            raise BackendRedirectError(
                self.service, f"{self.service} redirected more than {self.max_redirects} times",
                status=response.status, url=self.endpoint.url)
        return urljoin(current, location)

    def _next_hop(self, nxt, endpoint, status, method, body, hdrs, seen):
        try:
            nxt_endpoint, _ = _parse(self.service, nxt, allow_query=True)   # same strict rules
        except BackendPolicyError as exc:
            raise BackendRedirectError(self.service, f"redirect refused: {exc}",
                                       status=status, url=self.endpoint.url) from exc
        except BackendURLError as exc:
            raise BackendRedirectError(self.service, f"redirect to an invalid URL refused: {exc}",
                                       status=status, url=self.endpoint.url) from exc
        if endpoint.scheme == "https" and nxt_endpoint.scheme != "https":
            raise BackendRedirectError(self.service, "redirect from https to http refused (TLS downgrade)",
                                       status=status, url=self.endpoint.url)
        if nxt_endpoint.host != endpoint.host and not self.allow_cross_host_redirects:
            raise BackendRedirectError(
                self.service, f"redirect to a different host ({sanitize_url_for_display(nxt)}) refused",
                status=status, url=self.endpoint.url)
        origin_changed = (nxt_endpoint.scheme, nxt_endpoint.host, nxt_endpoint.port) != \
                         (endpoint.scheme, endpoint.host, endpoint.port)
        if status == 303 or (status in (301, 302) and method not in ("GET", "HEAD")):
            method, body = "GET", None
            hdrs = {k: v for k, v in hdrs.items() if k.lower() not in _BODY_HEADERS}
        elif body is not None and origin_changed:
            raise BackendRedirectError(
                self.service, "redirect to a different origin refused: the request body "
                              "would be forwarded", status=status, url=self.endpoint.url)
        if origin_changed:
            hdrs = {k: v for k, v in hdrs.items() if not _SENSITIVE_HEADER.search(k)}
        if (method, nxt) in seen:
            raise BackendRedirectError(self.service, "redirect loop detected",
                                       status=status, url=self.endpoint.url)
        return nxt, method, body, hdrs

    # -- JSON convenience -------------------------------------------------------------

    def request_json(self, method: str, path: str, payload=None, *, headers: dict | None = None,
                     allow_empty: bool = True):
        """Send ``payload`` as JSON (if not ``None``) and return the decoded JSON reply.

        An empty body decodes to ``{}`` when ``allow_empty``; anything that is not valid
        UTF-8 JSON raises :class:`BackendProtocolError` (it never returns garbage).
        """
        hdrs = dict(headers or {})
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        response = self.request(method, path, body=body, headers=hdrs)
        if not response.body.strip():
            if allow_empty:
                return {}
            raise BackendProtocolError(self.service, f"{self.service} returned an empty body",
                                       status=response.status, url=self.endpoint.url)
        try:
            return json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise BackendProtocolError(
                self.service, f"{self.service} returned a malformed (non-JSON) response",
                status=response.status, url=self.endpoint.url) from exc
