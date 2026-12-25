"""Chaos-resilient JSON client for GRC (and optional peer read endpoints).

The client is intentionally small and standard-library-only:

* every POST gets an ``Idempotency-Key`` header, reused for every retry of that
  logical request;
* transient transport errors, 408, 429 and 5xx responses are retried with
  bounded exponential backoff;
* a circuit breaker opens after a configurable number of consecutive failures
  and short-circuits calls until its cooldown expires;
* a 4xx (notably 422) is surfaced as ``PeerRejected`` immediately, so a
  malformed record never takes down the exercise round.

The opener and sleep/clock functions are injectable for deterministic tests.
No retry loop is unbounded, and response bodies are capped.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

RETRY_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class PeerError(RuntimeError):
    """Base class for a peer interaction that did not succeed."""


class PeerRejected(PeerError):
    """The peer answered with a non-retryable 4xx, usually a contract error."""

    def __init__(self, status: int, body: Any = None, detail: str = "") -> None:
        self.status = status
        self.body = body
        self.detail = detail or _short(body)
        super().__init__(f"peer rejected request with HTTP {status}: {self.detail}")


class PeerProtocolError(PeerError):
    """The peer answered, but not with usable JSON."""


class PeerUnavailable(PeerError):
    """Retries were exhausted, or a transport failure prevented a response."""

    def __init__(self, detail: str, *, status: int | None = None, body: Any = None) -> None:
        self.status = status
        self.body = body
        super().__init__(detail)


class CircuitOpen(PeerUnavailable):
    """The circuit breaker is open; no request was sent."""

    def __init__(self, detail: str = "peer circuit breaker is open") -> None:
        super().__init__(detail)


@dataclass
class PeerResponse:
    status: int
    body: Any
    headers: dict[str, str] = field(default_factory=dict)
    attempts: int = 1
    idempotency_key: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


def _short(value: Any, limit: int = 240) -> str:
    if value is None:
        return ""
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    return " ".join(text.split())[:limit]


def _json_body(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise PeerProtocolError(f"peer returned invalid JSON: {exc}") from exc


class ResilientClient:
    """Bounded retries, exponential backoff, circuit breaker and idempotency."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 3.0,
        attempts: int = 3,
        backoff: float = 0.05,
        max_backoff: float = 1.0,
        breaker_threshold: int = 3,
        breaker_cooldown: float = 5.0,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        opener: Callable[..., Any] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not base_url or not isinstance(base_url, str):
            raise ValueError("base_url must be a nonempty string")
        self.base_url = base_url.rstrip("/")
        self.timeout = max(0.1, float(timeout))
        self.attempts = max(1, int(attempts))
        self.backoff = max(0.0, float(backoff))
        self.max_backoff = max(self.backoff, float(max_backoff))
        self.breaker_threshold = max(1, int(breaker_threshold))
        self.breaker_cooldown = max(0.0, float(breaker_cooldown))
        self.max_response_bytes = max(1024, int(max_response_bytes))
        self._opener = opener or urllib.request.urlopen
        self._sleep = sleep
        self._clock = clock
        self._failures = 0
        self._opened_at: float | None = None

    @property
    def circuit_open(self) -> bool:
        return self._opened_at is not None

    def _check_circuit(self) -> None:
        if self._opened_at is None:
            return
        elapsed = self._clock() - self._opened_at
        if elapsed < self.breaker_cooldown:
            raise CircuitOpen(
                f"peer circuit open for another {self.breaker_cooldown - elapsed:.2f}s"
            )
        # Half-open: allow exactly one probe. A failure reopens it immediately.
        self._opened_at = None
        self._failures = self.breaker_threshold - 1

    def _success(self) -> None:
        self._failures = 0
        self._opened_at = None

    def _failure(self) -> None:
        self._failures += 1
        if self._failures >= self.breaker_threshold:
            self._opened_at = self._clock()

    def _request_url(self, path: str) -> str:
        if path.startswith(("http://", "https://")):
            return path
        if not path.startswith("/"):
            path = "/" + path
        return self.base_url + path

    def request(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        idempotency_key: str = "",
        headers: dict[str, str] | None = None,
        retry: bool = True,
    ) -> PeerResponse:
        """Send one logical request; POST retries reuse the same idempotency key."""
        method = method.upper()
        if method == "POST" and not idempotency_key:
            idempotency_key = "auto-" + uuid.uuid4().hex
        url = self._request_url(path)
        data = None if payload is None else json.dumps(
            payload, sort_keys=True, allow_nan=False
        ).encode("utf-8")
        request_headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Idempotency-Key": idempotency_key,
            **(headers or {}),
        }
        if method == "POST":
            request_headers["Idempotency-Key"] = idempotency_key

        self._check_circuit()
        last_detail = "request was not attempted"
        last_status: int | None = None
        last_body: Any = None
        limit = self.attempts if retry else 1

        for attempt in range(1, limit + 1):
            req = urllib.request.Request(
                url, data=data, method=method, headers=request_headers
            )
            try:
                with self._opener(req, timeout=self.timeout) as response:
                    status = int(getattr(response, "status", 0) or 0)
                    raw = response.read(self.max_response_bytes + 1)
                    response_headers = dict(getattr(response, "headers", {}) or {})
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                raw = exc.read(self.max_response_bytes + 1)
                response_headers = dict(getattr(exc, "headers", {}) or {})
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_detail = f"transport failure: {type(exc).__name__}: {exc}"
                last_status = None
                last_body = None
                self._failure()
                if attempt < limit:
                    self._sleep(self._delay(attempt))
                    continue
                raise PeerUnavailable(last_detail) from exc

            if len(raw) > self.max_response_bytes:
                raise PeerProtocolError(
                    f"peer response exceeded {self.max_response_bytes} bytes"
                )
            if 200 <= status < 300:
                body = _json_body(raw)
                self._success()
                return PeerResponse(
                    status=status,
                    body=body,
                    headers=response_headers,
                    attempts=attempt,
                    idempotency_key=idempotency_key,
                )

            try:
                body = _json_body(raw)
            except PeerProtocolError:
                body = raw.decode("utf-8", errors="replace")[:1000] or None
            last_status, last_body = status, body

            if status in RETRY_STATUSES or status >= 500:
                last_detail = f"peer answered HTTP {status}: {_short(body)}"
                self._failure()
                if attempt < limit:
                    self._sleep(self._delay(attempt))
                    continue
                raise PeerUnavailable(last_detail, status=status, body=body)

            # A reachable peer rejected the record. Do not retry or open the breaker.
            self._success()
            raise PeerRejected(status, body)

        raise PeerUnavailable(last_detail, status=last_status, body=last_body)

    def _delay(self, attempt: int) -> float:
        return min(self.max_backoff, self.backoff * (2 ** (attempt - 1)))

    def get_json(self, path: str, *, retry: bool = True) -> PeerResponse:
        return self.request("GET", path, retry=retry)

    def post_json(
        self,
        path: str,
        payload: Any,
        *,
        idempotency_key: str,
        headers: dict[str, str] | None = None,
    ) -> PeerResponse:
        return self.request(
            "POST", path, payload, idempotency_key=idempotency_key, headers=headers
        )


def query_path(path: str, params: dict[str, Any]) -> str:
    """Append non-empty query parameters to a path."""
    clean = {key: value for key, value in params.items() if value not in (None, "")}
    return path + ("?" + urllib.parse.urlencode(clean) if clean else "")
