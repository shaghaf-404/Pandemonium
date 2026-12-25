"""Web & Session engine — structured, evidence-backed web/session testing.

This is the first concrete engine behind :class:`~pandemonium_red.engines.base.TestEngine`.
It reasons over the shared :class:`~pandemonium_red.engines.context.ApplicationContext`,
sends every request through the allowlist- and budget-enforced
:class:`~pandemonium_red.engines.http.HttpClient`, and returns normalized
``TestResult`` objects. It never decides a vulnerability is real from a missing
header, a reflected string or a database error message alone:

* reflected/stored XSS is verified only by a deterministic DOM-context oracle
  (an injected ``<script>`` element that survives HTML parsing, or an unescaped
  JavaScript string break-out in a real script element);
* SQL injection is verified by a controlled boolean differential (TRUE payload
  behaves like the baseline, FALSE payload is suppressed), a repeated database
  error that survives a matched balanced control, or two different timing trials
  that track the injected sleep values; reflected payload text is stripped first
  so reflection cannot fake the differential;
* security-header and cookie-configuration findings are reported ``VERIFIED`` with a
  ``header`` oracle, but their categories live in ``trust.CONFIGURATION_CLAIMS`` so the
  trust boundary classifies them as ``confirmation="configuration"`` — a weak-configuration
  observation, never an exploit-confirmed finding; advertised dangerous HTTP methods stay
  ``UNVERIFIED`` (an exposure note, not a demonstration);
* session fixation / insufficient logout invalidation are verified only by a differential
  access check that requires a *stable* authenticated signal against the anonymous
  baseline, so per-request dynamic content (CSRF tokens, nonces, timestamps) cannot fake it;
* SSRF is verified only by the exact per-probe token arriving at an operator-controlled
  OOB listener; a reflected callback URL is never proof;
* CORS and clickjacking are configuration observations unless a real cross-origin read
  or framing action is separately demonstrated.

The default verifier is offline and stdlib-only. A real Playwright browser is an
optional capability for XSS execution and frameability observations. Deferred
capabilities (advanced auth bypass, business-logic testing, deep SSRF/SQLi
exploitation, race conditions) are documented in ``docs/web-session-engine.md``.
"""
from __future__ import annotations

import difflib
import http.client as http_client
import math
import re
import statistics
import time
import uuid
from collections import Counter
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..browser import BrowserObservation, BrowserOracle, BrowserUnavailable
from ..cvss import score_for_category
from ..exceptions import PandemoniumRedError
from ..redaction import redact, sanitize_diagnostic as _sanitize_diagnostic
from .base import Hypothesis, TestEngine, TestResult, TestStatus, VulnCategory, new_test_id
from .budget import BudgetExceeded
from .http import HttpClient, HttpPolicyError, Response, ResponseParser
from .oob import Interaction, OOBServer

__all__ = [
    "CORSProbe", "ClickjackingProbe", "SSRFProbe", "SQLiProbe", "SessionHijackProbe",
    "SessionProbe", "StoredXSSSink", "WebSessionEngine", "dom_execution",
]

_MAX_BODY = 200_000            # bound response analysis work
_MAX_ENDPOINTS = 8             # endpoints inspected per run
_MAX_PARAMS = 3                # parameters tested per endpoint
_MAX_HYPOTHESES = 40           # total tests proposed per application
_COVERAGE_BASELINE = 0.90      # TRUE payload must contain the baseline's content words
_COVERAGE_SUPPRESSED = 0.60    # FALSE payload must lose most of the TRUE payload's words
_MIN_BODY_DELTA = 16          # and the absolute body difference must be material
_BASELINE_SAMPLES = 2         # anon/candidate samples taken to cancel per-request noise
_MIN_AUTH_SIGNAL = 2          # stable authenticated-only content words required as proof
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})  # never standalone proof of auth
_WORD_RE = re.compile(r"[A-Za-z0-9_]+")

_DANGEROUS_METHODS = ("PUT", "DELETE", "TRACE", "PATCH", "CONNECT")
_RECOMMENDED_HEADERS = (
    "x-content-type-options",
    "content-security-policy",
    "referrer-policy",
    "x-frame-options",
)
#: Header values that are equivalent to "no protection".
_ABSENT_HEADER_VALUES = ("", "none", "null", "0", "off")
_DB_ERROR_RE = re.compile(
    r"(sql syntax|sqlite|mysql|postgresql|ora-[0-9]{5}|syntax error at or near|"
    r"unclosed quotation|odbc|jdbc|database error|sqlstate)",
    re.IGNORECASE,
)

#: Hidden fields that carry form state (most importantly anti-CSRF tokens).  They
#: are carried with every form submission, never selected as injection inputs.
_CSRF_FIELD_NAMES = frozenset({
    "csrf", "csrf_token", "_csrf", "xsrf", "xsrf_token", "_token",
    "authenticity_token", "__requestverificationtoken", "requestverificationtoken",
})
_FORM_STATE_FIELD_NAMES = _CSRF_FIELD_NAMES | frozenset({
    "submit", "commit", "form_id", "return_url", "redirect", "nonce", "state",
})

#: Bounded, deliberately short sleep pairs for the default time-based SQLi check.
#: Two different expected delays must both track, so a one-off slow request cannot
#: pass; values stay below the HTTP client's usual lab timeout.
_SQLI_TIME_TRIALS = ((0.35, "' OR SLEEP(0.35)--"), (1.05, "' OR SLEEP(1.05)--"))
_SQLI_TIME_BASELINE_SAMPLES = 1
_SQLI_TIME_TOLERANCE = 0.20
_SQLI_TIME_MIN_SPREAD = 0.35


@dataclass(frozen=True)
class StoredXSSSink:
    """An explicitly configured, safe writable location used for stored-XSS testing.

    Operators opt in by naming where the application accepts content and where that
    content is rendered. The engine never guesses at write endpoints: writing to an
    arbitrary form is a side effect we refuse to invent.
    """

    write_url: str
    read_url: str
    field: str = "comment"
    method: str = "POST"


@dataclass(frozen=True)
class SessionProbe:
    """Disposable lab credentials and endpoints used for session-behaviour checks."""

    login_url: str
    protected_url: str
    logout_url: str = ""
    username: str = ""
    password: str = ""
    user_field: str = "username"
    pass_field: str = "password"
    login_method: str = "POST"
    session_cookie: str = "session"


@dataclass(frozen=True)
class SessionHijackProbe(SessionProbe):
    """Controlled synthetic-session reuse assessment (not token brute force)."""


@dataclass(frozen=True)
class SSRFProbe:
    """An operator-approved callback test.

    ``callback_base`` is the controlled OOB listener's base URL.  The engine
    appends a fresh unpredictable token; it never supplies an arbitrary URL
    chosen by the target or by a model.
    """

    url: str
    param: str
    callback_base: str = ""
    method: str = "GET"
    poll_timeout: float = 2.0
    poll_interval: float = 0.05


@dataclass(frozen=True)
class CORSProbe:
    """Controlled Origin variations for one response endpoint."""

    url: str
    canary: str = ""
    origins: tuple[str, ...] = ("https://evil.example", "null")
    method: str = "GET"
    preflight: bool = True


@dataclass(frozen=True)
class ClickjackingProbe:
    """A dedicated framing-policy check; browser verification is optional."""

    url: str
    use_browser: bool = False


@dataclass(frozen=True)
class SQLiProbe:
    """Configured advanced SQLi checks.

    The existing boolean differential remains the default generated check.
    Error- and time-based modes are opt-in because they need a fixture that
    deliberately exposes a database error or a controlled delay.
    """

    url: str
    param: str
    method: str = "GET"
    modes: tuple[str, ...] = ("error", "time")
    baseline_value: str = ""
    control_value: str = ""
    error_payload: str = "'"
    time_payload: str = "' OR SLEEP(1)--"
    delay_seconds: float = 1.0
    samples: int = 3


# --- small deterministic helpers -------------------------------------------


def _new_token() -> str:
    return "pandemo" + uuid.uuid4().hex[:12]


def _html_payload(token: str) -> str:
    return f'"><script>alert("{token}")</script>'


def _js_payload(token: str) -> str:
    return f'";alert("{token}");//'


def _attribute_payload(token: str, quote: str) -> str:
    """Break out of a quoted HTML attribute and install an event handler."""
    return (f"' onmouseover='alert(\"{token}\")' x='"
            if quote == "'" else f'" onmouseover="alert(\'{token}\')" x="')


def _normalize(body: str) -> str:
    return re.sub(r"\s+", " ", (body or "")[:_MAX_BODY]).strip()


def _ratio(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a[:20_000], b[:20_000]).quick_ratio()


def _coverage(reference: str, other: str) -> float:
    """Fraction of ``reference``'s content words that also appear in ``other``.

    Character similarity over short, boilerplate-heavy HTML overstates how much
    survived (a 40-byte suppression can still score 0.75). Word coverage is a
    sharper, deterministic measure of "did the result set disappear?".
    """
    wanted = set(_WORD_RE.findall(reference.lower()))
    if not wanted:
        return 1.0
    return len(wanted & set(_WORD_RE.findall(other.lower()))) / len(wanted)


def _strip(body: str, payload: str) -> str:
    text = body or ""
    for value in (payload, payload.replace('"', "&quot;"), payload.replace('"', "&#34;")):
        text = text.replace(value, "")
    return _normalize(text)


def _with_param(url: str, param: str, value: str) -> str:
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
    query.append((param, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def _with_params(url: str, params: dict) -> str:
    """Add/replace several query parameters at once, preserving URL encoding."""
    parts = urlsplit(url)
    drop = set(params)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in drop]
    query.extend((k, v) for k, v in params.items())
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def _parse_cookie(line: str) -> tuple[str, str, dict]:
    pieces = [p.strip() for p in (line or "").split(";") if p.strip()]
    name = ""
    value = ""
    if pieces:
        name, _, value = pieces[0].partition("=")
    attrs: dict = {}
    for piece in pieces[1:]:
        key, sep, val = piece.partition("=")
        attrs[key.strip().lower()] = val.strip() if sep else True
    return name.strip(), value.strip(), attrs


def _cookies(resp: Response) -> list[tuple[str, str, dict]]:
    return [_parse_cookie(line) for line in resp.header_values("Set-Cookie")]


def _first_session_cookie(resp: Response, preferred: str = "") -> tuple[str, str, dict] | None:
    found = _cookies(resp)
    for name, value, attrs in found:
        if preferred and name == preferred:
            return name, value, attrs
    return found[0] if found else None


def _db_error_class(body: str) -> str:
    """A short error class, never the full database error text."""
    match = _DB_ERROR_RE.search(body or "")
    return match.group(0).lower() if match else ""


def _entropy_bits(value: str) -> float:
    """Shannon entropy estimate of an observed synthetic token (informational)."""
    if not value:
        return 0.0
    counts = Counter(value)
    n = float(len(value))
    return -sum((count / n) * math.log2(count / n) for count in counts.values())


def _valid_callback_base(value: str) -> bool:
    """Only plain HTTP(S) operator callback URLs are acceptable."""
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        parts = urlsplit(value.strip())
        host = parts.hostname
    except ValueError:
        return False
    if parts.scheme.lower() not in {"http", "https"} or not host:
        return False
    if parts.username or parts.password or parts.query or parts.fragment:
        return False
    return True


def _median_elapsed(samples: list[Response]) -> float:
    return statistics.median(s.elapsed for s in samples)


# --- the DOM-context oracle ------------------------------------------------


class _DOMScan(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.script_texts: list[str] = []
        self.event_handlers: list[tuple[str, str, str]] = []
        self._in_script = False
        self._buffer: list[str] = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name.lower().startswith("on") and value:
                self.event_handlers.append((tag, name.lower(), value))
        if tag.lower() == "script":
            self._in_script = True
            self._buffer = []

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_data(self, data):
        if self._in_script:
            self._buffer.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self._in_script:
            self.script_texts.append("".join(self._buffer))
            self._in_script = False


def _js_code_mask(text: str) -> list[bool]:
    """Mark indices of ``text`` that are JavaScript *code* — not inside a string
    literal or a comment.

    Deterministic and conservative: single-, double- and back-tick strings all honour
    backslash escaping, ``//`` and ``/* */`` comments are tracked, and when in doubt a
    position stays *inside* a string. It can therefore only miss an execution, never
    invent one. This is a lexer, not a JavaScript runtime.
    """
    mask = [False] * len(text)
    i, n, state = 0, len(text), "code"
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            mask[i] = True
            if c == "/" and nxt == "/":
                state = "line"; i += 2; continue
            if c == "/" and nxt == "*":
                state = "block"; i += 2; continue
            if c == "'":
                state = "sq"
            elif c == '"':
                state = "dq"
            elif c == "`":
                state = "tpl"
            i += 1; continue
        if state in ("sq", "dq", "tpl"):
            if c == "\\":                       # escape: next char is literal, never a closer
                i += 2; continue
            if (state == "sq" and c == "'") or (state == "dq" and c == '"') \
                    or (state == "tpl" and c == "`"):
                state = "code"
            i += 1; continue
        if state == "line":
            if c == "\n":
                state = "code"
            i += 1; continue
        # block comment
        if c == "*" and nxt == "/":
            state = "code"; i += 2; continue
        i += 1
    return mask


def _js_breakout(script_text: str, token: str) -> bool:
    """True only when ``alert("<token>")`` lands in executable code position.

    The payload's leading ``"`` has to actually close the surrounding double-quoted
    string for the call to reach code context; a reflection that stays inside a
    single-quoted, escaped double-quoted, or template-literal string leaves the call
    in string context, where the mask is False.
    """
    signature = f'alert("{token}")'
    mask = _js_code_mask(script_text)
    idx = script_text.find(signature)
    while idx != -1:
        if mask[idx]:
            return True
        idx = script_text.find(signature, idx + 1)
    return False


def _analyze_dom(body: str, token: str, vector: str) -> tuple[str | None, bool]:
    """Return ``(what_executed_or_None, parse_ok)``.

    ``parse_ok`` is False only when the body cannot be parsed at all, so the caller
    can return INCONCLUSIVE instead of guessing at execution.
    """
    scan = _DOMScan()
    try:
        scan.feed((body or "")[:_MAX_BODY])
        scan.close()
    except Exception:
        return None, False

    expected = f'alert("{token}")'
    if vector == "html":
        for text in scan.script_texts:
            if text.strip().startswith(expected):
                return "an injected <script> element that parses as executable code", True
        for tag, attr, value in scan.event_handlers:
            if value.strip().startswith(expected):
                return f"an injected {tag} {attr} event handler", True
        return None, True

    if vector == "js":
        for text in scan.script_texts:
            if _js_breakout(text, token):
                return "an unescaped JavaScript break-out into executable code", True
        return None, True

    if vector in ("attr_double", "attr_single"):
        expected_attr = {expected, f"alert('{token}')"}
        for tag, attr, value in scan.event_handlers:
            if value.strip().startswith(tuple(expected_attr)):
                return f"an injected {tag} {attr} event handler", True
        return None, True

    return None, True


def dom_execution(body: str, token: str, vector: str) -> str | None:
    """Return what executed, or ``None`` when the injection is inert/encoded.

    ``vector`` is ``"html"`` (``"><script>...``) or ``"js"`` (``";alert(...)//``).
    This mirrors browser parsing with the stdlib tokenizer plus a conservative JS
    string/comment lexer: a ``<script>`` string reflected *inside* an existing script
    does not become an element, and a payload that stays inside a single-, escaped
    double-, or back-tick-quoted JS string never counts as a break-out. It is
    deliberately not a JavaScript runtime; anything it cannot place in executable code
    position is treated as *not executed*, and an unparseable body is reported as such
    through :func:`_analyze_dom`.
    """
    return _analyze_dom(body, token, vector)[0]


# --- the engine -------------------------------------------------------------


class WebSessionEngine(TestEngine):
    """Web application and session-security testing through the shared layers."""

    name = "web-session"
    categories = (
        VulnCategory.XSS,
        VulnCategory.SQLI,
        VulnCategory.SSRF,
        VulnCategory.SESSION_FIXATION,
        VulnCategory.SESSION_LIFECYCLE,
        VulnCategory.SESSION_HIJACK,
        VulnCategory.CORS,
        VulnCategory.CLICKJACKING,
        VulnCategory.COOKIE_CONFIGURATION,
        VulnCategory.SECURITY_HEADERS,
    )

    def __init__(
        self,
        stored_xss_sinks: list[StoredXSSSink] | None = None,
        session_probes: list[SessionProbe] | None = None,
        *,
        ssrf_probes: list[SSRFProbe] | None = None,
        cors_probes: list[CORSProbe] | None = None,
        clickjacking_probes: list[ClickjackingProbe] | None = None,
        sqli_probes: list[SQLiProbe] | None = None,
        session_hijack_probes: list[SessionHijackProbe] | None = None,
        oob_server: OOBServer | None = None,
        browser: BrowserOracle | None = None,
    ) -> None:
        self.stored_xss_sinks = list(stored_xss_sinks or [])
        self.session_probes = list(session_probes or [])
        self.ssrf_probes = list(ssrf_probes or [])
        self.cors_probes = list(cors_probes or [])
        self.clickjacking_probes = list(clickjacking_probes or [])
        self.sqli_probes = list(sqli_probes or [])
        self.session_hijack_probes = list(session_hijack_probes or [])
        self.oob_server = oob_server
        self.browser = browser
        self._browser_checked = browser is not None

    def _browser_for(self, http: HttpClient) -> BrowserOracle | None:
        """Return the configured browser, or auto-detect an optional one once.

        Detection failure is deliberately silent: the deterministic DOM oracle
        remains authoritative and the absence of Playwright is not a test error.
        """
        if self._browser_checked:
            return self.browser
        self._browser_checked = True
        allowlist = getattr(http, "allowlist", None)
        if allowlist is None or not BrowserOracle.available():
            return None
        try:
            self.browser = BrowserOracle(allowlist)
        except Exception:
            self.browser = None
        return self.browser

    # -- discovery ---------------------------------------------------------

    def discover(self, ctx) -> list[Hypothesis]:
        base = getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
        asset = getattr(ctx, "asset_id", "")

        # Explicit operator intent (config checks + configured stored-XSS sinks and
        # session probes) is scheduled first and never truncated, so a parameter-rich
        # page cannot silently consume the slots an operator asked for.
        configured: list[Hypothesis] = []
        if base:
            configured.append(self._hypothesis(
                asset, VulnCategory.SECURITY_HEADERS, base, "",
                {"check": "security_headers"}, "Analyse security response headers"))
            configured.append(self._hypothesis(
                asset, VulnCategory.COOKIE_CONFIGURATION, base, "",
                {"check": "cookies"}, "Analyse session cookie attributes"))
            configured.append(self._hypothesis(
                asset, VulnCategory.SECURITY_HEADERS, base, "",
                {"check": "http_methods"}, "Analyse advertised HTTP methods"))
        for sink in self.stored_xss_sinks:
            configured.append(self._hypothesis(
                asset, VulnCategory.XSS, sink.read_url, sink.field,
                {"check": "stored_xss", "sink": sink},
                "Stored XSS at an operator-approved writable location"))
        for probe in self.session_probes:
            configured.append(self._hypothesis(
                asset, VulnCategory.SESSION_FIXATION, probe.protected_url, "",
                {"check": "session_fixation", "probe": probe},
                "Does the application accept an attacker-chosen session id?"))
            if probe.logout_url:
                configured.append(self._hypothesis(
                    asset, VulnCategory.SESSION_LIFECYCLE, probe.protected_url, "",
                    {"check": "session_lifecycle", "probe": probe},
                    "Does logout invalidate the server-side session?"))
        for probe in self.ssrf_probes:
            configured.append(self._hypothesis(
                asset, VulnCategory.SSRF, probe.url, probe.param,
                {"check": "ssrf", "probe": probe},
                "SSRF: does the server call the controlled OOB callback?"))
        for probe in self.cors_probes:
            configured.append(self._hypothesis(
                asset, VulnCategory.CORS, probe.url, "",
                {"check": "cors", "probe": probe},
                "CORS/SOP: is an untrusted Origin allowed to read the response?"))
        for probe in self.clickjacking_probes:
            configured.append(self._hypothesis(
                asset, VulnCategory.CLICKJACKING, probe.url, "",
                {"check": "clickjacking", "probe": probe},
                "Clickjacking: does the response permit framing?"))
        for probe in self.sqli_probes:
            configured.append(self._hypothesis(
                asset, VulnCategory.SQLI, probe.url, probe.param,
                {"check": "sqli_advanced", "probe": probe},
                "SQL injection: controlled error/time differential"))
        for probe in self.session_hijack_probes:
            configured.append(self._hypothesis(
                asset, VulnCategory.SESSION_HIJACK, probe.protected_url, "",
                {"check": "session_hijack", "probe": probe},
                "Session hijacking: does an old synthetic session survive login?"))

        generated: list[Hypothesis] = []
        seen: set[tuple[str, str]] = set()
        endpoints = getattr(ctx, "endpoints_with_params", lambda: [])()
        for endpoint in endpoints[:_MAX_ENDPOINTS]:
            key = (endpoint.method.upper(), endpoint.url)
            if key in seen:
                continue
            seen.add(key)
            form = getattr(endpoint, "form", None)
            form_source = getattr(form, "source_url", "") if form is not None else ""
            form_state = set(getattr(form, "hidden", {}) or {}) if form is not None else set()
            for param in endpoint.params[:_MAX_PARAMS]:
                if param.lower() in _FORM_STATE_FIELD_NAMES or param in form_state:
                    continue
                generated.append(self._hypothesis(
                    asset, VulnCategory.XSS, endpoint.url, param,
                    {"check": "reflected_xss", "method": endpoint.method.upper(),
                     "param": param, "form": form, "form_source": form_source},
                    "Reflected XSS: does the response create executable markup?"))
                # The default SQLi hypothesis runs the unchanged boolean oracle first,
                # then the error- and time-based oracles on both GET and POST inputs.
                generated.append(self._hypothesis(
                    asset, VulnCategory.SQLI, endpoint.url, param,
                    {"check": "sqli", "method": endpoint.method.upper(), "param": param,
                     "form": form, "form_source": form_source},
                    "SQL injection: controlled boolean, error and timing differentials"))

        # Configured probes keep their slots; generated endpoint hypotheses fill the
        # remainder of the global budget. Report any generated drop rather than letting
        # it look like the configured probes were the ones scheduled out.
        slots = max(0, _MAX_HYPOTHESES - len(configured))
        self.last_discovery_note = ""
        if len(generated) > slots:
            self.last_discovery_note = (
                f"kept all {len(configured)} configured probe(s); dropped "
                f"{len(generated) - slots} generated endpoint hypothesis(es) to stay "
                f"within _MAX_HYPOTHESES={_MAX_HYPOTHESES}")
        return configured + generated[:slots]

    def _hypothesis(self, asset: str, category: VulnCategory, endpoint: str,
                    param: str, data: dict, rationale: str) -> Hypothesis:
        return Hypothesis(category=category, target=asset, endpoint=endpoint,
                          rationale=rationale, param=param, data=data)

    # -- dispatch ----------------------------------------------------------

    def test(self, hypothesis: Hypothesis, session, http: HttpClient, budget) -> TestResult:
        started = getattr(budget, "used", 0)
        check = hypothesis.data.get("check")
        handler = {
            "security_headers": self._security_headers,
            "cookies": self._cookies,
            "http_methods": self._http_methods,
            "reflected_xss": self._reflected_xss,
            "stored_xss": self._stored_xss,
            "sqli": self._sqli,
            "sqli_advanced": self._sqli_advanced,
            "ssrf": self._ssrf,
            "cors": self._cors,
            "clickjacking": self._clickjacking,
            "session_fixation": self._session_fixation,
            "session_lifecycle": self._session_lifecycle,
            "session_hijack": self._session_hijacking,
        }.get(check)
        # Redact the active probe's configured credential field names too, so a custom
        # pass_field (e.g. "pin") in a failing GET-login URL is never exposed.
        probe = hypothesis.data.get("probe")
        secret_keys = (
            (getattr(probe, "pass_field", ""), getattr(probe, "session_cookie", ""))
            if probe is not None else ()
        )
        try:
            if handler is None:
                result = self._inconclusive(hypothesis, f"unknown check {check!r}")
            else:
                result = handler(hypothesis, http, session)
        except BudgetExceeded as exc:
            result = self._inconclusive(hypothesis, _sanitize_diagnostic(
                f"request budget exhausted: {exc}", secret_keys))
        except (PandemoniumRedError, HttpPolicyError, OSError, http_client.HTTPException) as exc:
            result = self._inconclusive(hypothesis, _sanitize_diagnostic(
                f"request failed safely: {type(exc).__name__}: {exc}", secret_keys))
        used = getattr(budget, "used", 0) - started
        result.requests_used = max(0, used)
        result.t_end = _now()
        result.engine = self.name
        return result

    # -- result builders ---------------------------------------------------

    def _result(self, h: Hypothesis, status: TestStatus, *,
                title: str = "", observations: dict | None = None,
                cwe: str | None = None, mitre: str | None = None,
                auth: str = "anonymous") -> TestResult:
        vector = score_for_category(h.category)[0] if status == TestStatus.VERIFIED else None
        return TestResult(
            test_id=new_test_id(), category=h.category, target=h.target,
            endpoint=h.endpoint, status=status,
            auth_context=auth, title=title or h.rationale,
            observations=dict(observations or {}), cwe_id=cwe, mitre_technique=mitre,
            cvss_vector=vector, engine=self.name, t_start=_now(),
        )

    def _inconclusive(self, h: Hypothesis, reason: str,
                      observations: dict | None = None) -> TestResult:
        details = {"check": h.data.get("check", ""), "param": h.param,
                   "reason": reason}
        if observations:
            details.update(observations)
        result = self._result(h, TestStatus.INCONCLUSIVE, observations=details)
        result.add_evidence("response", "test could not complete", reason,
                            independently_validated=False)
        return result

    @staticmethod
    def _http_metadata(result: TestResult, resp: Response, note: str) -> None:
        """Request/response metadata evidence (never an oracle, secrets redacted)."""
        result.add_evidence(
            "response", note,
            f"status={resp.status} bytes={len(resp.body or '')} url={resp.url}",
            independently_validated=False,
        )

    # -- A. web application checks ----------------------------------------

    def _reflected_xss(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        method = h.data.get("method", "GET")
        param = h.data.get("param", h.param)
        token = _new_token()
        auth = session.anonymous().name if session is not None else "anonymous"

        vectors = (
            ("html", _html_payload(token)),
            ("js", _js_payload(token)),
            ("attr_double", _attribute_payload(token, '"')),
            ("attr_single", _attribute_payload(token, "'")),
        )
        for vector, payload in vectors:
            resp = self._send_for(h, http, session, h.endpoint, method, param, payload)
            contexts = ResponseParser.reflected_contexts(resp.body, token)
            executed, parsed = _analyze_dom(resp.body, token, vector) if contexts else (None, True)
            if contexts and not parsed:
                return self._inconclusive(
                    h, f"{vector} response body could not be parsed for DOM analysis")
            observations = {
                "check": "reflected_xss", "method": method, "param": param,
                "vector": vector, "status": resp.status,
                "reflected": bool(contexts), "reflection_contexts": contexts,
                "executed": executed or "",
            }
            if executed:
                browser_detail = ""
                browser = self._browser_for(http)
                if browser is not None and method.upper() == "GET":
                    try:
                        browser_params = self._form_extra_fields(h, http, session)
                        browser_params[param] = payload
                        observation: BrowserObservation = browser.verify_xss(
                            _with_params(h.endpoint, browser_params), token)
                        observations["browser_oracle"] = observation.detail
                        if not observation.executed:
                            # A real browser is stricter than the stdlib parser;
                            # never promote a non-executing response.
                            continue
                        browser_detail = "; real browser: " + observation.detail
                    except (BrowserUnavailable, ValueError, OSError) as exc:
                        observations["browser_oracle"] = f"unavailable: {exc}"
                result = self._result(
                    h, TestStatus.VERIFIED,
                    title=f"Reflected XSS in parameter {param!r}",
                    observations=observations, cwe="CWE-79", mitre="T1059.007", auth=auth)
                result.add_evidence(
                    "dom", f"payload executed as {executed}",
                    f"method={method} param={param} vector={vector} "
                    f"contexts={','.join(contexts)} status={resp.status}{browser_detail}",
                    oracle="dom", independently_validated=True)
                self._http_metadata(result, resp, "injected request")
                return result

        # Nothing executed. Distinguish inert reflection from no reflection.
        resp = self._send_for(h, http, session, h.endpoint, method, param, token)
        contexts = ResponseParser.reflected_contexts(resp.body, token)
        observations = {
            "check": "reflected_xss", "method": method, "param": param,
            "status": resp.status, "reflected": bool(contexts),
            "reflection_contexts": contexts, "executed": "",
        }
        result = self._result(h, TestStatus.REJECTED, title=f"No reflected XSS in {param!r}",
                              observations=observations, cwe="CWE-79", auth=auth)
        detail = "input reflected but HTML-encoded / inert" if contexts else "input not reflected"
        result.add_evidence("response", "negative result", detail, independently_validated=False)
        return result

    def _stored_xss(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        sink: StoredXSSSink = h.data["sink"]
        token = _new_token()
        payload = _html_payload(token)
        auth = session.anonymous().name if session is not None else "anonymous"

        data = urlencode({sink.field: payload})
        if sink.method.upper() == "POST":
            write = http.post(sink.write_url, data=data,
                              headers={"Content-Type": "application/x-www-form-urlencoded"})
        else:
            write = http.get(_with_param(sink.write_url, sink.field, payload))
        if write.status >= 400:
            return self._inconclusive(h, f"writable location returned status {write.status}")

        read = http.get(sink.read_url)
        contexts = ResponseParser.reflected_contexts(read.body, token)
        executed, parsed = _analyze_dom(read.body, token, "html") if contexts else (None, True)
        if contexts and not parsed:
            return self._inconclusive(h, "stored-content response could not be parsed for DOM analysis")
        observations = {
            "check": "stored_xss", "write_url": sink.write_url, "read_url": sink.read_url,
            "field": sink.field, "write_status": write.status, "read_status": read.status,
            "reflected": bool(contexts), "reflection_contexts": contexts,
            "executed": executed or "",
        }
        if executed:
            result = self._result(
                h, TestStatus.VERIFIED,
                title="Stored XSS at an approved writable location",
                observations=observations, cwe="CWE-79", mitre="T1059.007", auth=auth)
            result.add_evidence(
                "dom", f"stored payload executed as {executed}",
                f"field={sink.field} write_status={write.status} read_status={read.status} "
                f"contexts={','.join(contexts)}",
                oracle="dom", independently_validated=True)
            self._http_metadata(result, read, "read-back request")
            return result

        result = self._result(h, TestStatus.REJECTED, title="No stored XSS at the approved sink",
                              observations=observations, cwe="CWE-79", auth=auth)
        detail = "content stored but HTML-encoded / inert" if contexts else "content not rendered raw"
        result.add_evidence("response", "negative result", detail, independently_validated=False)
        return result

    def _sqli(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        """Default SQLi check: unchanged boolean oracle plus bounded error/time oracles."""
        boolean_result = self._sqli_boolean(h, http, session)
        if boolean_result.status in (TestStatus.VERIFIED, TestStatus.INCONCLUSIVE):
            return boolean_result

        error_result, error_obs = self._sqli_error_default(h, http, session)
        if error_result is not None:
            return error_result
        time_result, time_obs = self._sqli_time_default(h, http, session)
        if time_result is not None:
            return time_result

        boolean_result.observations["error_based"] = error_obs.get(
            "error_based", error_obs)
        boolean_result.observations["time_based"] = time_obs.get(
            "time_based", time_obs)
        boolean_result.observations["default_modes"] = ["boolean", "error", "time"]
        return boolean_result

    def _sqli_boolean(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        param = h.data.get("param", h.param)
        method = h.data.get("method", "GET")
        base = _original_param(h.endpoint, param) or "1"
        auth = session.anonymous().name if session is not None else "anonymous"

        baseline = self._send_for(h, http, session, h.endpoint, method, param, base)
        base_n = _normalize(baseline.body)

        for label, true_payload, false_payload in _sqli_vectors(base):
            true_resp = self._send_for(h, http, session, h.endpoint, method, param, true_payload)
            false_resp = self._send_for(h, http, session, h.endpoint, method, param, false_payload)
            true_n = _strip(true_resp.body, true_payload)
            false_n = _strip(false_resp.body, false_payload)
            true_sim = _ratio(true_n, base_n)
            false_sim = _ratio(false_n, true_n)
            true_cov = _coverage(base_n, true_n)
            false_cov = _coverage(true_n, false_n)
            delta = len(true_n) - len(false_n)
            suppressed = false_cov <= _COVERAGE_SUPPRESSED and len(false_n) < len(true_n)
            errored = bool(_DB_ERROR_RE.search(false_resp.body or ""))
            observations = {
                "check": "sqli", "param": param, "method": method, "vector": label,
                "baseline_status": baseline.status, "true_status": true_resp.status,
                "false_status": false_resp.status,
                "true_coverage": round(true_cov, 3), "false_coverage": round(false_cov, 3),
                "true_similarity": round(true_sim, 3), "false_similarity": round(false_sim, 3),
                "body_delta": delta, "false_payload_suppressed": suppressed,
                "db_error_on_false": errored,
            }
            if (true_cov >= _COVERAGE_BASELINE and suppressed and delta >= _MIN_BODY_DELTA
                    and true_resp.status == baseline.status):
                result = self._result(
                    h, TestStatus.VERIFIED,
                    title=f"Boolean SQL injection in parameter {param!r}",
                    observations=observations, cwe="CWE-89", mitre="T1190", auth=auth)
                result.add_evidence(
                    "diff", "TRUE payload matched the baseline, FALSE payload was suppressed",
                    f"vector={label} baseline_status={baseline.status} true_status={true_resp.status} "
                    f"false_status={false_resp.status} true_coverage={true_cov:.3f} "
                    f"false_coverage={false_cov:.3f} body_delta={delta}",
                    oracle="diff", independently_validated=True)
                self._http_metadata(result, false_resp, "FALSE-condition request")
                return result

        result = self._result(
            h, TestStatus.REJECTED, title=f"No SQL injection differential in {param!r}",
            observations={"check": "sqli", "param": param, "method": method,
                          "result": "no reproducible boolean differential"},
            cwe="CWE-89", auth=auth)
        result.add_evidence(
            "response", "negative result",
            "no controlled TRUE/FALSE differential; an error string alone is not proof",
            independently_validated=False)
        return result

    def _sqli_error_default(
        self, h: Hypothesis, http: HttpClient, session,
    ) -> tuple[TestResult | None, dict]:
        """Default error oracle: a syntax error must survive a balanced control.

        A database error string on its own is only a symptom and may be reflected
        text.  Verification requires the syntax-breaking payload to produce a
        recognized error signature on *both* trials while the matched balanced
        payload and the baseline remain clean.
        """
        param = h.data.get("param", h.param)
        method = h.data.get("method", "GET")
        base = _original_param(h.endpoint, param) or "1"
        auth = session.anonymous().name if session is not None else "anonymous"
        error_payload = f"{base}'"
        control_payload = f"{base}''"

        baseline = self._send_for(h, http, session, h.endpoint, method, param, base)
        control_resp = self._send_for(
            h, http, session, h.endpoint, method, param, control_payload)
        probe_a = self._send_for(
            h, http, session, h.endpoint, method, param, error_payload)
        probe_b = self._send_for(
            h, http, session, h.endpoint, method, param, error_payload)
        baseline_error = _db_error_class(baseline.body)
        control_error = _db_error_class(control_resp.body)
        probe_errors = [_db_error_class(probe_a.body), _db_error_class(probe_b.body)]
        observations = {
            "check": "sqli", "param": param, "method": method,
            "detected_mode": "error",
            "error_based": {
                "baseline_error": bool(baseline_error),
                "control_error": bool(control_error),
                "control_payload_balanced": control_payload == f"{base}''",
                "probe_error_repeated": all(probe_errors),
                "error_class": probe_errors[0] if all(probe_errors) else "",
            },
        }
        verified = (
            not baseline_error
            and not control_error
            and all(probe_errors)
            and baseline.status < 400
            and control_resp.status < 400
            and probe_a.status >= 400
            and probe_b.status >= 400
        )
        if not verified:
            observations["verified"] = False
            return None, observations
        result = self._result(
            h, TestStatus.VERIFIED,
            title=f"Error-based SQL injection in parameter {param!r}",
            observations=observations, cwe="CWE-89", mitre="T1190", auth=auth)
        result.add_evidence(
            "db_oracle", "syntax-breaking payload vs matched balanced control",
            f"baseline_status={baseline.status} control_status={control_resp.status} "
            f"probe_status={probe_a.status} error_class={probe_errors[0]} "
            "probe_error_repeated=true control_error=false",
            oracle="db_oracle", independently_validated=True)
        self._http_metadata(result, probe_a, "error-based probe request")
        return result, observations

    def _sqli_time_default(
        self, h: Hypothesis, http: HttpClient, session,
    ) -> tuple[TestResult | None, dict]:
        """Default blind-timing oracle with two different induced sleeps.

        Baseline latency is measured first.  The two short trials use different
        expected delays, and both the absolute deltas and their spread must track
        the injected values; a single noisy request or a fixed server delay cannot
        satisfy both.  The number of requests is capped by construction.
        """
        param = h.data.get("param", h.param)
        method = h.data.get("method", "GET")
        base = _original_param(h.endpoint, param) or "1"
        auth = session.anonymous().name if session is not None else "anonymous"

        baseline_samples = [
            self._send_for(h, http, session, h.endpoint, method, param, base)
            for _ in range(_SQLI_TIME_BASELINE_SAMPLES)
        ]
        baseline_median = _median_elapsed(baseline_samples)
        trials = []
        for expected, suffix in _SQLI_TIME_TRIALS:
            payload = f"{base}{suffix}"
            resp = self._send_for(h, http, session, h.endpoint, method, param, payload)
            trials.append({
                "expected_s": expected,
                "elapsed_s": round(resp.elapsed, 4),
                "delta_s": round(resp.elapsed - baseline_median, 4),
                "status": resp.status,
            })
        short_delta = trials[0]["delta_s"]
        long_delta = trials[1]["delta_s"]
        spread = long_delta - short_delta
        short_threshold = max(_SQLI_TIME_TOLERANCE,
                              _SQLI_TIME_TRIALS[0][0] * 0.5)
        long_threshold = max(_SQLI_TIME_TOLERANCE,
                             _SQLI_TIME_TRIALS[1][0] * 0.5)
        verified = (
            short_delta >= short_threshold
            and long_delta >= long_threshold
            and spread >= _SQLI_TIME_MIN_SPREAD
            and all(trial["status"] < 500 for trial in trials)
        )
        observations = {
            "check": "sqli", "param": param, "method": method,
            "detected_mode": "time",
            "time_based": {
                "baseline_median_s": round(baseline_median, 4),
                "trials": trials,
                "short_threshold_s": round(short_threshold, 4),
                "long_threshold_s": round(long_threshold, 4),
                "spread_s": round(spread, 4),
                "required_spread_s": _SQLI_TIME_MIN_SPREAD,
                "tracked": bool(verified),
            },
        }
        if not verified:
            observations["verified"] = False
            return None, observations
        result = self._result(
            h, TestStatus.VERIFIED,
            title=f"Time-based SQL injection in parameter {param!r}",
            observations=observations, cwe="CWE-89", mitre="T1190", auth=auth)
        result.add_evidence(
            "db_oracle", "two induced delays track the injected sleep values",
            f"baseline_median_s={baseline_median:.4f} "
            f"short_delta_s={short_delta:.4f} long_delta_s={long_delta:.4f} "
            f"spread_s={spread:.4f} (required {_SQLI_TIME_MIN_SPREAD:.2f})",
            oracle="db_oracle", independently_validated=True)
        self._http_metadata(result, resp, "time-based probe request")
        return result, observations

    def _sqli_advanced(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        """Opt-in error/time SQLi checks with controlled, bounded differentials."""
        probe: SQLiProbe = h.data["probe"]
        auth = session.anonymous().name if session is not None else "anonymous"
        base = probe.baseline_value or _original_param(probe.url, probe.param) or "1"
        control = probe.control_value or base
        modes = tuple(dict.fromkeys(str(mode).lower() for mode in probe.modes))
        try:
            samples = max(2, min(int(probe.samples), 5))
        except (TypeError, ValueError):
            return self._inconclusive(h, "configured SQLi sample count is not numeric")
        observations = {
            "check": "sqli_advanced", "param": probe.param, "method": probe.method,
            "modes": list(modes), "baseline_value": base,
            "control_value": control,
        }

        if "error" in modes:
            baseline = self._send_for(
                h, http, session, probe.url, probe.method, probe.param, base)
            control_resp = self._send_for(
                h, http, session, probe.url, probe.method, probe.param, control)
            probe_a = self._send_for(
                h, http, session, probe.url, probe.method, probe.param, probe.error_payload)
            probe_b = self._send_for(
                h, http, session, probe.url, probe.method, probe.param, probe.error_payload)
            baseline_error = _db_error_class(baseline.body)
            control_error = _db_error_class(control_resp.body)
            probe_errors = [_db_error_class(probe_a.body), _db_error_class(probe_b.body)]
            observations["error_based"] = {
                "baseline_error": bool(baseline_error),
                "control_error": bool(control_error),
                "probe_error_repeated": all(probe_errors),
                "error_class": probe_errors[0] if all(probe_errors) else "",
            }
            if (not baseline_error and not control_error and all(probe_errors)
                    and baseline.status < 400 and control_resp.status < 400):
                result = self._result(
                    h, TestStatus.VERIFIED,
                    title=f"Error-based SQL injection in parameter {probe.param!r}",
                    observations=observations, cwe="CWE-89", mitre="T1190", auth=auth)
                result.add_evidence(
                    "db_oracle", "controlled baseline/control/probe database-error differential",
                    f"baseline_status={baseline.status} control_status={control_resp.status} "
                    f"probe_status={probe_a.status} error_class={probe_errors[0]} "
                    "probe_error_repeated=true",
                    oracle="db_oracle", independently_validated=True)
                self._http_metadata(result, probe_a, "probe request")
                return result

        if "time" in modes:
            try:
                configured_delay = float(probe.delay_seconds)
            except (TypeError, ValueError):
                return self._inconclusive(h, "configured SQLi delay is not numeric")
            if not (0.1 <= configured_delay <= 3.0):
                return self._inconclusive(h, "configured SQLi delay is outside the safe range")
            baseline_samples = [
                self._send_for(h, http, session, probe.url, probe.method, probe.param, base)
                for _ in range(samples)
            ]
            probe_samples = [
                self._send_for(h, http, session, probe.url, probe.method,
                               probe.param, probe.time_payload)
                for _ in range(samples)
            ]
            baseline_median = _median_elapsed(baseline_samples)
            probe_median = _median_elapsed(probe_samples)
            threshold = max(0.2, configured_delay * 0.5)
            slow = sum(1 for sample in probe_samples
                       if sample.elapsed - baseline_median >= threshold)
            repeatable = (probe_median - baseline_median >= threshold
                          and slow >= max(2, samples - 1))
            observations["time_based"] = {
                "baseline_median_s": round(baseline_median, 4),
                "probe_median_s": round(probe_median, 4),
                "threshold_s": round(threshold, 4),
                "slow_samples": slow,
                "samples": samples,
                "repeatable": repeatable,
            }
            if repeatable:
                result = self._result(
                    h, TestStatus.VERIFIED,
                    title=f"Time-based SQL injection in parameter {probe.param!r}",
                    observations=observations, cwe="CWE-89", mitre="T1190", auth=auth)
                result.add_evidence(
                    "db_oracle", "repeatable median timing differential above the documented threshold",
                    f"baseline_median_s={baseline_median:.4f} probe_median_s={probe_median:.4f} "
                    f"threshold_s={threshold:.4f} slow_samples={slow}/{samples}",
                    oracle="db_oracle", independently_validated=True)
                self._http_metadata(result, probe_samples[-1], "time-based probe request")
                return result
            # A noisy timing signal is not a safe negative; leave it inconclusive.
            if any(sample.elapsed - baseline_median >= threshold / 2
                   for sample in probe_samples):
                return self._inconclusive(
                    h, "timing signal was present but not repeatable enough to verify")

        result = self._result(
            h, TestStatus.REJECTED,
            title=f"No advanced SQL injection differential in {probe.param!r}",
            observations={**observations, "result": "no repeatable error/time differential"},
            cwe="CWE-89", auth=auth)
        result.add_evidence(
            "response", "negative result",
            "no controlled error differential and no repeatable timing differential",
            independently_validated=False)
        return result

    def _ssrf(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        probe: SSRFProbe = h.data["probe"]
        auth = session.anonymous().name if session is not None else "anonymous"
        callback_base = probe.callback_base or (
            self.oob_server.base_url if self.oob_server is not None else "")
        if self.oob_server is None:
            return self._inconclusive(h, "OOB listener is not configured")
        if not _valid_callback_base(callback_base):
            return self._inconclusive(h, "OOB callback base must be a plain http(s) URL")
        if getattr(self.oob_server, "port", 0) <= 0:
            return self._inconclusive(h, "OOB listener is not running")
        try:
            poll_timeout = float(probe.poll_timeout)
            poll_interval = float(probe.poll_interval)
        except (TypeError, ValueError):
            return self._inconclusive(h, "OOB polling configuration is not numeric")
        token = _new_token()
        callback_url = callback_base.rstrip("/") + "/" + token
        send_error = ""
        try:
            resp = self._send_param(http, probe.url, probe.method, probe.param, callback_url)
        except (PandemoniumRedError, HttpPolicyError, OSError,
                http_client.HTTPException) as exc:
            resp = None
            send_error = _sanitize_diagnostic(f"{type(exc).__name__}: {exc}")
        deadline = time.monotonic() + max(0.1, min(poll_timeout, 5.0))
        interval = max(0.01, min(poll_interval, 0.5))
        hits: list[Interaction] = []
        try:
            while time.monotonic() < deadline:
                hits = self.oob_server.received(token)
                if hits:
                    break
                time.sleep(min(interval, max(0.0, deadline - time.monotonic())))
        except Exception as exc:  # listener failure must not crash the engine
            return self._inconclusive(
                h, _sanitize_diagnostic(f"OOB listener failed: {type(exc).__name__}: {exc}"))
        reflected = bool(resp is not None and callback_url in (resp.body or ""))
        observations = {
            "check": "ssrf", "param": probe.param, "method": probe.method,
            "callback_url": redact(callback_url), "callback_count": len(hits),
            "reflected_without_callback": reflected,
            "send_error": send_error,
        }
        if hits:
            result = self._result(
                h, TestStatus.VERIFIED,
                title=f"SSRF: controlled OOB callback for parameter {probe.param!r}",
                observations=observations, cwe="CWE-918", mitre="T1190", auth=auth)
            result.add_evidence(
                "oob", "target contacted the exact per-probe OOB callback token",
                f"token={redact(token)} callbacks={len(hits)} "
                f"methods={','.join(sorted({hit.method for hit in hits}))}",
                oracle="oob", independently_validated=True)
            if resp is not None:
                self._http_metadata(result, resp, "probe request")
            return result
        reason = ("callback URL was reflected but the OOB listener was never called"
                  if reflected else "no OOB callback observed")
        if send_error:
            reason += f"; request error: {send_error}"
        return self._inconclusive(h, reason, observations=observations)

    def _cors(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        probe: CORSProbe = h.data["probe"]
        canary = probe.canary or "PANDEMO-CORS-CANARY"
        origins = tuple(probe.origins or ("https://evil.example", "null"))
        observations: dict = {"check": "cors", "origins": {}, "preflight": {},
                              "canary_configured": bool(probe.canary)}
        unsafe_credentialed = False
        exposed = False
        reflected_origin = False
        missing_vary = False
        for origin in origins:
            try:
                resp = http.request(probe.method, probe.url, headers={"Origin": origin})
            except (PandemoniumRedError, HttpPolicyError, OSError,
                    http_client.HTTPException) as exc:
                return self._inconclusive(
                    h, _sanitize_diagnostic(f"CORS request failed: {type(exc).__name__}: {exc}"))
            acao = resp.header("Access-Control-Allow-Origin")
            acac = resp.header("Access-Control-Allow-Credentials").strip().lower() == "true"
            vary = resp.header("Vary").lower()
            wildcard = acao.strip() == "*"
            reflected = bool(acao and acao.strip() == origin)
            unsafe = wildcard or reflected
            body_exposed = canary in (resp.body or "")
            observations["origins"][origin] = {
                "status": resp.status, "allow_origin": acao,
                "allow_credentials": acac, "wildcard": wildcard,
                "reflected": reflected, "canary_in_body": body_exposed,
                "vary_origin": "origin" in vary,
            }
            reflected_origin = reflected_origin or reflected
            missing_vary = missing_vary or (unsafe and "origin" not in vary)
            if unsafe and acac:
                unsafe_credentialed = True
                exposed = exposed or body_exposed
            if probe.preflight:
                try:
                    pre = http.request("OPTIONS", probe.url, headers={
                        "Origin": origin,
                        "Access-Control-Request-Method": probe.method,
                        "Access-Control-Request-Headers": "X-Probe",
                    })
                    observations["preflight"][origin] = {
                        "status": pre.status,
                        "allow_origin": pre.header("Access-Control-Allow-Origin"),
                        "allow_methods": pre.header("Access-Control-Allow-Methods"),
                        "allow_credentials": pre.header(
                            "Access-Control-Allow-Credentials").strip().lower() == "true",
                    }
                except (PandemoniumRedError, HttpPolicyError, OSError,
                        http_client.HTTPException) as exc:
                    observations["preflight"][origin] = {
                        "error": _sanitize_diagnostic(f"{type(exc).__name__}: {exc}")}
        observations["missing_vary_origin"] = missing_vary
        observations["unsafe_credentialed"] = unsafe_credentialed
        observations["sensitive_response_exposed"] = exposed
        if unsafe_credentialed and exposed:
            result = self._result(
                h, TestStatus.VERIFIED,
                title="Unsafe CORS policy exposes a sensitive cross-origin response",
                observations=observations, cwe="CWE-942", auth="anonymous")
            result.add_evidence(
                "header", "untrusted Origin is reflected/allowed with credentials and canary readable",
                f"origins={len(origins)} reflected={reflected_origin} "
                f"unsafe_credentials=true canary_readable=true "
                f"missing_vary_origin={missing_vary}",
                oracle="header", independently_validated=True)
            return result
        if unsafe_credentialed:
            result = self._result(
                h, TestStatus.UNVERIFIED,
                title="CORS policy is unsafe but sensitive exposure was not demonstrated",
                observations=observations, cwe="CWE-942", auth="anonymous")
            result.add_evidence(
                "header", "unsafe CORS policy without a readable canary",
                "credentialed origin handling observed; no sensitive canary in the response",
                independently_validated=False)
            return result
        result = self._result(
            h, TestStatus.REJECTED,
            title="No exploitable CORS/SOP policy observed",
            observations=observations, cwe="CWE-942", auth="anonymous")
        result.add_evidence(
            "header", "no unsafe credentialed origin handling with readable canary",
            f"reflected={reflected_origin} missing_vary_origin={missing_vary}",
            independently_validated=False)
        return result

    def _clickjacking(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        probe: ClickjackingProbe = h.data["probe"]
        try:
            resp = http.get(probe.url)
        except (PandemoniumRedError, HttpPolicyError, OSError,
                http_client.HTTPException) as exc:
            return self._inconclusive(
                h, _sanitize_diagnostic(f"framing-policy request failed: {type(exc).__name__}: {exc}"))
        xfo = resp.header("X-Frame-Options").strip().lower()
        csp = resp.header("Content-Security-Policy")
        frame_ancestors = ""
        for directive in csp.split(";"):
            if directive.strip().lower().startswith("frame-ancestors"):
                frame_ancestors = directive.split(None, 1)[1].strip().lower() if " " in directive else ""
                break
        xfo_strong = xfo in {"deny", "sameorigin"}
        ancestor_tokens = frame_ancestors.split()
        broad_sources = {"*", "http:", "https:", "data:", "file:"}
        csp_strong = (
            bool(ancestor_tokens)
            and not any(token in broad_sources for token in ancestor_tokens)
            and not ("'none'" in ancestor_tokens and len(ancestor_tokens) > 1)
        )
        xfo_weak = bool(xfo) and not xfo_strong
        csp_weak = bool(frame_ancestors) and not csp_strong
        missing = not xfo and not frame_ancestors
        conflict = xfo_strong and csp_weak
        weak = missing or xfo_weak or csp_weak or conflict
        browser_result: dict = {}
        frameable: bool | None = None
        browser = self._browser_for(http) if probe.use_browser else None
        if probe.use_browser and browser is not None:
            try:
                observation = browser.frameable(probe.url)
                frameable = observation.executed
                browser_result = {"frameable": frameable, "detail": observation.detail}
            except (BrowserUnavailable, ValueError, OSError) as exc:
                browser_result = {"unavailable": str(exc)}
        observations = {
            "check": "clickjacking", "status": resp.status, "x_frame_options": xfo,
            "csp_frame_ancestors": frame_ancestors,
            "xfo_strong": xfo_strong, "csp_strong": csp_strong,
            "weak_or_conflicting": weak, "browser": browser_result,
            "redirect": resp.status in _REDIRECT_STATUSES,
            "note": "header weakness is configuration evidence; browser frameability is separate",
        }
        if resp.status in _REDIRECT_STATUSES and frameable is None:
            return self._inconclusive(h, "framing policy was not established across a redirect",
                                      observations=observations)
        if weak:
            result = self._result(
                h, TestStatus.VERIFIED,
                title="Clickjacking framing-policy weakness",
                observations=observations, cwe="CWE-1021", auth="anonymous")
            detail = ("missing X-Frame-Options and CSP frame-ancestors" if missing
                      else "malformed/contradictory frame policy")
            if frameable is not None:
                detail += f"; browser_frameable={frameable}"
            result.add_evidence(
                "header", detail,
                f"x_frame_options={xfo or 'absent'} csp_frame_ancestors="
                f"{frame_ancestors or 'absent'}",
                oracle="header", independently_validated=True)
            return result
        result = self._result(
            h, TestStatus.REJECTED, title="Framing protection is present",
            observations=observations, cwe="CWE-1021", auth="anonymous")
        result.add_evidence(
            "header", "strong framing protection observed",
            f"x_frame_options={xfo} csp_frame_ancestors={frame_ancestors}",
            independently_validated=False)
        return result

    def _security_headers(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        resp = http.get(h.endpoint)
        present = {name: resp.header(name) for name in _RECOMMENDED_HEADERS}
        csp = present.get("content-security-policy", "")
        frame_ok = (present.get("x-frame-options", "").strip().lower() not in _ABSENT_HEADER_VALUES) \
            or ("frame-ancestors" in csp.lower())
        missing = [name for name in _RECOMMENDED_HEADERS
                   if name != "x-frame-options"
                   and present.get(name, "").strip().lower() in _ABSENT_HEADER_VALUES]
        if not frame_ok:
            missing.append("x-frame-options / csp frame-ancestors")
        observations = {"check": "security_headers", "status": resp.status,
                        "present": present, "missing": missing,
                        "note": "configuration observation, not a demonstrated exploit"}
        if not missing:
            result = self._result(h, TestStatus.REJECTED, title="Recommended security headers present",
                                  observations=observations, auth="anonymous")
            result.add_evidence("header", "all recommended headers present",
                                ", ".join(sorted(present)), independently_validated=False)
            return result
        result = self._result(
            h, TestStatus.VERIFIED,
            title="Security header configuration weaknesses", observations=observations,
            auth="anonymous")
        result.add_evidence(
            "header", "recommended headers missing",
            "missing=" + ", ".join(missing) + f"; status={resp.status}",
            oracle="header", independently_validated=True)
        return result

    def _cookies(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        resp = http.get(h.endpoint)
        https = h.endpoint.lower().startswith("https://")
        found = _cookies(resp)
        weaknesses: list[dict] = []
        for name, _value, attrs in found:
            issues: list[str] = []
            if "httponly" not in attrs:
                issues.append("missing HttpOnly")
            if "samesite" not in attrs:
                issues.append("missing SameSite")
            # Secure only protects a TLS connection; its absence on plain http is
            # expected and is not reported as a weakness.
            if "secure" not in attrs and https:
                issues.append("missing Secure on an https target")
            if str(attrs.get("samesite", "")).lower() == "none" and "secure" not in attrs:
                issues.append("SameSite=None without Secure")
            if issues:
                weaknesses.append({"cookie": name, "attributes": sorted(attrs), "issues": issues})
        observations = {"check": "cookies", "status": resp.status, "cookies_observed": len(found),
                        "weaknesses": weaknesses,
                        "note": "attribute absence is a configuration weakness, "
                                "not a demonstrated session compromise"}
        if not weaknesses:
            result = self._result(h, TestStatus.REJECTED, title="Session cookie attributes acceptable",
                                  observations=observations)
            result.add_evidence("header", "no session-cookie attribute weakness observed",
                                f"cookies={len(found)}", independently_validated=False)
            return result
        result = self._result(
            h, TestStatus.VERIFIED,
            title="Cookie configuration weaknesses (not a demonstrated exploit)",
            observations=observations)
        detail = "; ".join(
            f"{item['cookie']}: {', '.join(item['issues'])}" for item in weaknesses)
        result.add_evidence("header", "session cookie attribute weaknesses", detail,
                            oracle="header", independently_validated=True)
        return result

    def _http_methods(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        resp = http.request("OPTIONS", h.endpoint)
        allowed = [m.strip().upper() for m in
                   (resp.header("Allow") or resp.header("Access-Control-Allow-Methods")).split(",")
                   if m.strip()]
        dangerous = sorted(set(allowed) & set(_DANGEROUS_METHODS))
        observations = {"check": "http_methods", "status": resp.status,
                        "allowed": allowed, "dangerous": dangerous,
                        "note": "advertised capability is an exposure observation"}
        if resp.status >= 400 or not allowed:
            result = self._result(h, TestStatus.INCONCLUSIVE,
                                  observations={**observations, "reason": "no Allow header advertised"})
            result.add_evidence("header", "method behaviour undetermined",
                                f"OPTIONS status={resp.status}", independently_validated=False)
            return result
        if dangerous:
            result = self._result(
                h, TestStatus.UNVERIFIED,
                title="Potentially dangerous HTTP methods advertised", observations=observations)
            result.add_evidence("header", "dangerous methods advertised", ", ".join(dangerous),
                                independently_validated=False)
            return result
        result = self._result(h, TestStatus.REJECTED, title="No dangerous HTTP methods advertised",
                              observations=observations)
        result.add_evidence("header", "only safe methods advertised", ", ".join(allowed),
                            independently_validated=False)
        return result

    # -- B. session security checks ---------------------------------------

    def _session_fixation(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        probe: SessionProbe = h.data["probe"]
        token = _new_token()
        fixed_id = "pandemo" + token
        cookie_name = probe.session_cookie
        cookie_header = {"Cookie": f"{cookie_name}={fixed_id}"}
        auth = probe.username or "synthetic"

        anon = [http.get(probe.protected_url) for _ in range(_BASELINE_SAMPLES)]
        # TASK C: credentials (and the attacker-chosen cookie) are sent on both the
        # POST and GET login paths; the credential-bearing URL is never stored.
        login = self._login(http, probe, cookie=f"{cookie_name}={fixed_id}")
        if login.status >= 400:
            return self._inconclusive(h, f"login endpoint returned status {login.status}")

        rotated = [name for name, value, _attrs in _cookies(login)
                   if name == cookie_name and value and value != fixed_id]
        accepted = [http.get(probe.protected_url, headers=cookie_header)
                    for _ in range(_BASELINE_SAMPLES)]
        authenticated = _authenticated(anon, accepted)
        observations = {
            "check": "session_fixation", "login_status": login.status,
            "anonymous_status": _statuses(anon), "accepted_status": _statuses(accepted),
            "attacker_id": redact(fixed_id), "authentication_accepted": authenticated,
            "rotation_observed": bool(rotated),
            "note": "impact shown by STABLE authenticated access with the attacker-chosen id",
        }
        if authenticated is None:
            return self._inconclusive(
                h, "could not establish whether the attacker-chosen id is authenticated")
        if authenticated:
            result = self._result(
                h, TestStatus.VERIFIED,
                title="Session fixation: attacker-chosen session id is authenticated",
                observations=observations, cwe="CWE-384", auth=auth)
            result.add_evidence(
                "diff", "attacker-chosen session id granted stable authenticated access after login",
                f"login_status={login.status} anonymous_status={_statuses(anon)} "
                f"accepted_status={_statuses(accepted)} attacker_id={redact(fixed_id)} "
                f"rotation_observed={bool(rotated)}",
                oracle="diff", independently_validated=True)
            self._http_metadata(result, accepted[-1], "access with attacker-chosen id")
            return result

        result = self._result(
            h, TestStatus.REJECTED, title="Session id is not fixated",
            observations={**observations, "result": "application did not adopt the attacker id"},
            cwe="CWE-384", auth=auth)
        result.add_evidence("response", "negative result",
                            f"anonymous={_statuses(anon)} accepted={_statuses(accepted)} "
                            f"rotation={bool(rotated)}",
                            independently_validated=False)
        return result

    def _session_lifecycle(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        probe: SessionProbe = h.data["probe"]
        auth = probe.username or "synthetic"

        anon = [http.get(probe.protected_url) for _ in range(_BASELINE_SAMPLES)]
        login = self._login(http, probe)   # TASK C: sends username+password on GET and POST
        cookie = _first_session_cookie(login, probe.session_cookie)
        if cookie is None or not cookie[1]:
            return self._inconclusive(h, "login did not establish a session cookie")
        name, value, _attrs = cookie
        cookie_header = {"Cookie": f"{name}={value}"}

        before = [http.get(probe.protected_url, headers=cookie_header)
                  for _ in range(_BASELINE_SAMPLES)]
        if _authenticated(anon, before) is not True:
            return self._inconclusive(h, "could not establish an authenticated baseline")

        logout = http.post(probe.logout_url, data="", headers=cookie_header)
        after = [http.get(probe.protected_url, headers=cookie_header)
                 for _ in range(_BASELINE_SAMPLES)]
        still_valid = _authenticated(anon, after)
        observations = {
            "check": "session_lifecycle", "logout_status": logout.status,
            "before_status": _statuses(before), "after_status": _statuses(after),
            "anonymous_status": _statuses(anon), "session_still_valid": still_valid,
            "cookie": name, "session_id": redact(value),
            "note": "impact shown by STABLE authenticated access after logout",
        }
        if still_valid is None:
            return self._inconclusive(h, "could not determine whether the session survived logout")
        if still_valid:
            result = self._result(
                h, TestStatus.VERIFIED,
                title="Logout does not invalidate the server-side session",
                observations=observations, cwe="CWE-613", auth=auth)
            result.add_evidence(
                "diff", "the same session id stayed authenticated after logout",
                f"before_status={_statuses(before)} logout_status={logout.status} "
                f"after_status={_statuses(after)} anonymous_status={_statuses(anon)} "
                f"cookie={name} session_id={redact(value)}",
                oracle="diff", independently_validated=True)
            self._http_metadata(result, after[-1], "post-logout access")
            return result

        result = self._result(
            h, TestStatus.REJECTED, title="Logout invalidates the session",
            observations={**observations, "result": "session was invalidated"}, cwe="CWE-613",
            auth=auth)
        result.add_evidence("response", "negative result",
                            f"before={_statuses(before)} after={_statuses(after)} "
                            f"logout={logout.status}",
                            independently_validated=False)
        return result

    def _session_hijacking(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        """Check whether an explicitly controlled pre-auth session survives login.

        This is a controlled synthetic-session reuse test. It never guesses or
        brute-forces a real user's token and never treats token appearance as proof.
        """
        probe: SessionHijackProbe = h.data["probe"]
        auth = probe.username or "synthetic"
        token = _new_token()
        anon = [http.get(probe.protected_url) for _ in range(_BASELINE_SAMPLES)]
        pre = _first_session_cookie(anon[-1], probe.session_cookie)
        cookie_name = pre[0] if pre else probe.session_cookie
        pre_value = pre[1] if pre else "pandemo" + token
        pre_header = {"Cookie": f"{cookie_name}={pre_value}"}
        login = self._login(http, probe, cookie=f"{cookie_name}={pre_value}")
        post = _first_session_cookie(login, probe.session_cookie)
        rotated = bool(post and post[1] and post[1] != pre_value)
        old_access = [http.get(probe.protected_url, headers=pre_header)
                      for _ in range(_BASELINE_SAMPLES)]
        old_valid = _authenticated(anon, old_access)
        entropy = _entropy_bits(pre_value)
        observations = {
            "check": "session_hijack", "login_status": login.status,
            "rotation_observed": rotated,
            "pre_session_id": redact(pre_value),
            "post_session_id": redact(post[1]) if post else "",
            "old_session_valid": old_valid,
            "old_status": _statuses(old_access),
            "entropy_bits": round(entropy, 2),
            "weak_token_appearance": len(pre_value) < 16 or entropy < 32.0,
            "note": "token appearance is informational only; impact requires old-session access",
        }
        if old_valid is None:
            return self._inconclusive(
                h, "could not determine whether the pre-auth session survived login",
                observations=observations)
        if old_valid:
            result = self._result(
                h, TestStatus.VERIFIED,
                title="Session hijacking: pre-authentication session survives login",
                observations=observations, cwe="CWE-384", auth=auth)
            result.add_evidence(
                "diff", "the same synthetic session id remained authenticated after login",
                f"rotation_observed={rotated} old_status={_statuses(old_access)} "
                f"entropy_bits={entropy:.2f}",
                oracle="diff", independently_validated=True)
            self._http_metadata(result, old_access[-1], "old-session access")
            return result
        result = self._result(
            h, TestStatus.REJECTED,
            title="Pre-authentication session did not survive login",
            observations={**observations, "result": "old synthetic session was invalidated"},
            cwe="CWE-384", auth=auth)
        result.add_evidence(
            "response", "negative result",
            f"rotation_observed={rotated} old_status={_statuses(old_access)}",
            independently_validated=False)
        return result

    # -- transport helpers -------------------------------------------------

    def _form_extra_fields(self, h: Hypothesis, http: HttpClient, session) -> dict[str, str]:
        """Refresh hidden form state (including anti-CSRF tokens) for one submission."""
        form = h.data.get("form")
        source = h.data.get("form_source") or getattr(form, "source_url", "")
        if form is None or session is None or not source:
            return {}
        action = h.endpoint or getattr(form, "action", "")
        return session.refresh_form_tokens(
            http, source, action, getattr(form, "method", "POST"))

    def _send_for(self, h: Hypothesis, http: HttpClient, session, url: str,
                  method: str, param: str, value: str) -> Response:
        extra = self._form_extra_fields(h, http, session)
        return self._send_param(http, url, method, param, value, extra_fields=extra)

    @staticmethod
    def _send_param(http: HttpClient, url: str, method: str, param: str, value: str,
                    extra_fields: dict | None = None) -> Response:
        fields = dict(extra_fields or {})
        fields[param] = value
        if method.upper() == "POST":
            return http.post(url, data=urlencode(fields),
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
        return http.get(_with_params(url, fields))

    @staticmethod
    def _login(http: HttpClient, probe: SessionProbe, cookie: str = "") -> Response:
        """Authenticate with the configured credentials on the configured method.

        POST sends a URL-encoded form body; GET sends the username *and* password as
        query parameters under the configured field names (TASK C — the GET path used
        to omit the password, so GET-login apps could never authenticate). For session
        fixation, ``cookie`` carries the attacker-chosen session id on the login request
        itself.

        Credential handling is enforced, not assumed safe: the login *response* (whose
        GET URL carries the credentials) is never passed to evidence or observations —
        only its status is read — and ``WebSessionEngine.test`` runs every exception
        diagnostic through :func:`_sanitize_diagnostic`, which redacts credential-bearing
        query values before they are stored. Transport controls (allowlist, IP-pinning,
        safe redirects, budget) remain the shared :class:`HttpClient`'s responsibility.
        """
        headers: dict[str, str] = {}
        if cookie:
            headers["Cookie"] = cookie
        if probe.login_method.upper() == "POST":
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            form = urlencode({probe.user_field: probe.username, probe.pass_field: probe.password})
            return http.post(probe.login_url, data=form, headers=headers)
        url = _with_params(probe.login_url,
                           {probe.user_field: probe.username, probe.pass_field: probe.password})
        return http.get(url, headers=headers or None)


# --- module-level helpers ---------------------------------------------------


def _now() -> float:
    return time.monotonic()


def _original_param(url: str, param: str) -> str:
    for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if key == param:
            return value
    return ""


def _sqli_vectors(base: str) -> list[tuple[str, str, str]]:
    vectors: list[tuple[str, str, str]] = []
    if base.isdigit():
        vectors.append(("numeric", f"{base} AND 1=1", f"{base} AND 1=2"))
    vectors.append(("string", f"{base}' AND '1'='1", f"{base}' AND '1'='2"))
    return vectors


def _words(body: str) -> set[str]:
    return set(_WORD_RE.findall(_normalize(body).lower()))


def _statuses(samples: list) -> list[int]:
    return sorted({s.status for s in samples if s is not None})


def _authenticated(anon: list, candidate: list) -> bool | None:
    """Whether ``candidate`` shows authenticated access vs the anonymous baseline.

    Returns True / False / None(=inconclusive). Response variation alone is never
    enough (TASK B): proof requires either a *stable* status change from the single
    anonymous status (e.g. 401 -> 200), or stable content words present in **every**
    candidate sample and absent from **every** anonymous sample. Tokens that vary
    between the repeated samples — CSRF nonces, request ids, timestamps, other
    randomized content — are removed by the stability intersection, so ordinary
    dynamic content cannot fake authentication. When the page is dynamic and no stable
    signal is found, the result is left inconclusive rather than guessed.
    """
    cand = [c for c in candidate if c is not None]
    base = [a for a in anon if a is not None]
    if not cand or not base:
        return None
    # Candidate failures: only a *consistent* failure (every sample >= 400) is proof of
    # no access. A mixture of success and failure (e.g. 200 then 500) is unstable and
    # cannot prove either way -> INCONCLUSIVE. (All-failure, even mixed 4xx/5xx such as
    # 401 then 500, is treated as consistent non-access: no sample demonstrated access.)
    failures = [c.status >= 400 for c in cand]
    if all(failures):
        return False
    if any(failures):
        return None
    anon_status = {a.status for a in base}
    cand_status = {c.status for c in cand}
    # A stable status transition is a strong signal, but a 3xx candidate is NOT: a
    # redirect can equally mean "sent to the login page" (unauthenticated) or "sent to
    # a dashboard" (authenticated). It only counts with an independent stable content
    # signal (handled below); on its own it stays inconclusive.
    cand_is_redirect = len(cand_status) == 1 and next(iter(cand_status)) in _REDIRECT_STATUSES
    if len(anon_status) == 1 and len(cand_status) == 1 and anon_status != cand_status \
            and not cand_is_redirect:
        return True                      # e.g. 401 -> 200: strong, unambiguous signal
    if anon_status != cand_status and not cand_is_redirect:
        return None                      # unstable/mixed statuses: cannot decide safely
    if len(cand) < 2 or len(base) < 2:
        return None                      # not enough samples to separate signal from noise
    anon_vocab = set().union(*(_words(a.body) for a in base))
    stable_cand = _words(cand[0].body)
    for c in cand[1:]:
        stable_cand &= _words(c.body)
    signal = {w for w in (stable_cand - anon_vocab) if len(w) >= 3 and not w.isdigit()}
    if len(signal) >= _MIN_AUTH_SIGNAL:
        return True                      # stable authenticated-only content (any status)
    if cand_is_redirect:
        return None                      # a bare redirect proves nothing either way
    if any(_words(base[0].body) != _words(a.body) for a in base[1:]):
        return None                      # dynamic anonymous page, no stable signal
    return False
