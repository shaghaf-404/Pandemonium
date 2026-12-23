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
* SQL injection is verified only by a controlled boolean differential
  (TRUE payload behaves like the baseline, FALSE payload is suppressed), with
  reflected payload text stripped first so reflection cannot fake the diff;
* cookie/header/method findings are deliberately ``configuration`` observations,
  left ``UNVERIFIED`` so the trust boundary can never publish them as exploits;
* session fixation / insufficient logout invalidation are verified only by a
  differential access check against a real protected endpoint.

Everything is offline and stdlib-only. Deferred capabilities (advanced auth
bypass, business-logic testing, SSRF exploitation, race conditions, deep SQLi
exploitation, real-browser execution) are documented in ``docs/web-session-engine.md``.
"""
from __future__ import annotations

import difflib
import hashlib
import http.client as http_client
import re
import time
import uuid
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..exceptions import PandemoniumRedError
from .base import Hypothesis, TestEngine, TestResult, TestStatus, VulnCategory, new_test_id
from .budget import BudgetExceeded
from .http import HttpClient, HttpPolicyError, Response, ResponseParser

__all__ = ["SessionProbe", "StoredXSSSink", "WebSessionEngine", "dom_execution"]

_MAX_BODY = 200_000            # bound response analysis work
_MAX_ENDPOINTS = 8             # endpoints inspected per run
_MAX_PARAMS = 3                # parameters tested per endpoint
_MAX_HYPOTHESES = 40           # total tests proposed per application
_COVERAGE_BASELINE = 0.90      # TRUE payload must contain the baseline's content words
_COVERAGE_SUPPRESSED = 0.60    # FALSE payload must lose most of the TRUE payload's words
_MIN_BODY_DELTA = 16          # and the absolute body difference must be material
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


# --- small deterministic helpers -------------------------------------------


def _new_token() -> str:
    return "pandemo" + uuid.uuid4().hex[:12]


def _html_payload(token: str) -> str:
    return f'"><script>alert("{token}")</script>'


def _js_payload(token: str) -> str:
    return f'";alert("{token}");//'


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


def _fingerprint(body: str) -> str:
    return hashlib.sha256(_normalize(body).encode("utf-8", "replace")).hexdigest()[:16]


def redact(value: str) -> str:
    """Stable, non-reversible placeholder for a secret (never log the value)."""
    if not value:
        return ""
    return "<redacted:" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12] + ">"


def _with_param(url: str, param: str, value: str) -> str:
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
    query.append((param, value))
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


def dom_execution(body: str, token: str, vector: str) -> str | None:
    """Return what executed, or ``None`` when the injection is inert/encoded.

    ``vector`` is ``"html"`` (``"><script>...``) or ``"js"`` (``";alert(...)//``).
    This mirrors browser parsing with the stdlib tokenizer: script content is raw
    text, so a ``<script>`` string reflected *inside* an existing script does not
    become an element, and an escaped quote prevents a JavaScript break-out.
    """
    scan = _DOMScan()
    try:
        scan.feed((body or "")[:_MAX_BODY])
        scan.close()
    except Exception:  # malformed HTML must make us inconclusive, not "vulnerable"
        return None

    expected = f'alert("{token}")'
    if vector == "html":
        for text in scan.script_texts:
            if text.strip().startswith(expected):
                return "an injected <script> element that parses as executable code"
        for tag, attr, value in scan.event_handlers:
            if value.strip().startswith(expected):
                return f"an injected {tag} {attr} event handler"
        return None

    if vector == "js":
        payload = _js_payload(token)
        for text in scan.script_texts:
            if payload in text:
                return "an unescaped JavaScript string break-out inside a <script> element"
    return None


# --- the engine -------------------------------------------------------------


class WebSessionEngine(TestEngine):
    """Web application and session-security testing through the shared layers."""

    name = "web-session"
    categories = (
        VulnCategory.XSS,
        VulnCategory.SQLI,
        VulnCategory.SESSION_FIXATION,
        VulnCategory.SESSION_LIFECYCLE,
        VulnCategory.COOKIE_CONFIGURATION,
        VulnCategory.SECURITY_HEADERS,
    )

    def __init__(
        self,
        stored_xss_sinks: list[StoredXSSSink] | None = None,
        session_probes: list[SessionProbe] | None = None,
    ) -> None:
        self.stored_xss_sinks = list(stored_xss_sinks or [])
        self.session_probes = list(session_probes or [])

    # -- discovery ---------------------------------------------------------

    def discover(self, ctx) -> list[Hypothesis]:
        hypotheses: list[Hypothesis] = []
        base = getattr(ctx, "base_url", "") or getattr(ctx, "target", "")
        asset = getattr(ctx, "asset_id", "")

        if base:
            hypotheses.append(self._hypothesis(
                asset, VulnCategory.SECURITY_HEADERS, base, "",
                {"check": "security_headers"}, "Analyse security response headers"))
            hypotheses.append(self._hypothesis(
                asset, VulnCategory.COOKIE_CONFIGURATION, base, "",
                {"check": "cookies"}, "Analyse session cookie attributes"))
            hypotheses.append(self._hypothesis(
                asset, VulnCategory.SECURITY_HEADERS, base, "",
                {"check": "http_methods"}, "Analyse advertised HTTP methods"))

        seen: set[tuple[str, str]] = set()
        endpoints = getattr(ctx, "endpoints_with_params", lambda: [])()
        for endpoint in endpoints[:_MAX_ENDPOINTS]:
            key = (endpoint.method.upper(), endpoint.url)
            if key in seen:
                continue
            seen.add(key)
            for param in endpoint.params[:_MAX_PARAMS]:
                hypotheses.append(self._hypothesis(
                    asset, VulnCategory.XSS, endpoint.url, param,
                    {"check": "reflected_xss", "method": endpoint.method.upper(),
                     "param": param},
                    "Reflected XSS: does the response create executable markup?"))
                if endpoint.method.upper() == "GET":
                    hypotheses.append(self._hypothesis(
                        asset, VulnCategory.SQLI, endpoint.url, param,
                        {"check": "sqli", "method": "GET", "param": param},
                        "SQL injection: controlled boolean differential"))

        for sink in self.stored_xss_sinks:
            hypotheses.append(self._hypothesis(
                asset, VulnCategory.XSS, sink.read_url, sink.field,
                {"check": "stored_xss", "sink": sink},
                "Stored XSS at an operator-approved writable location"))

        for probe in self.session_probes:
            hypotheses.append(self._hypothesis(
                asset, VulnCategory.SESSION_FIXATION, probe.protected_url, "",
                {"check": "session_fixation", "probe": probe},
                "Does the application accept an attacker-chosen session id?"))
            if probe.logout_url:
                hypotheses.append(self._hypothesis(
                    asset, VulnCategory.SESSION_LIFECYCLE, probe.protected_url, "",
                    {"check": "session_lifecycle", "probe": probe},
                    "Does logout invalidate the server-side session?"))

        return hypotheses[:_MAX_HYPOTHESES]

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
            "session_fixation": self._session_fixation,
            "session_lifecycle": self._session_lifecycle,
        }.get(check)
        try:
            if handler is None:
                result = self._inconclusive(hypothesis, f"unknown check {check!r}")
            else:
                result = handler(hypothesis, http, session)
        except BudgetExceeded as exc:
            result = self._inconclusive(hypothesis, f"request budget exhausted: {exc}")
        except (PandemoniumRedError, HttpPolicyError, OSError, http_client.HTTPException) as exc:
            result = self._inconclusive(hypothesis, f"request failed safely: {type(exc).__name__}: {exc}")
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
        return TestResult(
            test_id=new_test_id(), category=h.category, target=h.target,
            endpoint=h.endpoint, status=status,
            auth_context=auth, title=title or h.rationale,
            observations=dict(observations or {}), cwe_id=cwe, mitre_technique=mitre,
            engine=self.name, t_start=_now(),
        )

    def _inconclusive(self, h: Hypothesis, reason: str) -> TestResult:
        result = self._result(
            h, TestStatus.INCONCLUSIVE,
            observations={"check": h.data.get("check", ""), "param": h.param,
                          "reason": reason},
        )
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

        for vector, payload in (("html", _html_payload(token)), ("js", _js_payload(token))):
            resp = self._send_param(http, h.endpoint, method, param, payload)
            contexts = ResponseParser.reflected_contexts(resp.body, token)
            executed = dom_execution(resp.body, token, vector) if contexts else None
            observations = {
                "check": "reflected_xss", "method": method, "param": param,
                "vector": vector, "status": resp.status,
                "reflected": bool(contexts), "reflection_contexts": contexts,
                "executed": executed or "",
            }
            if executed:
                result = self._result(
                    h, TestStatus.VERIFIED,
                    title=f"Reflected XSS in parameter {param!r}",
                    observations=observations, cwe="CWE-79", mitre="T1059.007", auth=auth)
                result.add_evidence(
                    "dom", f"payload executed as {executed}",
                    f"method={method} param={param} vector={vector} "
                    f"contexts={','.join(contexts)} status={resp.status}",
                    oracle="dom", independently_validated=True)
                self._http_metadata(result, resp, "injected request")
                return result

        # Nothing executed. Distinguish inert reflection from no reflection.
        resp = self._send_param(http, h.endpoint, method, param, token)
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
        executed = dom_execution(read.body, token, "html") if contexts else None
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
        param = h.data.get("param", h.param)
        method = h.data.get("method", "GET")
        base = _original_param(h.endpoint, param) or "1"
        auth = session.anonymous().name if session is not None else "anonymous"

        baseline = self._send_param(http, h.endpoint, method, param, base)
        base_n = _normalize(baseline.body)

        for label, true_payload, false_payload in _sqli_vectors(base):
            true_resp = self._send_param(http, h.endpoint, method, param, true_payload)
            false_resp = self._send_param(http, h.endpoint, method, param, false_payload)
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
        auth = probe.username or "synthetic"

        anon = http.get(probe.protected_url)
        form = urlencode({probe.user_field: probe.username, probe.pass_field: probe.password})
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Cookie": f"{cookie_name}={fixed_id}",
        }
        if probe.login_method.upper() == "POST":
            login = http.post(probe.login_url, data=form, headers=headers)
        else:
            login = http.get(_with_param(probe.login_url, probe.user_field, probe.username))

        if login.status >= 400:
            return self._inconclusive(h, f"login endpoint returned status {login.status}")

        rotated: list[str] = []
        for name, value, _attrs in _cookies(login):
            if name == cookie_name and value and value != fixed_id:
                rotated.append(name)

        accepted = http.get(probe.protected_url, headers={"Cookie": f"{cookie_name}={fixed_id}"})
        authenticated = _is_authenticated(anon, accepted)
        observations = {
            "check": "session_fixation", "login_status": login.status,
            "anonymous_status": anon.status, "accepted_status": accepted.status,
            "attacker_id": redact(fixed_id), "authentication_accepted": authenticated,
            "rotation_observed": bool(rotated),
            "note": "impact shown by authenticated access with the attacker-chosen id",
        }
        if authenticated:
            result = self._result(
                h, TestStatus.VERIFIED,
                title="Session fixation: attacker-chosen session id is authenticated",
                observations=observations, cwe="CWE-384", auth=auth)
            result.add_evidence(
                "diff", "attacker-chosen session id granted authenticated access after login",
                f"login_status={login.status} anonymous_status={anon.status} "
                f"accepted_status={accepted.status} attacker_id={redact(fixed_id)} "
                f"rotation_observed={bool(rotated)}",
                oracle="diff", independently_validated=True)
            self._http_metadata(result, accepted, "access with attacker-chosen id")
            return result

        result = self._result(
            h, TestStatus.REJECTED, title="Session id is not fixated",
            observations={**observations, "result": "application did not adopt the attacker id"},
            cwe="CWE-384", auth=auth)
        result.add_evidence("response", "negative result",
                            f"anonymous={anon.status} accepted={accepted.status} rotation={bool(rotated)}",
                            independently_validated=False)
        return result

    def _session_lifecycle(self, h: Hypothesis, http: HttpClient, session) -> TestResult:
        probe: SessionProbe = h.data["probe"]
        auth = probe.username or "synthetic"

        anon = http.get(probe.protected_url)
        form = urlencode({probe.user_field: probe.username, probe.pass_field: probe.password})
        if probe.login_method.upper() == "POST":
            login = http.post(probe.login_url, data=form,
                              headers={"Content-Type": "application/x-www-form-urlencoded"})
        else:
            login = http.get(_with_param(probe.login_url, probe.user_field, probe.username))
        cookie = _first_session_cookie(login, probe.session_cookie)
        if cookie is None or not cookie[1]:
            return self._inconclusive(h, "login did not establish a session cookie")
        name, value, _attrs = cookie
        cookie_header = {"Cookie": f"{name}={value}"}

        before = http.get(probe.protected_url, headers=cookie_header)
        if not _is_authenticated(anon, before):
            return self._inconclusive(h, "could not establish an authenticated baseline")

        logout = http.post(probe.logout_url, data="", headers=cookie_header)
        after = http.get(probe.protected_url, headers=cookie_header)
        still_valid = _is_authenticated(anon, after)
        observations = {
            "check": "session_lifecycle", "logout_status": logout.status,
            "before_status": before.status, "after_status": after.status,
            "anonymous_status": anon.status, "session_still_valid": still_valid,
            "cookie": name, "session_id": redact(value),
            "note": "impact shown by authenticated access after logout",
        }
        if still_valid:
            result = self._result(
                h, TestStatus.VERIFIED,
                title="Logout does not invalidate the server-side session",
                observations=observations, cwe="CWE-613", auth=auth)
            result.add_evidence(
                "diff", "the same session id stayed authenticated after logout",
                f"before_status={before.status} logout_status={logout.status} "
                f"after_status={after.status} anonymous_status={anon.status} "
                f"cookie={name} session_id={redact(value)}",
                oracle="diff", independently_validated=True)
            self._http_metadata(result, after, "post-logout access")
            return result

        result = self._result(
            h, TestStatus.REJECTED, title="Logout invalidates the session",
            observations={**observations, "result": "session was invalidated"}, cwe="CWE-613",
            auth=auth)
        result.add_evidence("response", "negative result",
                            f"before={before.status} after={after.status} logout={logout.status}",
                            independently_validated=False)
        return result

    # -- transport helpers -------------------------------------------------

    @staticmethod
    def _send_param(http: HttpClient, url: str, method: str, param: str, value: str) -> Response:
        if method.upper() == "POST":
            return http.post(url, data=urlencode({param: value}),
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
        return http.get(_with_param(url, param, value))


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


def _is_authenticated(anon: Response, resp: Response) -> bool:
    """True only when ``resp`` demonstrably differs from the anonymous baseline."""
    if resp.status >= 400:
        return False
    if anon.status != resp.status:
        return True
    return _fingerprint(anon.body) != _fingerprint(resp.body)
