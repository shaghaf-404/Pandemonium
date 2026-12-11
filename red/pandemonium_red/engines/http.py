"""A reusable, safety-enforcing HTTP client and response parser.

Every request passes through two gates — the **allowlist** (so an engine can
never reach an out-of-scope host) and the **request budget** (so a run stays
bounded). Redirects are NOT followed automatically; if a caller opts in, each
hop is re-validated against the allowlist (closing the redirect-escape gap).
Stdlib only, so engines run offline against local fixtures.
"""
from __future__ import annotations

import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from ..allowlist import Allowlist, extract_host
from .budget import RequestBudget


class _NoAutoRedirect(urllib.request.HTTPRedirectHandler):
    """Stops urllib from silently following redirects — we re-validate each hop."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class Response:
    status: int
    headers: dict
    body: str
    url: str
    elapsed: float = 0.0

    def header(self, name: str, default: str = "") -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default


class HttpClient:
    """Allowlist- and budget-enforced HTTP client."""

    def __init__(
        self,
        allowlist: Allowlist,
        budget: RequestBudget,
        timeout: float = 10.0,
        follow_redirects: bool = False,
        max_redirects: int = 3,
    ) -> None:
        self.allowlist = allowlist
        self.budget = budget
        self.timeout = timeout
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        # Our own opener so 3xx responses come back to us instead of being
        # followed silently; we re-validate every hop against the allowlist.
        self._opener = urllib.request.build_opener(_NoAutoRedirect)

    def request(
        self,
        method: str,
        url: str,
        headers: dict | None = None,
        data: bytes | str | None = None,
        auth=None,
    ) -> Response:
        hops = 0
        current = url
        while True:
            # --- the two safety gates, on EVERY hop ---------------------
            self.allowlist.enforce(current)             # may raise TargetNotAllowedError
            self.budget.spend(extract_host(current))    # may raise BudgetExceeded

            hdrs = dict(headers or {})
            if auth is not None:
                hdrs.update(getattr(auth, "headers", {}) or {})
            body = data.encode("utf-8") if isinstance(data, str) else data

            req = urllib.request.Request(current, data=body, method=method.upper(), headers=hdrs)
            started = time.monotonic()
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                    response = Response(resp.status, dict(resp.headers), raw, current,
                                        time.monotonic() - started)
            except urllib.error.HTTPError as exc:
                raw = exc.read().decode("utf-8", "replace")
                response = Response(exc.code, dict(exc.headers or {}), raw, current,
                                    time.monotonic() - started)

            # --- redirects: never silently cross scope ------------------
            if self.follow_redirects and response.status in (301, 302, 303, 307, 308) \
                    and hops < self.max_redirects:
                location = response.header("Location")
                if location:
                    current = urljoin(current, location)
                    hops += 1
                    continue  # loop re-validates the new host against the allowlist
            return response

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
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(),
                          "fields": []}
        elif tag in ("input", "textarea", "select") and self._form is not None:
            if a.get("name"):
                self._form["fields"].append(a["name"])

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
