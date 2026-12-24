"""The execution layer — the only place a tool is run against a target.

The allowlist is enforced in ``Executor.run`` so that every tool call passes
through one choke point. ``HexStrikeExecutor`` plugs the real kali tools in here
by driving HexStrike's Flask API (MIT-licensed) over HTTP: we reuse its
*execution* plumbing, not its decision engine. The planner ("the brain") stays
in our own code and only ever speaks to this class through ``run``.

``DryRunExecutor`` touches nothing and is the safe default used in tests and
whenever HexStrike is not running.
"""
from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from .allowlist import Allowlist, extract_host
from .backend import (
    BackendClient,
    BackendError,
    BackendHTTPError,
    backend_failure,
)
from .exceptions import PandemoniumRedError
from .target import InvalidTargetError, validate_target
from .toolargs import validate_tool_args


class ExecutorError(PandemoniumRedError):
    """Raised when a tool could not be run (transport, HTTP, or unknown tool).

    This is *not* a safety failure: the allowlist is enforced before we ever
    get here, so an ExecutorError means the target was allowed but the run
    itself failed (e.g. HexStrike is down). It never means a packet leaked.
    """


@dataclass
class ToolResult:
    """The structured result of running one tool against one target."""

    tool: str
    target: str
    ok: bool = True
    raw: str = ""
    structured: dict = field(default_factory=dict)


class Executor(ABC):
    """Base executor. Enforces the allowlist before delegating to ``_run``."""

    def __init__(self, allowlist: Allowlist) -> None:
        self.allowlist = allowlist

    def run(self, tool: str, target: str, **kwargs) -> ToolResult:
        # The choke point. Order matters and nothing below may be skipped:
        # 1) validate the WHOLE target string (scheme, authority, port, path),
        # 2) enforce the allowlist on the validated form, and
        # 3) only ever hand the validated canonical form to ``_run`` — the
        #    original untrusted string is never used again.
        checked = validate_target(target)
        host = self.allowlist.enforce(checked.canonical)
        if host.strip("[]").lower() != checked.host:  # parsers must agree on the host
            raise InvalidTargetError(checked.canonical, "allowlist and validator disagree on the host")
        # 4) tool arguments are default-deny: only the validated COPY is passed on,
        #    the caller's kwargs are never used again (see ``toolargs``). Raises
        #    InvalidToolArgumentError before anything is built or sent.
        args = validate_tool_args(tool, kwargs)
        return self._run(tool, checked.canonical, **args)

    @abstractmethod
    def _run(self, tool: str, target: str, **kwargs) -> ToolResult:
        """Actually run the tool. Implemented by concrete executors."""
        raise NotImplementedError


class DryRunExecutor(Executor):
    """Safe default: logs what it would run, touches nothing.

    Use this until HexStrike is wired in, and in tests, so the pipeline can be
    exercised end to end without sending a single packet.
    """

    def __init__(self, allowlist: Allowlist) -> None:
        super().__init__(allowlist)
        self.calls: list[ToolResult] = []

    def _run(self, tool: str, target: str, **kwargs) -> ToolResult:
        result = ToolResult(
            tool=tool,
            target=target,
            ok=True,
            raw=f"[dry-run] would run {tool} against {target} with {kwargs}",
            structured={"dry_run": True, "args": kwargs},
        )
        self.calls.append(result)
        return result


#: substrings that mean a WAF (or the app) blocked the request.
WAF_SIGNATURES = (
    "403 forbidden",
    "406 not acceptable",
    "access denied",
    "request blocked",
    "blocked by",
    "web application firewall",
    "cloudflare",
    "incapsula",
    "mod_security",
)

#: extra args that make a retried scan harder for a WAF to fingerprint.
_EVASION_ARGS = {
    "/api/tools/nmap": "-f -T2 --data-length 16",
    "/api/tools/nuclei": "-rl 10 -H 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)'",
}


def looks_blocked(raw: str) -> bool:
    """True if a tool's output looks like it was stopped by a WAF/filter."""
    low = (raw or "").lower()
    return any(sig in low for sig in WAF_SIGNATURES)


#: a tool's stdout is bounded; anything larger is refused, not truncated into evidence.
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024


class HexStrikeExecutor(Executor):
    """Run real kali tools by calling HexStrike's Flask API over HTTP.

    HexStrike exposes one HTTP endpoint per tool (e.g. ``POST /api/tools/nmap``)
    on, by default, ``http://127.0.0.1:8888``. We map our own abstract tool
    name (``"recon"``) onto that endpoint, send the target and arguments as
    JSON, and parse the response back into a :class:`ToolResult`.

    This first version wires in **one** tool — recon via nmap — against one
    allowlisted target, with no AI in the loop. That proves the full pipe end
    to end (allowlist -> HexStrike -> structured result). Adding more tools
    later is just another entry in ``_TOOL_ROUTES``.
    """

    #: abstract tool name -> HexStrike endpoint path
    _TOOL_ROUTES: dict[str, str] = {
        "recon": "/api/tools/nmap",
        "nmap": "/api/tools/nmap",
        "web_scan": "/api/tools/nuclei",
        "nuclei": "/api/tools/nuclei",
    }

    def __init__(
        self,
        allowlist: Allowlist,
        base_url: str = "http://127.0.0.1:8888",
        timeout: int = 180,
        evasion: bool = False,
    ) -> None:
        super().__init__(allowlist)
        # Backend-service policy (not the attack-target policy): validated eagerly, so a
        # bad URL fails at construction, never mid-run. ``timeout`` bounds the whole call.
        self._client = BackendClient(
            "HexStrike", base_url, connect_timeout=5.0, read_timeout=timeout,
            total_timeout=timeout, max_response_bytes=_MAX_RESPONSE_BYTES)
        self.base_url = self._client.base_url
        self.timeout = timeout
        self.evasion = evasion

    # -- public helpers ----------------------------------------------------

    def health(self) -> bool:
        """True if the HexStrike server answers its health check."""
        try:
            self._send("/health", None)
            return True
        except ExecutorError:
            return False

    # -- the run itself ----------------------------------------------------

    def _run(self, tool: str, target: str, **kwargs) -> ToolResult:
        key = tool.lower()
        endpoint = self._TOOL_ROUTES.get(key)
        if endpoint is None:
            supported = ", ".join(sorted(self._TOOL_ROUTES))
            raise ExecutorError(f"unknown tool {tool!r}; supported: {supported}")

        # Defence in depth: ``run`` already validated, but ``_run`` is also reachable
        # directly (subclasses, tests). Validation is idempotent, so re-checking is free
        # and guarantees no request is ever built from unvalidated arguments.
        kwargs = validate_tool_args(key, kwargs)
        body = self._build_body(key, target, **kwargs)
        data = self._send(endpoint, body)
        result = self._parse(tool, target, endpoint, body, data)

        # E01 — WAF evasion: if the scan looks blocked, retry once with
        # evasion args (fragmentation / rate-limit / UA spoof) before giving up.
        if self.evasion and looks_blocked(result.raw):
            ev_body = dict(body)
            extra = _EVASION_ARGS.get(endpoint, "")
            ev_body["additional_args"] = f"{ev_body.get('additional_args', '')} {extra}".strip()
            ev_data = self._send(endpoint, ev_body)
            result = self._parse(tool, target, endpoint, ev_body, ev_data)
            result.structured["evasion_applied"] = True
            result.structured["evaded_block"] = not looks_blocked(result.raw)
        return result

    def _build_body(self, key: str, target: str, **kwargs) -> dict:
        """Translate (tool, target, kwargs) into HexStrike's JSON body."""
        if self._TOOL_ROUTES[key].endswith("/nuclei"):
            # nuclei scans a web URL directly; keep only serious findings and
            # run quietly so the output is just the matches.
            return {
                "target": target,
                "severity": kwargs.get("severity", "critical,high,medium"),
                "tags": kwargs.get("tags", ""),
                "additional_args": kwargs.get("additional_args", "-silent"),
            }
        # nmap wants a bare host/IP, never a URL, so normalise it.
        host = extract_host(target)
        return {
            "target": host,
            "scan_type": kwargs.get("scan_type", "-sV"),
            "ports": kwargs.get("ports", ""),
            # -Pn: lab hosts may drop ping; -T4: don't crawl.
            "additional_args": kwargs.get("additional_args", "-Pn -T4"),
        }

    def _parse(
        self, tool: str, target: str, endpoint: str, body: dict, data: dict
    ) -> ToolResult:
        """Turn HexStrike's response into a ToolResult, defensively.

        Fail closed: a reply that is not an object, or whose ``success`` is not a real
        boolean / ``return_code`` not an int, is an error, and a reply carrying neither
        field is *not ok* (it used to count as ok unless it contained ``error``).
        """
        if not isinstance(data, dict):
            raise ExecutorError(f"HexStrike returned a malformed response for {tool}: not a JSON object")
        if "success" in data:
            if not isinstance(data["success"], bool):
                raise ExecutorError(f"HexStrike returned a malformed response for {tool}: "
                                    "'success' is not a boolean")
            ok = data["success"]
        elif "return_code" in data:
            if not isinstance(data["return_code"], int) or isinstance(data["return_code"], bool):
                raise ExecutorError(f"HexStrike returned a malformed response for {tool}: "
                                    "'return_code' is not an integer")
            ok = data["return_code"] == 0
        else:
            ok = False
        raw = data.get("stdout") or data.get("output") or data.get("error") or ""
        return ToolResult(
            tool=tool,
            target=target,
            ok=ok,
            raw=raw if isinstance(raw, str) else json.dumps(raw),
            structured={"endpoint": endpoint, "request": body, "response": data},
        )

    # -- transport: the shared backend-service client ----------------------

    def _send(self, path: str, body: dict | None) -> dict:
        """One HexStrike call. Returns the decoded JSON *object* or raises ``ExecutorError``.

        Transport failures, HTTP errors, timeouts, oversize and malformed replies all
        surface as ``ExecutorError`` (with ``service``/``kind``/``status`` attributes),
        so a backend problem can only ever mean "no result" - never a result.
        """
        try:
            data = self._client.request_json("GET" if body is None else "POST", path, body)
        except BackendHTTPError as exc:
            raise backend_failure(ExecutorError, exc) from exc
        except BackendError as exc:
            raise backend_failure(
                ExecutorError, exc,
                hint="start it with: python3 hexstrike_server.py --port 8888") from exc
        if not isinstance(data, dict):
            raise ExecutorError(
                f"HexStrike returned a malformed response on {path}: expected a JSON object, "
                f"got {type(data).__name__}")
        return data
