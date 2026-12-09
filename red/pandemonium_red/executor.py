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
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from .allowlist import Allowlist, extract_host
from .exceptions import PandemoniumRedError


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
        # The choke point: refuse anything outside the allowlist, always.
        self.allowlist.enforce(target)
        return self._run(tool, target, **kwargs)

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
    ) -> None:
        super().__init__(allowlist)
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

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

        body = self._build_body(key, target, **kwargs)
        data = self._send(endpoint, body)
        return self._parse(tool, target, endpoint, body, data)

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
        """Turn HexStrike's response into a ToolResult, defensively."""
        if not isinstance(data, dict):
            data = {"response": data}
        if "success" in data:
            ok = bool(data["success"])
        elif "return_code" in data:
            ok = data["return_code"] == 0
        else:
            ok = "error" not in data
        raw = data.get("stdout") or data.get("output") or data.get("error") or ""
        return ToolResult(
            tool=tool,
            target=target,
            ok=ok,
            raw=raw if isinstance(raw, str) else json.dumps(raw),
            structured={"endpoint": endpoint, "request": body, "response": data},
        )

    # -- transport (stdlib only, matches gateway.py) -----------------------

    def _send(self, path: str, body: dict | None) -> dict:
        url = self.base_url + path
        if body is None:
            req = urllib.request.Request(url, method="GET")
        else:
            req = urllib.request.Request(
                url,
                data=json.dumps(body).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")
            raise ExecutorError(f"HexStrike {exc.code} on {url}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise ExecutorError(
                f"cannot reach HexStrike at {self.base_url} ({exc.reason}); "
                "start it with: python3 hexstrike_server.py --port 8888"
            ) from exc
        return json.loads(raw) if raw else {}
