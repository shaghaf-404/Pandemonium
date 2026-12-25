"""What every adapter shares: the call it would make, how it is sent, and dry-run.

An adapter turns a playbook's checked parameters into :class:`Call` objects:
one HTTPS request, one block of switch CLI lines, one PowerShell script, or
one ``docker`` command. In dry-run mode the call is rendered exactly as it
would be sent (secrets masked) and nothing leaves the machine. In live mode a
transport sends it and the response is kept for the evidence vault.

Adapters never read evidence themselves: they only get parameters that
``guards.py`` already checked, so a value Red planted in a log cannot become
part of a command.
"""
from __future__ import annotations

import json
import os
import shlex
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Callable


class AdapterError(RuntimeError):
    """A live call failed (device unreachable, HTTP error, command error)."""


@dataclass
class Call:
    transport: str                      # https | ssh-cli | winrm-ps | docker
    target: str                         # base URL, device address or container
    purpose: str
    method: str | None = None           # HTTP method
    path: str | None = None             # HTTP path with query
    body: Any = None                    # JSON body, CLI lines, script text or argv
    headers: dict[str, str] = field(default_factory=dict)   # already masked
    secret_headers: dict[str, str] = field(default_factory=dict, repr=False, compare=False)
    secret_body: Any = field(default=None, repr=False, compare=False)   # docker argv with real secrets
    ok_codes: tuple[int, ...] = (200, 201, 204)
    expect_fail: bool = False           # a verification probe that must fail (reconnect test)

    def render(self) -> str:
        if self.transport == "https":
            line = f"{self.method} {self.target.rstrip('/')}{self.path}"
            hdr = "".join(f"\n{k}: {v}" for k, v in self.headers.items())
            body = "" if self.body is None else "\n\n" + json.dumps(self.body, indent=2, sort_keys=True)
            return line + hdr + body
        if self.transport == "docker":
            return "docker " + " ".join(shlex.quote(str(a)) for a in self.body)
        if self.transport == "ssh-cli":
            return f"ssh {self.target}\n" + "\n".join(self.body)
        if self.transport == "winrm-ps":
            return f"winrm {self.target}\n{self.body}"
        return f"{self.transport} {self.target} {self.body}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("secret_headers", None)
        d.pop("secret_body", None)
        d["rendered"] = self.render()
        return d


@dataclass
class CallResult:
    call: Call
    sent: bool
    ok: bool | None
    status: int | None = None
    output: Any = None
    seconds: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out = self.output
        if isinstance(out, str) and len(out) > 4000:
            out = out[:4000] + "...[cut]"
        return {"call": self.call.to_dict(), "sent": self.sent, "ok": self.ok, "status": self.status,
                "output": out, "seconds": round(self.seconds, 3), "error": self.error}


@dataclass
class Outcome:
    """What one apply, verify or rollback step did."""

    step: str
    ok: bool | None                      # None: dry-run, not executed
    results: list[CallResult] = field(default_factory=list)
    checks: list[dict[str, Any]] = field(default_factory=list)   # verification checks
    state: dict[str, Any] = field(default_factory=dict)          # what rollback needs
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"step": self.step, "ok": self.ok, "note": self.note, "state": self.state, "checks": self.checks,
                "calls": [r.to_dict() for r in self.results]}


def secret(env_name: str | None, required: bool) -> str:
    """A credential from the environment. Never read from config files or logged."""
    if not env_name:
        if required:
            raise AdapterError("no credential variable configured for this adapter")
        return ""
    value = os.environ.get(env_name, "")
    if required and not value:
        raise AdapterError(f"set the {env_name} environment variable for live mode")
    return value


# --------------------------------------------------------------------------- transports


def send_https(call: Call, verify_tls: bool = True, timeout: float = 15.0) -> CallResult:
    url = call.target.rstrip("/") + (call.path or "")
    data = None if call.body is None else json.dumps(call.body).encode()
    req = urllib.request.Request(url, data=data, method=call.method or "GET")
    if data is not None:      # OPNsense answers 400 to a GET that announces JSON and has no body
        req.add_header("Content-Type", "application/json")
    for k, v in {**call.headers, **call.secret_headers}.items():
        req.add_header(k, v)
    ctx = None
    if url.startswith("https://"):
        ctx = ssl.create_default_context()
        if not verify_tls:   # lab appliances use self-signed certificates
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            text = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as exc:
        text, status = exc.read().decode("utf-8", "replace"), exc.code
    except (urllib.error.URLError, OSError) as exc:
        return CallResult(call, True, False, None, None, time.perf_counter() - t0, f"{type(exc).__name__}: {exc}")
    try:
        output: Any = json.loads(text) if text else None
    except ValueError:
        output = text
    ok = status in call.ok_codes
    return CallResult(call, True, ok, status, output, time.perf_counter() - t0, None if ok else f"HTTP {status}")


def send_docker(call: Call, timeout: float = 60.0) -> CallResult:
    t0 = time.perf_counter()
    try:
        argv = call.secret_body if call.secret_body is not None else call.body
        proc = subprocess.run(["docker", *[str(a) for a in argv]], capture_output=True, text=True,
                              timeout=timeout, encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CallResult(call, True, call.expect_fail, None, None, time.perf_counter() - t0, f"{type(exc).__name__}: {exc}")
    out = (proc.stdout + proc.stderr).strip()
    ok = (proc.returncode != 0) if call.expect_fail else (proc.returncode == 0)
    return CallResult(call, True, ok, proc.returncode, out, time.perf_counter() - t0,
                      None if ok else f"exit {proc.returncode}: {out[-300:]}")


def send_ssh_cli(call: Call, settings: dict[str, Any], config_mode: bool) -> CallResult:
    try:
        from netmiko import ConnectHandler   # optional: pip install netmiko
    except ImportError:
        raise AdapterError("live switch calls need netmiko (pip install netmiko)") from None
    t0 = time.perf_counter()
    conn = ConnectHandler(device_type=settings.get("device_type", "cisco_ios"), host=call.target,
                          username=secret(settings.get("username_env"), True),
                          password=secret(settings.get("password_env"), True))
    try:
        if config_mode:
            out = conn.send_config_set(list(call.body))
            conn.save_config()
        else:
            out = "\n".join(conn.send_command(c) for c in call.body)
    finally:
        conn.disconnect()
    bad = any(m in out for m in ("% Invalid", "% Incomplete", "% Ambiguous"))
    return CallResult(call, True, not bad, None, out, time.perf_counter() - t0, "IOS rejected a line" if bad else None)


def send_winrm(call: Call, settings: dict[str, Any]) -> CallResult:
    try:
        import winrm   # optional: pip install pywinrm
    except ImportError:
        raise AdapterError("live AD calls need pywinrm (pip install pywinrm)") from None
    t0 = time.perf_counter()
    scheme = "https" if int(settings.get("port", 5986)) == 5986 else "http"
    session = winrm.Session(f"{scheme}://{call.target}:{settings.get('port', 5986)}/wsman",
                            auth=(secret(settings.get("username_env"), True), secret(settings.get("password_env"), True)),
                            transport="ntlm", server_cert_validation="ignore")
    r = session.run_ps(call.body)
    out = (r.std_out or b"").decode("utf-8", "replace") + (r.std_err or b"").decode("utf-8", "replace")
    ok = r.status_code == 0
    return CallResult(call, True, ok, r.status_code, out.strip(), time.perf_counter() - t0, None if ok else out[-300:])


# --------------------------------------------------------------------------- adapter


class Adapter:
    """Base class. Subclasses build calls; this class runs them (or not)."""

    name = "base"
    #: The device or API this adapter drives, for the report.
    device = ""

    def __init__(self, settings: dict[str, Any], mode: str, env=None,
                 sender: Callable[[Call], CallResult] | None = None):
        self.settings = settings
        self.mode = mode
        self.env = env
        self._sender = sender   # tests inject a fake transport here

    @property
    def dry_run(self) -> bool:
        return self.mode != "live"

    # subclasses implement these three
    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        raise NotImplementedError

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        raise NotImplementedError

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        raise NotImplementedError

    # helpers
    def send(self, call: Call) -> CallResult:
        if self.dry_run:
            return CallResult(call, sent=False, ok=None)
        if self._sender is not None:
            return self._sender(call)
        if call.transport == "https":
            return send_https(call, verify_tls=bool(self.settings.get("verify_tls", True)))
        if call.transport == "docker":
            return send_docker(call)
        if call.transport == "ssh-cli":
            return send_ssh_cli(call, self.settings, config_mode=call.method == "config")
        if call.transport == "winrm-ps":
            return send_winrm(call, self.settings)
        raise AdapterError(f"unknown transport {call.transport}")

    def run(self, step: str, calls: list[Call], note: str = "") -> Outcome:
        """Send calls in order; stop at the first failure."""
        results = []
        for c in calls:
            r = self.send(c)
            results.append(r)
            if r.ok is False:
                break
        ok = None if self.dry_run else all(r.ok for r in results)
        return Outcome(step, ok, results, note=note)

    def check(self, outcome: Outcome, name: str, passed: bool | None, detail: str) -> None:
        outcome.checks.append({"check": name, "passed": passed, "detail": detail})

    @staticmethod
    def finish_verify(outcome: Outcome) -> Outcome:
        if any(c["passed"] is None for c in outcome.checks) or not outcome.checks:
            outcome.ok = None
        else:
            outcome.ok = all(c["passed"] for c in outcome.checks)
        return outcome
