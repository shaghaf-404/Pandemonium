"""Virtual-patch validation (SRS M07-04): re-run Red's proof of concept after containment.

After SOAR contains an attack, Blue takes the verified finding Red sent
(API-03, ``red/schemas/finding.schema.json``) and replays its proof of
concept from the attacker's side. If the PoC no longer works the containment
is a working virtual patch (``mitigated``); if it still works, the incident
record tells GRC so (``not_mitigated``), and the control counts as missed.

Where the PoC comes from, best first:

1. ``poc_request`` on the finding: ``{method, url, headers, body, expect}``
   (an optional field Red can add; ``expect`` is text that proves success).
2. A ``curl ...`` line inside ``verified_poc`` (Red's verifier output).
3. The finding's target: an HTTP GET to its URL, or a TCP connect to
   ``host:port`` (proves only that the path is closed, and says so).

Without ``expect``, a refused or timed-out connection, or an HTTP 401, 403,
429 or 503, counts as mitigated; any other answer counts as not mitigated.

Safety: the PoC only ever goes to an address inside the SOAR environment's
allowlist (``allow_cidrs``, or loopback for the ``local`` test shop), never to
anything the finding text names outside it. In the EVE-NG range Blue does not
sit on Red's side of the edge, so there the PoC is rendered for Red to run
(result ``inconclusive``) unless ``--live`` is given for the docker or local
environments. Every attempt goes to the audit chain and the evidence vault.
"""
from __future__ import annotations

import ipaddress
import json
import re
import shlex
import socket
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

from ..soar.store import canonical, now

MITIGATING_STATUS = {401, 403, 429, 503}
CONTAINED_STATES = ("contained", "applied_unverified", "verify_failed", "rendered")
RETEST_TABLE = """
CREATE TABLE IF NOT EXISTS retests (
    action_id TEXT NOT NULL, finding_id TEXT NOT NULL, result TEXT NOT NULL, method TEXT NOT NULL,
    detail TEXT, poc TEXT, at TEXT NOT NULL
);
"""


class RetestError(ValueError):
    pass


@dataclass
class Poc:
    method: str = "GET"
    url: str | None = None
    hostport: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    expect: str | None = None
    source: str = "target"           # poc_request | verified_poc | target

    @property
    def host(self) -> str | None:
        if self.url:
            return urlsplit(self.url).hostname
        return self.hostport.rsplit(":", 1)[0] if self.hostport else None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v not in (None, {}, "")}

    def curl_argv(self) -> list[str]:
        if not self.url:
            host, port = self.hostport.rsplit(":", 1)
            return ["nc", "-z", "-w", "4", host, port]
        argv = ["curl", "-sS", "--max-time", "6", "-o", "-", "-w", "\n__HTTP_STATUS__%{http_code}", "-X", self.method]
        for k, v in self.headers.items():
            argv += ["-H", f"{k}: {v}"]
        if self.body is not None:
            argv += ["--data-raw", self.body]
        return argv + [self.url]


def _parse_curl(line: str) -> Poc | None:
    try:
        parts = shlex.split(line.strip())
    except ValueError:
        return None
    if not parts or parts[0] != "curl":
        return None
    poc = Poc(source="verified_poc")
    it = iter(parts[1:])
    for tok in it:
        if tok in ("-X", "--request"):
            poc.method = next(it, "GET").upper()
        elif tok in ("-H", "--header"):
            k, _, v = next(it, "").partition(":")
            if k.strip():
                poc.headers[k.strip()] = v.strip()
        elif tok in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode"):
            poc.body = next(it, "")
            if poc.method == "GET":
                poc.method = "POST"
        elif tok in ("-A", "--user-agent"):
            poc.headers["User-Agent"] = next(it, "")
        elif tok in ("-b", "--cookie"):
            poc.headers["Cookie"] = next(it, "")
        elif tok in ("-o", "--output", "-w", "--write-out", "-m", "--max-time", "-u", "--user"):
            next(it, None)
        elif tok.startswith(("http://", "https://")):
            poc.url = tok
    return poc if poc.url else None


def poc_from_finding(finding: dict[str, Any], assets: dict[str, dict[str, Any]] | None = None) -> Poc | None:
    """The best PoC this finding offers (see the module docstring), or None."""
    req = finding.get("poc_request")
    if isinstance(req, dict) and req.get("url"):
        return Poc(method=str(req.get("method") or "GET").upper(), url=str(req["url"]),
                   headers={str(k): str(v) for k, v in (req.get("headers") or {}).items()},
                   body=req.get("body"), expect=req.get("expect"), source="poc_request")
    for line in str(finding.get("verified_poc") or "").splitlines():
        poc = _parse_curl(line)
        if poc:
            poc.expect = finding.get("poc_expect")
            return poc
    targets = [s.get("target") for s in sorted(finding.get("chain") or [], key=lambda s: s.get("order", 0))]
    profile = (assets or {}).get(str(finding.get("target_asset") or "").upper()) or {}
    targets += [profile.get("ip_or_url"), profile.get("ip") and f"{profile['ip']}:80"]
    for t in reversed([t for t in targets if t]):
        t = str(t).strip()
        if t.startswith(("http://", "https://")):
            return Poc(url=t, expect=finding.get("poc_expect"))
        if ":" in t and t.rsplit(":", 1)[1].isdigit():
            return Poc(hostport=t)
    return None


def _allowed(host: str | None, env) -> bool:
    if not host:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        try:
            addr = ipaddress.ip_address(socket.gethostbyname(host))
        except (OSError, ValueError):
            return False
    if env.name == "local":
        return addr.is_loopback
    return any(addr in n for n in env.allow)


def judge(poc: Poc, *, status: int | None, body: str | None, error: str | None) -> tuple[str, str]:
    """``mitigated`` / ``not_mitigated`` from what the PoC got back."""
    if error is not None:
        return "mitigated", f"PoC could not connect: {error}"
    if poc.url is None:                              # TCP reachability only
        return "not_mitigated", "the target port still accepts connections"
    if poc.expect:
        if poc.expect in (body or ""):
            return "not_mitigated", f"HTTP {status}; the PoC's success marker {poc.expect!r} is still in the answer"
        return "mitigated", f"HTTP {status}; the success marker {poc.expect!r} is gone"
    if status in MITIGATING_STATUS:
        return "mitigated", f"HTTP {status}: the request is refused now"
    return "not_mitigated", f"HTTP {status}: the request still gets an answer (no success marker to check)"


def _send_local(poc: Poc) -> tuple[int | None, str | None, str | None]:
    if poc.url is None:
        host, port = poc.hostport.rsplit(":", 1)
        try:
            with socket.create_connection((host, int(port)), timeout=4):
                return None, None, None
        except OSError as e:
            return None, None, str(e)
    req = urllib.request.Request(poc.url, data=None if poc.body is None else poc.body.encode(),
                                 method=poc.method, headers=poc.headers)
    try:
        with urllib.request.urlopen(req, timeout=6) as r:
            return r.status, r.read(65536).decode(errors="replace"), None
    except urllib.error.HTTPError as e:
        return e.code, e.read(65536).decode(errors="replace"), None
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        return None, None, str(getattr(e, "reason", e))


def _send_docker(container: str, poc: Poc) -> tuple[int | None, str | None, str | None]:
    p = subprocess.run(["docker", "exec", container, *poc.curl_argv()], capture_output=True, text=True, timeout=20)
    if poc.url is None:
        return (None, None, None) if p.returncode == 0 else (None, None, (p.stderr or "connection refused").strip()[:200])
    out = p.stdout or ""
    if "__HTTP_STATUS__" not in out or out.rstrip().endswith("__HTTP_STATUS__000"):
        return None, None, (p.stderr or f"curl exit {p.returncode}").strip()[:200]
    body, _, code = out.rpartition("\n__HTTP_STATUS__")
    return int(code.strip() or 0), body, None


def _vantage(soar, action: dict[str, Any], env) -> str | None:
    """The container that plays the attacker in the docker lab."""
    probes = env.probes or {}
    src = (action.get("params") or {}).get("ip")
    if src in probes and "attacker" in probes[src]:
        return probes[src]
    return next((c for c in probes.values() if "attacker" in c), None)


def run(soar, action_id: str, finding: dict[str, Any], *, live: bool = False,
        sender: Callable[[Poc], tuple[int | None, str | None, str | None]] | None = None) -> dict[str, Any]:
    """Re-run one finding's PoC against a containment and record the result."""
    with soar.store.conn() as c:
        c.executescript(RETEST_TABLE)
    action = soar.store.action(action_id)
    if action is None:
        raise RetestError(f"unknown action {action_id}")
    if action["state"] not in CONTAINED_STATES:
        raise RetestError(f"action is {action['state']}; re-test after it is applied")
    env = soar.cfg.env(action["env"])
    from ..soar.ingest import asset_profiles
    fid = str(finding.get("finding_id") or "unknown")
    poc = poc_from_finding(finding, asset_profiles())
    if poc is None:
        result, method, detail = "inconclusive", "none", "the finding carries no PoC and no target to re-test"
    elif not _allowed(poc.host, env):
        result, method, detail = "refused", "guard", f"{poc.host} is outside the {env.name} allowlist; nothing sent"
    elif sender is not None:
        result, detail = judge(poc, **dict(zip(("status", "body", "error"), sender(poc))))
        method = poc.source
    elif not live or action["mode"] != "live" or env.dry_run_only or env.name not in ("docker", "local"):
        result, method = "inconclusive", "rendered"
        detail = "not sent; for Red (or --live in the docker or local lab) to run: " + shlex.join(poc.curl_argv())
    else:
        if env.name == "docker":
            box = _vantage(soar, action, env)
            if not box:
                raise RetestError("no attacker container configured in the docker environment's probes")
            status, body, err = _send_docker(box, poc)
        else:
            status, body, err = _send_local(poc)
        result, detail = judge(poc, status=status, body=body, error=err)
        method = poc.source
    row = {"action_id": action_id, "finding_id": fid, "result": result, "method": method, "detail": detail,
           "poc": canonical(poc.to_dict() if poc else {}), "at": now()}
    soar.store.insert("retests", row)
    soar._audit("soar:retest", "virtual_patch_" + result, action["case_id"], action_id, finding_id=fid,
                method=method, detail=detail)
    stamp = re.sub(r"[^0-9TZ]", "", row["at"])   # one finding may be re-tested more than once
    soar._vault(action["case_id"], f"retest-{action_id}-{fid}-{stamp}.json", {**row, "poc": json.loads(row["poc"])},
                "soar:retest", "Red's PoC re-run after containment (virtual patch check)")
    return {**row, "poc": json.loads(row["poc"])}


def results(store, action_id: str) -> list[dict[str, Any]]:
    with store.conn() as c:
        c.executescript(RETEST_TABLE)
        rows = c.execute("SELECT * FROM retests WHERE action_id = ? ORDER BY at", (action_id,)).fetchall()
    return [{**dict(r), "poc": json.loads(r["poc"] or "{}")} for r in rows]
