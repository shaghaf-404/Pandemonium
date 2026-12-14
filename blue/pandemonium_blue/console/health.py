"""Live health of every Blue service, for the console and the launcher.

Each check returns (component, state, detail) where state is ``up``,
``down`` or ``off`` (not started, which is fine when that part was not
asked for). Checks run in parallel with short timeouts and the result is
cached for a few seconds, so a page reload never waits on a dead service
for long.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from ..replay.compose import BLUE_DIR

TELEMETRY_PROJECT = "pandemonium-blue"
SOARLAB_PROJECT = "pandemonium-soarlab"
TELEMETRY_SERVICES = ("wazuh.manager", "wazuh.indexer", "wazuh.dashboard", "sensor-tap", "suricata", "zeek")
SOARLAB_SERVICES = ("fw", "attacker", "web", "ai01", "ws01", "ws02", "dc01", "soc")
CACHE_SEC = 8.0

_last: tuple[float, list[dict[str, Any]]] | None = None


def _run(argv: list[str], timeout: float = 6.0) -> tuple[int, str]:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
        return r.returncode, (r.stdout or r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)


def _tcp(port: int, host: str = "127.0.0.1", timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def docker_engine() -> dict[str, Any]:
    code, out = _run(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=8)
    return _row("Docker engine", "platform", "up" if code == 0 and out else "down",
                f"server {out}" if code == 0 else "Docker Desktop is not running")


def compose_containers(project: str) -> dict[str, dict[str, str]]:
    code, out = _run(["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={project}",
                      "--format", "{{.Label \"com.docker.compose.service\"}}\t{{.State}}\t{{.Status}}"])
    rows = {}
    if code == 0:
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) == 3:
                rows[parts[0]] = {"state": parts[1], "status": parts[2]}
    return rows


def _row(name: str, group: str, state: str, detail: str, url: str | None = None) -> dict[str, Any]:
    return {"name": name, "group": group, "state": state, "detail": detail, "url": url}


def _containers(project: str, services: tuple[str, ...], group: str) -> list[dict[str, Any]]:
    found = compose_containers(project)
    rows = []
    for svc in services:
        c = found.get(svc)
        if c is None:
            rows.append(_row(svc, group, "off", "not started"))
        else:
            rows.append(_row(svc, group, "up" if c["state"] == "running" else "down", c["status"]))
    return rows


def in_docker() -> bool:
    """True inside the compose `soc` services (no Docker CLI there; services are reached by name)."""
    return os.environ.get("BLUE_IN_DOCKER") == "1"


def _indexer_addr() -> tuple[str, int]:
    from urllib.parse import urlparse
    u = urlparse(os.environ.get("WAZUH_INDEXER_URL") or "https://127.0.0.1:9200")
    return u.hostname or "127.0.0.1", u.port or 9200


def wazuh_indexer() -> dict[str, Any]:
    host, port = _indexer_addr()
    if not _tcp(port, host):
        return _row("Wazuh indexer API", "telemetry", "off", f"{host}:{port} closed")
    try:
        from ..collect import WazuhIndexer
        idx = WazuhIndexer.from_env(BLUE_DIR / "configs" / "wazuh" / "certs" / "root-ca.pem")
        idx.timeout = 3.0
        h = idx.health()
        status = h.get("status", "?")
        return _row("Wazuh indexer API", "telemetry", "up" if status in ("green", "yellow") else "down",
                    f"cluster {status}, {h.get('number_of_nodes', '?')} node(s)")
    except Exception as exc:   # a reachable port with a bad answer is still a failure to show
        return _row("Wazuh indexer API", "telemetry", "down", str(exc)[:120])


def wazuh_dashboard() -> dict[str, Any]:
    port = int(os.environ.get("WAZUH_DASHBOARD_PORT", "8443"))
    ok = _tcp(port)
    return _row("Wazuh dashboard", "telemetry", "up" if ok else "off", f"https://127.0.0.1:{port}" if ok else f"port {port} closed",
                f"https://127.0.0.1:{port}" if ok else None)


def ollama() -> dict[str, Any]:
    from ..triage.ollama import DEFAULT_MODEL, default_host
    host = default_host()
    try:
        with urllib.request.urlopen(host + "/api/version", timeout=2) as r:
            ver = json.loads(r.read().decode()).get("version")
        with urllib.request.urlopen(host + "/api/tags", timeout=3) as r:
            models = [m.get("name") for m in json.loads(r.read().decode()).get("models", [])]
    except (OSError, ValueError):
        return _row("Ollama (LLM triage)", "triage", "off", f"not answering at {host}")
    has = DEFAULT_MODEL in models
    return _row("Ollama (LLM triage)", "triage", "up" if has else "down",
                f"v{ver}, {DEFAULT_MODEL} {'loaded' if has else 'missing: run pandemonium-blue triage setup'}")


def sensor_freshness() -> dict[str, Any]:
    """Informational (its own group): sensors only write when traffic crosses the tap."""
    eve = BLUE_DIR / "var" / "suricata" / "eve.json"
    try:
        age = time.time() - eve.stat().st_mtime
    except OSError:
        return _row("Live sensor output", "sensors", "off", "var/suricata/eve.json not written yet")
    mins = age / 60
    return _row("Live sensor output", "sensors", "up" if mins < 15 else "off",
                f"eve.json last written {mins:,.0f} min ago" if mins < 2880 else f"eve.json last written {mins / 1440:,.0f} days ago")


def case_watcher() -> dict[str, Any]:
    """Informational: the watcher writes var/soar/watch.json after every poll."""
    states = list((BLUE_DIR / "var" / "soar").glob("watch*.json"))
    try:
        age = time.time() - max(p.stat().st_mtime for p in states)
    except (OSError, ValueError):
        return _row("Case watcher", "sensors", "off", "not started (pandemonium-blue soar watch)")
    if age < 180:
        return _row("Case watcher", "sensors", "up", f"last poll {age:,.0f} s ago")
    return _row("Case watcher", "sensors", "off", f"last poll {age / 60:,.0f} min ago")


def check_all(force: bool = False) -> list[dict[str, Any]]:
    global _last
    now = time.time()
    if _last and not force and now - _last[0] < CACHE_SEC:
        return _last[1]
    with ThreadPoolExecutor(max_workers=6) as pool:
        host = not in_docker()   # the Docker CLI and loopback ports only exist on the host
        futs = ([pool.submit(docker_engine), pool.submit(_containers, TELEMETRY_PROJECT, TELEMETRY_SERVICES, "telemetry")]
                if host else [])
        futs.append(pool.submit(wazuh_indexer))
        if host:
            futs += [pool.submit(wazuh_dashboard),
                     pool.submit(_containers, SOARLAB_PROJECT, SOARLAB_SERVICES, "containment lab")]
        futs += [pool.submit(ollama), pool.submit(sensor_freshness), pool.submit(case_watcher)]
        rows: list[dict[str, Any]] = []
        for f in futs:
            r = f.result()
            rows.extend(r if isinstance(r, list) else [r])
    _last = (now, rows)
    return rows


def summary(rows: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for r in rows:
        g = out.setdefault(r["group"], {"up": 0, "down": 0, "off": 0})
        g[r["state"]] += 1
    return out


def write_state(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"checked": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "checks": rows}, indent=2),
                    encoding="utf-8")
