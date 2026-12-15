"""The Docker containment lab: start, stop, check (``pandemonium-blue soar lab up|down|status``).

Secrets for the lab (the AI-01 admin token and the directory users'
password) are random per machine, written once to ``var/soar/lab.env`` and
never committed. SOAR reads the token from the environment like any other
credential.
"""
from __future__ import annotations

import os
import secrets
import subprocess
from pathlib import Path

from ..replay.compose import BLUE_DIR

COMPOSE = BLUE_DIR / "docker" / "soarlab" / "compose.yml"
ENV_FILE = BLUE_DIR / "var" / "soar" / "lab.env"
PROJECT = "pandemonium-soarlab"
CONTAINERS = ["fw", "attacker", "web", "ai01", "ws01", "ws02", "dc01", "soc"]


def lab_env(create: bool = True) -> dict[str, str]:
    if not ENV_FILE.exists():
        if not create:
            return {}
        ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
        ENV_FILE.write_text(f"SOARLAB_AI_TOKEN={secrets.token_urlsafe(24)}\n"
                            f"SOARLAB_USER_PASSWORD=Lab-{secrets.token_urlsafe(12)}\n", encoding="utf-8")
    out = {}
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def export_env() -> None:
    """Put the lab's secrets into this process's environment for the adapters."""
    for k, v in lab_env(create=False).items():
        os.environ.setdefault(k, v)


def _compose(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    env = {**os.environ, **lab_env()}
    return subprocess.run(["docker", "compose", "-f", str(COMPOSE), *args], env=env, text=True,
                          capture_output=True, check=check, encoding="utf-8", errors="replace")


def up(build: bool = True) -> str:
    r = _compose("up", "-d", *(["--build"] if build else []), "--force-recreate")
    return (r.stdout + r.stderr).strip()


def down() -> str:
    r = _compose("down", "-t", "1", check=False)
    return (r.stdout + r.stderr).strip()


def container(name: str) -> str:
    return f"{PROJECT}-{name}-1"


def running() -> dict[str, bool]:
    r = subprocess.run(["docker", "ps", "--filter", f"name={PROJECT}", "--format", "{{.Names}}"],
                       capture_output=True, text=True)
    names = set(r.stdout.split())
    return {c: container(c) in names for c in CONTAINERS}


def dexec(name: str, *argv: str, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "exec", container(name), *argv], capture_output=True, text=True,
                          timeout=timeout, encoding="utf-8", errors="replace")


def logs(name: str, since: str | None = None) -> str:
    args = ["docker", "logs", *(["--since", since] if since else []), container(name)]
    r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout + r.stderr


def status() -> list[tuple[str, bool, str]]:
    """(check, ok, detail) for the lab's paths, before any containment."""
    state = running()
    rows = [(f"container {c}", ok, container(c)) for c, ok in state.items()]
    if not all(state.values()):
        return rows
    probes = [
        ("attacker -> web", ["attacker", "curl", "-s", "-o", "/dev/null", "--max-time", "3", "--fail", "http://172.30.97.10/"]),
        ("attacker -> dc01 ssh", ["attacker", "nc", "-z", "-w", "3", "172.30.94.10", "22"]),
        ("ws01 -> web", ["ws01", "curl", "-s", "-o", "/dev/null", "--max-time", "3", "--fail", "http://172.30.97.10/"]),
        ("soc -> ai01", ["soc", "curl", "-s", "-o", "/dev/null", "--max-time", "3", "--fail", "http://172.30.97.20:8080/"]),
        ("ws01 implant running", ["ws01", "pgrep", "-x", "beacon"]),
    ]
    for label, argv in probes:
        r = dexec(argv[0], *argv[1:])
        rows.append((label, r.returncode == 0, (r.stdout + r.stderr).strip()[:80]))
    r = dexec("attacker", "curl", "-s", "-o", "/dev/null", "--max-time", "3", "http://1.1.1.1/")
    rows.append(("no route out of the lab", r.returncode != 0, f"curl exit {r.returncode}"))
    return rows
