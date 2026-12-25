"""`pandemo lab` — bring the deliberately-vulnerable victim lab up in Docker.

The native tool orchestrates Docker: `lab up` pulls one prebuilt image from the
registry and publishes the victim apps on 127.0.0.1, so every engine command
(`webcheck`, `apicheck`, `accesscheck`, `llmcheck`) can attack them locally.

Docker must already be installed on the host — this does not contain a Docker
engine, it drives the one on the machine. If Docker is missing, `lab up` says so
and stops instead of failing obscurely.
"""
from __future__ import annotations

import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

PROJECT = "pandemo-lab"
COMPOSE = Path(__file__).resolve().parent / "lab" / "compose.yaml"

# label, localhost URL, tcp port
_TARGETS = [
    ("web     Web & Session", "http://127.0.0.1:3000/", 3000),
    ("api     Mobile / API", "http://127.0.0.1:8090/", 8090),
    ("access  Access Control", "http://127.0.0.1:8080/", 8080),
    ("llm     AI / RAG", "http://127.0.0.1:8081/", 8081),
]


def _compose_cmd() -> list[str] | None:
    """Return the docker-compose invocation available on this host, or None."""
    if shutil.which("docker"):
        try:
            subprocess.run(["docker", "compose", "version"],
                           capture_output=True, check=True)
            return ["docker", "compose"]
        except (subprocess.CalledProcessError, OSError):
            pass
    if shutil.which("docker-compose"):
        return ["docker-compose"]
    return None


def _require_compose() -> list[str]:
    cmd = _compose_cmd()
    if cmd is None:
        print("  Docker was not found on this machine.")
        print("  `pandemo` drives Docker, it does not contain it — install Docker")
        print("  Engine (with the Compose plugin) and run `pandemo lab up` again:")
        print("      https://docs.docker.com/engine/install/")
        raise SystemExit(3)
    return cmd


def _base(cmd: list[str]) -> list[str]:
    return [*cmd, "-p", PROJECT, "-f", str(COMPOSE)]


def _port_open(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


def _http_responds(url: str, timeout: float = 2.0) -> bool:
    """True once the app behind *url* answers an HTTP request with any status.

    An open TCP port is not enough: a container can accept connections a moment
    before the app inside is ready to serve, so the first request gets reset.
    We treat the victim as ready only once it returns an HTTP response (a 404 at
    the API root counts — the app is serving), which clears that race before
    `lab up` returns and the first engine run connects.
    """
    try:
        urllib.request.urlopen(urllib.request.Request(url, method="GET"),
                               timeout=timeout).close()
        return True
    except urllib.error.HTTPError:
        return True  # got an HTTP status back — the app is up and serving
    except (urllib.error.URLError, OSError):
        return False


def _wait_ready(timeout: float = 45.0) -> bool:
    deadline = time.time() + timeout
    urls = [u for _, u, _ in _TARGETS]
    while time.time() < deadline:
        if all(_http_responds(u) for u in urls):
            return True
        time.sleep(1)
    return False


def up() -> int:
    cmd = _require_compose()
    print("  starting the victim lab (pulling the image if needed)…")
    result = subprocess.run([*_base(cmd), "up", "-d", "--pull", "missing"])
    if result.returncode != 0:
        print("  could not start the lab — see the Docker output above.")
        return result.returncode
    if _wait_ready():
        print("  lab is up. the victims are live on localhost:")
    else:
        print("  lab started, but some victims are still coming up. try `pandemo lab status`.")
    print("      pandemo webcheck    http://127.0.0.1:3000/")
    print("      pandemo apicheck    http://127.0.0.1:8090/")
    print("      pandemo accesscheck http://127.0.0.1:8080/ --config <identities.json>")
    print("      pandemo llmcheck    --fixture vulnerable-chatbot   (or http://127.0.0.1:8081/)")
    print("  stop it with:  pandemo lab down")
    return 0


def down() -> int:
    cmd = _require_compose()
    result = subprocess.run([*_base(cmd), "down"])
    print("  lab stopped." if result.returncode == 0
          else "  could not stop the lab — see the Docker output above.")
    return result.returncode


def status() -> int:
    cmd = _require_compose()
    subprocess.run([*_base(cmd), "ps"])
    print("  reachability on localhost:")
    for label, url, port in _TARGETS:
        print(f"      {'up  ' if _port_open(port) else 'down'}  {label:<22} {url}")
    return 0


def run(action: str) -> int:
    return {"up": up, "down": down, "status": status}[action]()
