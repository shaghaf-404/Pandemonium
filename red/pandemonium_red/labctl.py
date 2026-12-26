"""`pandemo lab` — bring the deliberately-vulnerable victim lab up in Docker.

The native tool orchestrates Docker: `lab up` pulls one prebuilt image from the
registry and publishes the victim apps on 127.0.0.1, so every engine command
(`webcheck`, `apicheck`, `accesscheck`, `llmcheck`) can attack them locally.

Docker must already be installed on the host — this does not contain a Docker
engine, it drives the one on the machine. If Docker is missing, `lab up` says so
and stops instead of failing obscurely.
"""
from __future__ import annotations

import json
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
    ("book    Access Control / SDCT", "http://127.0.0.1:8097/", 8097),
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
    print("      pandemo accesscheck http://127.0.0.1:8097/ --config <sdct.json> --strategy sdct")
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


_LAB_IDENTITIES = {
    "login_url": "http://127.0.0.1:8080/login",
    "accounts": [
        {"username": "alice", "password": "alice-lab-pass", "role": "user",  "owns": ["1001"]},
        {"username": "bob",   "password": "bob-lab-pass",   "role": "user",  "owns": ["1002", "2000"]},
        {"username": "admin", "password": "admin-lab-pass", "role": "admin", "owns": ["9001"]},
    ],
    "objects": [{
        "name": "alice-resource",
        "template": "http://127.0.0.1:8080/resource/{object_id}",
        "object_id": "1001", "own_object_id": "1002",
        "owner": "alice", "attacker": "bob",
    }],
}

# SDCT config for the booking-workflow victim (book-01, :8097). It carries only
# the synthetic identities and opts in to SDCT; the engine discovers the booking
# workflow from the OpenAPI the victim serves, so no probes are hand-written.
_LAB_SDCT = {
    "login_url": "http://127.0.0.1:8097/login",
    "sdct": True,
    "accounts": [
        {"username": "alice", "password": "alice-lab-pass", "role": "user"},
        {"username": "bob",   "password": "bob-lab-pass",   "role": "user"},
        {"username": "admin", "password": "admin-lab-pass", "role": "operator"},
    ],
}


def configs(dest: str = ".") -> int:
    """Write ready-to-run lab config files into *dest* so a pip install alone is
    enough to attack every victim: synthetic access identities, plus a Mobile/API
    config with its OpenAPI/traffic copied alongside and referenced by absolute
    path (so `apicheck` runs from any directory)."""
    from .paths import assets_root

    base = assets_root()
    out = Path(dest).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    written = []

    ident = out / "lab-identities.json"
    ident.write_text(json.dumps(_LAB_IDENTITIES, indent=2) + "\n", encoding="utf-8")
    written.append(ident.name)

    sdct = out / "lab-sdct.json"
    sdct.write_text(json.dumps(_LAB_SDCT, indent=2) + "\n", encoding="utf-8")
    written.append(sdct.name)

    example = base / "fixtures" / "api" / "config_mobile.example.json"
    if example.is_file():
        cfg = json.loads(example.read_text(encoding="utf-8"))
        for key in ("openapi", "traffic"):
            resolved = []
            for rel in cfg.get(key, []) or []:
                src = base / rel
                if not src.is_file():
                    src = base / "fixtures" / "api" / Path(rel).name
                if src.is_file():
                    dst = out / Path(rel).name
                    shutil.copyfile(src, dst)
                    resolved.append(str(dst))
            cfg[key] = resolved
        api = out / "lab-api.json"
        api.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        written.append(api.name)

    print(f"  wrote lab configs to {out}:")
    for name in written:
        print(f"      {name}")
    print("  now attack the lab with:")
    print(f"      pandemo accesscheck http://127.0.0.1:8080/ --config {out / 'lab-identities.json'}")
    print(f"      pandemo accesscheck http://127.0.0.1:8097/ --config {out / 'lab-sdct.json'} "
          f"--strategy sdct")
    if (out / "lab-api.json").is_file():
        print(f"      pandemo apicheck    http://127.0.0.1:8090/ --config {out / 'lab-api.json'}")
    return 0


def run(action: str, dest: str = ".") -> int:
    if action == "configs":
        return configs(dest)
    return {"up": up, "down": down, "status": status}[action]()
