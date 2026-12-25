from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from helpers import ROOT


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_health(url: str, process: subprocess.Popen, log: Path, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"GRC exited early:\n{log.read_text(encoding='utf-8', errors='replace')}")
        try:
            with urllib.request.urlopen(url + "/api/v1/health", timeout=0.5) as response:
                if response.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"GRC did not become healthy:\n{log.read_text(encoding='utf-8', errors='replace')}")


@pytest.fixture()
def grc_server(tmp_path):
    """A real local GRC process on an ephemeral loopback port."""
    port = _free_port()
    db = tmp_path / "grc.sqlite3"
    log = tmp_path / "grc.log"
    with log.open("wb") as handle:
        process = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "grc" / "server.py"),
                "--db",
                str(db),
                "--port",
                str(port),
                "--host",
                "127.0.0.1",
                "--no-seed",
            ],
            cwd=str(ROOT),
            stdout=handle,
            stderr=subprocess.STDOUT,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
    try:
        _wait_health(f"http://127.0.0.1:{port}", process, log)
        yield f"http://127.0.0.1:{port}"
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
