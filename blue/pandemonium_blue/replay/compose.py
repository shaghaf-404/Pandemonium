"""Thin wrapper around ``docker compose`` for the Blue dev stack.

Commands are built as plain lists by pure functions, so tests can check them
without Docker, and run by :func:`run`, which is the only place that starts a
process.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Sequence

BLUE_DIR = Path(__file__).resolve().parents[2]
COMPOSE_FILE = BLUE_DIR / "docker-compose.yml"


class ComposeError(RuntimeError):
    """docker compose is missing or a command failed."""


@dataclass
class Compose:
    """Builds and runs ``docker compose`` commands for one project directory."""

    project_dir: Path = BLUE_DIR
    env: dict[str, str] = field(default_factory=dict)
    docker: str = "docker"

    @property
    def compose_file(self) -> Path:
        return self.project_dir / "docker-compose.yml"

    def base(self, profiles: Sequence[str] = ()) -> list[str]:
        cmd = [self.docker, "compose", "--project-directory", str(self.project_dir),
               "-f", str(self.compose_file)]
        for profile in profiles:
            cmd += ["--profile", profile]
        return cmd

    def run_service(self, service: str, args: Sequence[str], profiles: Sequence[str] = ("replay",),
                    entrypoint: str | None = None) -> list[str]:
        cmd = self.base(profiles) + ["run", "--rm", "--no-deps"]
        if entrypoint is not None:
            cmd += ["--entrypoint", entrypoint]
        return cmd + [service, *args]

    def full_env(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        env = dict(os.environ)
        env.update(self.env)
        if extra:
            env.update(extra)
        return env


def docker_available(docker: str = "docker") -> bool:
    """True when the docker CLI exists and the daemon answers."""
    if shutil.which(docker) is None:
        return False
    try:
        result = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"],
                                capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def run(cmd: Sequence[str], env: Mapping[str, str] | None = None, capture: bool = False,
        check: bool = True) -> subprocess.CompletedProcess:
    """Run a command, raising :class:`ComposeError` with its stderr on failure."""
    try:
        result = subprocess.run(list(cmd), env=dict(env) if env else None, text=True,
                                capture_output=capture)
    except FileNotFoundError as exc:
        raise ComposeError(f"{cmd[0]} not found; install Docker Desktop or Docker Engine") from exc
    if check and result.returncode != 0:
        detail = (result.stderr or "").strip()[-2000:] if capture else ""
        raise ComposeError(f"command failed ({result.returncode}): {' '.join(cmd)}\n{detail}".rstrip())
    return result
