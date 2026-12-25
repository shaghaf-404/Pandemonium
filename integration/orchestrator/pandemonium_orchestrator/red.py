"""Run Red as an external peer and read the verified finding JSON it writes.

Red is never imported or modified.  The orchestrator runs its normal CLI in
standalone mode so the orchestrator, not Red, owns the GRC POST and can attach
an idempotency key.  The command is a list (no shell) and every run is bounded
by a timeout.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


@dataclass
class RedRunResult:
    status: str
    returncode: int | None = None
    findings: list[dict] = field(default_factory=list)
    stdout_tail: str = ""
    stderr_tail: str = ""
    detail: str = ""


def command_list(value: str | Iterable[str] | None) -> list[str]:
    if value is None:
        return [sys.executable, "-m", "pandemonium_red.cli"]
    if isinstance(value, str):
        return shlex.split(value)
    return [str(item) for item in value]


def _tail(value: str, limit: int = 800) -> str:
    value = (value or "").strip()
    return value[-limit:]


class RedRunner:
    def __init__(
        self,
        command: str | Iterable[str] | None = None,
        *,
        target: str = "",
        asset_id: str = "WEB-01",
        out_dir: Path | str = "red-out",
        timeout: float = 60.0,
        extra_args: Iterable[str] = (),
        evasion_args: Iterable[str] = (),
        env: dict[str, str] | None = None,
    ) -> None:
        self.command = command_list(command)
        self.target = target.strip()
        self.asset_id = asset_id
        self.out_dir = Path(out_dir)
        self.timeout = max(1.0, float(timeout))
        self.extra_args = [str(item) for item in extra_args]
        self.evasion_args = [str(item) for item in evasion_args]
        self.env = dict(env or {})

    @property
    def configured(self) -> bool:
        return bool(self.target)

    def run(self, run_id: str, *, evade: bool = False) -> RedRunResult:
        if not self.target:
            return RedRunResult(status="skipped", detail="no --red-target configured")
        self.out_dir.mkdir(parents=True, exist_ok=True)
        run_dir = self.out_dir / f"{run_id}-{uuid.uuid4().hex[:8]}"
        run_dir.mkdir(parents=True, exist_ok=True)
        args = [
            *self.command,
            "webcheck",
            self.target,
            "--asset-id",
            self.asset_id,
            "--run-id",
            run_id,
            "--mode",
            "standalone",
            "--out",
            str(run_dir),
            *self.extra_args,
        ]
        if evade:
            args.extend(self.evasion_args)
        process_env = dict(os.environ)
        process_env.update(self.env)
        if evade:
            process_env["PANDEMO_EVADE"] = "1"
        try:
            completed = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
                env=process_env,
            )
        except subprocess.TimeoutExpired as exc:
            return RedRunResult(
                status="degraded",
                detail=f"Red timed out after {self.timeout:g}s",
                stdout_tail=_tail((exc.stdout or "") if isinstance(exc.stdout, str) else ""),
                stderr_tail=_tail((exc.stderr or "") if isinstance(exc.stderr, str) else ""),
            )
        except OSError as exc:
            return RedRunResult(status="degraded", detail=f"Red could not start: {exc}")

        findings, read_errors = self._read_findings(run_dir)
        status = "ok" if completed.returncode == 0 and not read_errors else "degraded"
        details: list[str] = []
        if completed.returncode != 0:
            details.append(f"Red exited {completed.returncode}")
        details.extend(read_errors)
        if not findings and completed.returncode == 0 and not read_errors:
            details.append("Red completed but wrote no finding JSON")
        detail = "; ".join(details)
        return RedRunResult(
            status=status,
            returncode=completed.returncode,
            findings=findings,
            stdout_tail=_tail(completed.stdout),
            stderr_tail=_tail(completed.stderr),
            detail=detail,
        )

    def _read_findings(self, directory: Path | None = None) -> tuple[list[dict], list[str]]:
        findings: list[dict] = []
        errors: list[str] = []
        directory = directory or self.out_dir
        if not directory.exists():
            return findings, errors
        for path in sorted(directory.glob("*.json")):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                errors.append(f"{path.name}: {exc}")
                continue
            if isinstance(document, dict) and isinstance(document.get("findings"), list):
                candidates = document["findings"]
            elif isinstance(document, dict) and "finding_id" in document:
                candidates = [document]
            elif isinstance(document, list):
                candidates = document
            else:
                errors.append(f"{path.name}: no finding array or finding object")
                continue
            findings.extend(item for item in candidates if isinstance(item, dict) and item.get("finding_id"))
        return findings, errors
