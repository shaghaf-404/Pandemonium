"""Evidence vault: one folder per incident, every file hashed, chain of custody.

``var/soar/vault/<incident>/`` holds the incident, its detections, the raw
evidence events, the triage record (marked ``ai_inferred``) and, as the case
moves on, one record per containment step with the exact calls sent and the
responses. ``custody.jsonl`` lists every file as it was added, with its
SHA-256, who added it, when, the audit-log head at that moment, and the hash
of the custody line before it, so a file swapped, edited or removed later
shows up in ``vault verify``. Files are made read-only once written.

On the lab this folder lives on CTRL-BLUE (out-of-band), which no lab host can
reach; here it is a local folder.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from .store import GENESIS, canonical, now

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Vault:
    def __init__(self, root: Path | str):
        self.root = Path(root)

    def folder(self, case_id: str) -> Path:
        if not SAFE_NAME.fullmatch(case_id):
            raise ValueError(f"bad case id for the vault: {case_id!r}")
        return self.root / case_id

    def _custody(self, case_id: str) -> Path:
        return self.folder(case_id) / "custody.jsonl"

    def entries(self, case_id: str) -> list[dict[str, Any]]:
        p = self._custody(case_id)
        if not p.exists():
            return []
        return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]

    def add(self, case_id: str, name: str, content: Any, actor: str, audit_head: dict[str, Any] | None = None,
            note: str = "") -> dict[str, Any]:
        """Write one evidence file (never overwriting) and append its custody line."""
        if not SAFE_NAME.fullmatch(name) or name == "custody.jsonl":
            raise ValueError(f"bad evidence file name: {name!r}")
        folder = self.folder(case_id)
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / name
        if path.exists():
            raise FileExistsError(f"{path} is already in the vault; evidence is never overwritten")
        if isinstance(content, bytes):
            data = content
        elif isinstance(content, str):
            data = content.encode("utf-8")
        elif name.endswith(".jsonl"):
            data = "".join(canonical(r) + "\n" for r in content).encode("utf-8")
        else:
            data = (json.dumps(content, indent=2, sort_keys=True, default=str) + "\n").encode("utf-8")
        path.write_bytes(data)
        os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
        prior = self.entries(case_id)
        prev = prior[-1]["line_hash"] if prior else GENESIS
        line = {"n": len(prior) + 1, "file": name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
                "added_at": now(), "added_by": actor, "note": note,
                "audit_head": audit_head or {}, "prev_line_hash": prev}
        line["line_hash"] = hashlib.sha256((prev + canonical(line)).encode()).hexdigest()
        with open(self._custody(case_id), "a", encoding="utf-8") as f:
            f.write(canonical(line) + "\n")
        return line

    def verify(self, case_id: str) -> dict[str, Any]:
        folder = self.folder(case_id)
        problems, prev = [], GENESIS
        lines = self.entries(case_id)
        for line in lines:
            body = {k: v for k, v in line.items() if k != "line_hash"}
            if line.get("prev_line_hash") != prev:
                problems.append(f"custody line {line.get('n')}: chain broken")
            if hashlib.sha256((prev + canonical(body)).encode()).hexdigest() != line.get("line_hash"):
                problems.append(f"custody line {line.get('n')}: line edited")
            prev = line.get("line_hash", "")
            f = folder / line["file"]
            if not f.exists():
                problems.append(f"{line['file']}: missing")
            elif sha256_file(f) != line["sha256"]:
                problems.append(f"{line['file']}: SHA-256 does not match custody (changed after it was sealed)")
        listed = {line["file"] for line in lines} | {"custody.jsonl"}
        for f in folder.glob("*") if folder.exists() else []:
            if f.name not in listed:
                problems.append(f"{f.name}: in the folder but not in custody (added outside SOAR)")
        return {"case_id": case_id, "files": len(lines), "ok": not problems and bool(lines), "problems": problems}

    def cases(self) -> list[str]:
        return sorted(p.name for p in self.root.glob("*") if p.is_dir()) if self.root.exists() else []
