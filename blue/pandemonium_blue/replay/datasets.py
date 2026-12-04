"""Public datasets (CIC-IDS2017, UNSW-NB15) described in ``datasets/manifest.json``.

Blue never downloads them on its own: the sources need a form or a SharePoint
login, and the files are tens of gigabytes. This module finds what a teammate
has downloaded, checks it against the manifest and feeds it to the offline
replay with the right ``HOME_NET``.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from .compose import BLUE_DIR
from .runner import Replayer, ReplayResult, safe_name, sha256_file

MANIFEST = BLUE_DIR / "datasets" / "manifest.json"


def default_root() -> Path:
    return Path(os.environ.get("BLUE_DATASETS_DIR", BLUE_DIR / "var" / "datasets"))


@dataclass
class DatasetFile:
    dataset: str
    day: str
    path: Path
    expected_sha256: str = ""


@dataclass
class Dataset:
    id: str
    spec: dict[str, Any]
    root: Path

    @property
    def local_dir(self) -> Path:
        return self.root / self.spec["local_dir"]

    @property
    def home_net(self) -> list[str]:
        return list(self.spec.get("home_net", []))

    @property
    def days(self) -> list[str]:
        return [f["day"] for f in self.spec.get("files", [])]

    def files(self, day: str | None = None) -> Iterator[DatasetFile]:
        """Every local pcap that matches the manifest, in manifest then name order."""
        for entry in self.spec.get("files", []):
            if day and entry["day"] != day:
                continue
            for path in sorted(self.local_dir.glob(entry["pattern"])):
                if path.is_file():
                    yield DatasetFile(self.id, entry["day"], path, entry.get("sha256", ""))


def load_manifest(path: Path = MANIFEST) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load(dataset_id: str, root: Path | None = None, manifest: Path = MANIFEST) -> Dataset:
    data = load_manifest(manifest)["datasets"]
    if dataset_id not in data:
        raise KeyError(f"unknown dataset {dataset_id!r}; known: {', '.join(sorted(data))}")
    return Dataset(dataset_id, data[dataset_id], Path(root) if root else default_root())


def check(ds: Dataset, day: str | None = None, hash_files: bool = False) -> list[dict[str, Any]]:
    """One row per expected day: files found, bytes, and hash status."""
    rows = []
    for entry in ds.spec.get("files", []):
        if day and entry["day"] != day:
            continue
        found = [f for f in ds.files(entry["day"])]
        row: dict[str, Any] = {
            "day": entry["day"],
            "pattern": entry["pattern"],
            "files": len(found),
            "bytes": sum(f.path.stat().st_size for f in found),
            "hash": "not checked",
        }
        if hash_files and found:
            expected = entry.get("sha256", "")
            if len(found) == 1 and expected:
                actual = sha256_file(found[0].path)
                row["hash"] = "ok" if actual == expected else f"MISMATCH {actual}"
            else:
                row["hash"] = "computed: " + ", ".join(
                    f"{f.path.name}={sha256_file(f.path)[:16]}" for f in found[:5]
                ) + (" ..." if len(found) > 5 else "")
        rows.append(row)
    return rows


def replay(ds: Dataset, replayer: Replayer, day: str | None = None, ingest: bool = False,
           limit: int | None = None) -> list[ReplayResult]:
    """Offline replay of every local pcap of a dataset, one output folder per pcap."""
    results = []
    files = list(ds.files(day))
    if not files:
        raise FileNotFoundError(f"no pcaps for {ds.id}{' ' + day if day else ''} under {ds.local_dir}; "
                                f"run `pandemonium-blue datasets check {ds.id}`")
    for f in files[:limit] if limit else files:
        rel = f.path.relative_to(ds.local_dir).with_suffix("")
        name = f"{ds.id}/{f.day}/{safe_name(rel.as_posix())}"
        out = replayer.output_dir(ds.id, ingest) / f.day / safe_name(rel.as_posix())
        if (out / "replay.json").is_file():
            replayer._log(f"skip {name}: already replayed")
            continue
        results.append(replayer.offline(
            f.path, name=name, ingest=ingest, home_net=ds.home_net, out_dir=out,
            extra={"dataset": {"id": ds.id, "day": f.day, "labels_source": ds.spec.get("labels_source")}},
        ))
    return results
