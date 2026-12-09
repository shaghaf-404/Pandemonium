"""MITRE ATT&CK Enterprise as a small knowledge base for the triage RAG index.

The source is MITRE's own STIX 2.1 bundle, pinned to one release so a rerun
reads the same pages:

    https://github.com/mitre-attack/attack-stix-data  (enterprise-attack-<version>.json)

``build_kb`` keeps what an analyst reads on a technique page: id, name,
tactics, platforms, the description and the detection notes (from the
technique itself on old releases, from its detection strategies and
analytics on v18 and later). Revoked and deprecated techniques are dropped.
Citations and markdown links are stripped so the text is plain.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Iterable

from ..replay.compose import BLUE_DIR

ATTACK_VERSION = "20.1"
ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack-{version}.json")
ATTACK_DIR = BLUE_DIR / "var" / "triage" / "attack"
KB_FILE = ATTACK_DIR / "techniques.jsonl"

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_CITATION = re.compile(r"\(Citation:[^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_CODE = re.compile(r"</?code>")
_WS = re.compile(r"\s+")


def clean_text(text: str | None) -> str:
    text = _CITATION.sub("", text or "")
    text = _MD_LINK.sub(r"\1", text)
    text = _CODE.sub("", text)
    return _WS.sub(" ", text).strip()


def parent_of(technique_id: str) -> str:
    return technique_id.split(".")[0]


def _external_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def stix_path(version: str = ATTACK_VERSION) -> Path:
    return ATTACK_DIR / f"enterprise-attack-{version}.json"


def download(version: str = ATTACK_VERSION, dest: Path | None = None, *, quiet: bool = False) -> Path:
    """Fetch the pinned STIX bundle (about 55 MB), resuming a partial file."""
    dest = dest or stix_path(version)
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = ATTACK_URL.format(version=version)
    part = dest.with_suffix(".part")
    if dest.is_file():
        return dest
    have = part.stat().st_size if part.exists() else 0
    req = urllib.request.Request(url, headers={"Range": f"bytes={have}-"} if have else {})
    with urllib.request.urlopen(req, timeout=120) as resp:
        if have and resp.status != 206:
            have = 0
        total = have + int(resp.headers.get("Content-Length") or 0)
        mode = "ab" if have else "wb"
        t0, got, last = time.time(), have, 0.0
        with part.open(mode) as fh:
            while chunk := resp.read(1 << 16):
                fh.write(chunk)
                got += len(chunk)
                if not quiet and time.time() - last > 2:
                    last = time.time()
                    rate = (got - have) / 1024 / max(time.time() - t0, 0.1)
                    print(f"  ATT&CK {got / 1048576:6.1f}/{total / 1048576:.1f} MB  {rate:5.0f} KB/s", flush=True)
    part.replace(dest)
    return dest


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _live(obj: dict[str, Any]) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def techniques_from_bundle(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    objs = [o for o in bundle.get("objects", []) if _live(o)]
    by_ref = {o["id"]: o for o in objs}
    techniques: dict[str, dict[str, Any]] = {}
    for o in objs:
        if o.get("type") != "attack-pattern":
            continue
        tid = _external_id(o)
        if not tid or not TECHNIQUE_RE.match(tid):
            continue
        techniques[o["id"]] = {
            "id": tid, "name": o.get("name", ""),
            "tactics": sorted({p["phase_name"] for p in o.get("kill_chain_phases") or []
                               if p.get("kill_chain_name") == "mitre-attack"}),
            "platforms": sorted(o.get("x_mitre_platforms") or []),
            "data_sources": sorted(o.get("x_mitre_data_sources") or []),
            "description": clean_text(o.get("description")),
            "detection": clean_text(o.get("x_mitre_detection")),
            "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")),
        }
    # v18 and later: detection lives in x-mitre-detection-strategy objects that
    # "detect" a technique and point at analytics with their own descriptions.
    for rel in objs:
        if rel.get("type") != "relationship" or rel.get("relationship_type") != "detects":
            continue
        tech = techniques.get(rel.get("target_ref"))
        strat = by_ref.get(rel.get("source_ref"))
        if not tech or not strat:
            continue
        parts = [clean_text(strat.get("description"))]
        for aref in strat.get("x_mitre_analytic_refs") or []:
            analytic = by_ref.get(aref)
            if analytic:
                parts.append(clean_text(analytic.get("description")))
        extra = " ".join(p for p in parts if p)
        if extra and extra not in tech["detection"]:
            tech["detection"] = (tech["detection"] + " " + extra).strip()
    out = sorted(techniques.values(), key=lambda t: t["id"])
    names = {t["id"]: t["name"] for t in out}
    for t in out:
        if t["is_subtechnique"]:
            parent = names.get(parent_of(t["id"]))
            t["parent_name"] = parent
    return out


def build_kb(stix: Path | None = None, out: Path = KB_FILE, *, version: str = ATTACK_VERSION) -> dict[str, Any]:
    stix = stix or stix_path(version)
    bundle = json.loads(stix.read_text(encoding="utf-8"))
    techniques = techniques_from_bundle(bundle)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for t in techniques:
            fh.write(json.dumps(t, ensure_ascii=False) + "\n")
    meta = {"version": version, "stix": stix.name, "stix_sha256": sha256(stix), "techniques": len(techniques),
            "subtechniques": sum(t["is_subtechnique"] for t in techniques)}
    out.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta


def load_kb(path: Path = KB_FILE) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"{path} is missing: run `pandemonium-blue triage setup` (or `triage index`) first")
    kb = {}
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            t = json.loads(line)
            kb[t["id"]] = t
    return kb


def kb_meta(path: Path = KB_FILE) -> dict[str, Any]:
    meta = path.with_suffix(".meta.json")
    return json.loads(meta.read_text(encoding="utf-8")) if meta.is_file() else {}


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit]
    end = cut.rfind(". ")
    return cut[:end + 1] if end > limit // 2 else cut.rsplit(" ", 1)[0] + " ..."


def full_name(t: dict[str, Any]) -> str:
    return t["name"] if not t.get("parent_name") else f"{t['parent_name']}: {t['name']}"


def page(t: dict[str, Any], what: int = 260, detect: int = 180) -> dict[str, Any]:
    """The technique as the LLM sees it: the start of the description and of the detection notes."""
    text = _clip(t["description"], what)
    if t.get("detection"):
        text = f"{text} Detection: {_clip(t['detection'], detect)}"
    return {"technique_id": t["id"], "name": full_name(t), "tactics": t["tactics"], "text": text}


def main(argv: Iterable[str] | None = None) -> int:  # pragma: no cover - manual helper
    path = download()
    print(json.dumps(build_kb(path), indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
