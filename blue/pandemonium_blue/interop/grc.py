"""GRC's REST API from Blue's side (SRS M01-02 API-01, M01-05 API-04, A-04, E08-01).

Two modes, as SRS assumption A-04 asks:

* **Integrated**: ``PANDEMONIUM_GRC_URL`` is set (in the environment or in
  ``var/soar/range.env``). Blue GETs ``/api/v1/assets/profile`` and POSTs each
  finished incident to ``/api/v1/incidents``.
* **Standalone**: no URL. Asset profiles come from the last cache, then from
  ``configs/assets/lab-assets.json``; incidents are written to the outbox
  file only, exactly as they would be sent.

Failure handling (E08-01):

* GRC down, a timeout or a 5xx: the incident goes to ``var/grc/outbox.jsonl``
  and is sent again, in order, by :meth:`GrcClient.flush` (``pandemonium-blue
  grc flush``, and before every new send).
* 401 or 403 (GRC wants Blue's service token, or a different one): queued as
  well, because the setting is wrong and not the record.
* 422 or 400 (GRC's schema check refused it) or 409 (GRC already holds a
  different record under that id): the incident is parked in
  ``var/grc/rejected.jsonl`` with GRC's reason and never retried blindly.
* 200 on a resend is GRC saying "already have exactly this": counted as
  delivered, so a replay is safe (idempotent on ``incident_id``).
* Asset profiles fall back to the last good copy (marked stale with its age)
  when GRC cannot be reached.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..replay.compose import BLUE_DIR

VAR = BLUE_DIR / "var" / "grc"
ASSETS_FILE = BLUE_DIR / "configs" / "assets" / "lab-assets.json"
URL_ENV = "PANDEMONIUM_GRC_URL"
#: Blue's service token (``svc-blue``) for a GRC with sign-in. Optional; never logged or written to a file.
TOKEN_ENV = "PANDEMONIUM_GRC_TOKEN"
#: SRS criticality tiers 1 to 4 and the names in contracts/schemas/common.schema.json.
TIER_BY_LEVEL = {1: "critical", 2: "high", 3: "medium", 4: "low"}
LEVEL_BY_TIER = {v: k for k, v in TIER_BY_LEVEL.items()}
KPI_COLS = ["exercise_run_id", "incident_id", "asset_id", "criticality_tier", "severity", "mitre_techniques",
            "explanation", "containment_action", "residual_status", "approved_by", "mttd_sec", "mttc_sec", "mttr_sec",
            "retested_findings", "retest", "risk_before", "risk_after"]
RETRY_STATUSES = {408, 429, 500, 502, 503, 504}
AUTH_STATUSES = {401, 403}


class GrcError(RuntimeError):
    pass


def grc_url() -> str | None:
    """GRC's base URL, or None for standalone mode."""
    if URL_ENV not in os.environ:
        from ..soar.config import load_secrets
        load_secrets()
    url = (os.environ.get(URL_ENV) or "").strip().rstrip("/")
    return url or None


def grc_token() -> str | None:
    """Blue's GRC service token, or None when GRC runs without sign-in."""
    if TOKEN_ENV not in os.environ:
        from ..soar.config import load_secrets
        load_secrets()
    return (os.environ.get(TOKEN_ENV) or "").strip() or None


def tier_level(tier: str | None) -> int | None:
    return LEVEL_BY_TIER.get(str(tier or "").lower())


def normalize_profile(p: dict[str, Any]) -> dict[str, Any]:
    """One asset profile with both the tier name and the SRS's numeric level, checked to agree."""
    a = dict(p)
    level = a.get("criticality_level")
    tier = str(a.get("criticality_tier") or "").lower() or None
    if level is not None:
        try:
            level = int(level)
        except (TypeError, ValueError):
            raise GrcError(f"{a.get('asset_id')}: criticality_level {level!r} is not 1 to 4") from None
        if level not in TIER_BY_LEVEL:
            raise GrcError(f"{a.get('asset_id')}: criticality_level {level} is not 1 to 4")
        if tier and TIER_BY_LEVEL[level] != tier:
            raise GrcError(f"{a.get('asset_id')}: criticality_level {level} does not match criticality_tier {tier}")
        tier = TIER_BY_LEVEL[level]
    if tier:
        a["criticality_tier"] = tier
        a["criticality_level"] = LEVEL_BY_TIER.get(tier)
    return a


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _digest(record: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(record, sort_keys=True, allow_nan=False).encode()).hexdigest()[:16]


@dataclass
class Delivery:
    """What happened to one incident."""
    incident_id: str
    status: str            # delivered | duplicate | queued | rejected | conflict | standalone
    http: int | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"incident_id": self.incident_id, "status": self.status, "http": self.http, "detail": self.detail}


@dataclass
class GrcClient:
    base_url: str | None = None
    timeout: float = 5.0
    state_dir: Path = VAR
    token: str | None = field(default=None, repr=False)
    #: Test seam: ``opener(request, timeout)`` like ``urllib.request.urlopen``.
    opener: Callable[..., Any] = field(default=urllib.request.urlopen, repr=False)

    def __post_init__(self):
        self.state_dir = Path(self.state_dir)
        if self.base_url:
            self.base_url = self.base_url.rstrip("/")

    @classmethod
    def from_env(cls, **kw) -> "GrcClient":
        return cls(base_url=grc_url(), token=grc_token(), **kw)

    @property
    def standalone(self) -> bool:
        return not self.base_url

    # ------------------------------------------------------------------ files

    @property
    def outbox(self) -> Path:
        return self.state_dir / "outbox.jsonl"

    @property
    def rejected_file(self) -> Path:
        return self.state_dir / "rejected.jsonl"

    @property
    def sent_file(self) -> Path:
        return self.state_dir / "sent.jsonl"

    @property
    def cache_file(self) -> Path:
        return self.state_dir / "assets-cache.json"

    def _append(self, path: Path, row: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, sort_keys=True) + "\n")

    @staticmethod
    def _rows(path: Path) -> list[dict[str, Any]]:
        try:
            return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
        except OSError:
            return []

    # ------------------------------------------------------------------ HTTP

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, Any]:
        if self.standalone:
            raise GrcError("no GRC URL (standalone mode)")
        data = None if body is None else json.dumps(body, allow_nan=False).encode()
        req = urllib.request.Request(self.base_url + path, data=data, method=method,
                                     headers={"Content-Type": "application/json", "Accept": "application/json"})
        if self.token:                                 # unredirected: never passed on to another host
            req.add_unredirected_header("Authorization", f"Bearer {self.token}")
        try:
            with self.opener(req, timeout=self.timeout) as resp:
                raw = resp.read()
                status = resp.status
        except urllib.error.HTTPError as e:
            raw, status = e.read(), e.code
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = {"error": raw[:200].decode(errors="replace")}
        return status, payload

    # ------------------------------------------------------------------ API-01 asset profiles

    def assets(self) -> dict[str, Any]:
        """Asset profiles: from GRC, else the last cached copy (stale), else the local file."""
        problem = "standalone mode"
        if not self.standalone:
            try:
                status, payload = self._request("GET", "/api/v1/assets/profile")
                if status == 200 and isinstance(payload, list):
                    rows = [normalize_profile(p) for p in payload]
                    self.state_dir.mkdir(parents=True, exist_ok=True)
                    self.cache_file.write_text(json.dumps({"fetched_at": _now(), "source": self.base_url,
                                                           "assets": rows}, indent=2) + "\n", encoding="utf-8")
                    return {"source": "grc", "stale": False, "fetched_at": _now(), "assets": rows}
                problem = f"GRC answered {status}"
            except (urllib.error.URLError, OSError, TimeoutError) as e:
                problem = f"GRC unreachable ({getattr(e, 'reason', e)})"
        try:
            doc = json.loads(self.cache_file.read_text(encoding="utf-8"))
            return {"source": "cache", "stale": True, "fetched_at": doc.get("fetched_at"), "why": problem,
                    "assets": [normalize_profile(p) for p in doc.get("assets", [])]}
        except (OSError, ValueError):
            pass
        doc = json.loads(ASSETS_FILE.read_text(encoding="utf-8"))
        return {"source": "local", "stale": True, "fetched_at": None, "why": problem,
                "assets": [normalize_profile(p) for p in doc.get("assets", [])]}

    def sync_assets(self, write: bool = True) -> dict[str, Any]:
        """Pull GRC's profiles and make them Blue's asset list (same checks as ``soar assets import``)."""
        from ..soar import readiness
        got = self.assets()
        if got["source"] != "grc":
            return {**{k: v for k, v in got.items() if k != "assets"}, "assets": len(got["assets"]), "written": False}
        self.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.state_dir / "assets-from-grc.json"
        tmp.write_text(json.dumps({"assets": got["assets"]}, indent=2) + "\n", encoding="utf-8")
        r = readiness.import_assets(tmp, write=write)
        return {**r, "source": "grc", "stale": False, "fetched_at": got["fetched_at"]}

    def export_assets(self, only_missing: bool = True) -> dict[str, Any]:
        """Blue's hosts as a body for GRC's ``POST /api/v1/assets/import``, for GRC to review and import.

        With ``only_missing`` the hosts GRC already lists are left out. Blue never imports them itself:
        the inventory is GRC's.
        """
        got = self.assets()
        have = {a["asset_id"] for a in got["assets"]} if only_missing and got["source"] in ("grc", "cache") else set()
        rows = []
        for a in json.loads(ASSETS_FILE.read_text(encoding="utf-8"))["assets"]:
            if a["asset_id"] in have:
                continue
            row = {k: v for k, v in a.items() if k != "ip"}
            row.setdefault("ip_or_url", a.get("ip"))
            row.setdefault("owner", "To be named by GRC")
            row.setdefault("data_classes", ["none"])
            rows.append(row)
        return {"assets": rows}

    # ------------------------------------------------------------------ KPI export (M07-04)

    def kpis(self, run_id: str | None = None) -> list[dict[str, Any]]:
        """One row per delivered incident, with the values GRC has stored, not Blue's own copy."""
        tiers = {a["asset_id"]: a.get("criticality_tier") for a in self.assets()["assets"]}
        sent = {r["incident_id"] for r in self._rows(self.sent_file)}
        rows: list[dict[str, Any]] = []
        for asset in sorted(tiers):
            status, found = self._request("GET", "/api/v1/incidents?" + urllib.parse.urlencode(
                {"asset_id": asset, **({"exercise_run_id": run_id} if run_id else {})}))
            if status != 200:
                raise GrcError(f"GRC answered {status} for {asset}")
            for i in found:
                if i["incident_id"] not in sent:
                    continue
                _, risk = self._request("GET", "/api/v1/risk?" + urllib.parse.urlencode(
                    {"asset_id": asset, "exercise_run_id": i["exercise_run_id"]}))
                change = (((risk or {}).get("posture") or {}).get("before_after") or {})
                patch = i.get("virtual_patch") or []
                rows.append({**{k: i.get(k) for k in KPI_COLS}, "criticality_tier": tiers[asset],
                             "mitre_techniques": " ".join(i.get("mitre_techniques") or []),
                             "explanation": "yes" if (i.get("explanation") or {}).get("available") else "no",
                             "approved_by": " ".join(i.get("approved_by") or []),
                             "retested_findings": " ".join(p["finding_id"] for p in patch),
                             "retest": " ".join(p["result"] for p in patch),
                             "risk_before": change.get("before"), "risk_after": change.get("after")})
        return sorted(rows, key=lambda r: (r["exercise_run_id"], r["incident_id"]))

    # ------------------------------------------------------------------ API-04 incidents

    def post_incident(self, record: dict[str, Any], *, flush_first: bool = True) -> Delivery:
        iid = str(record.get("incident_id"))
        if self.standalone:
            self._append(self.state_dir / "standalone.jsonl", {"queued_at": _now(), "incident": record})
            return Delivery(iid, "standalone", detail="no GRC URL; written to var/grc/standalone.jsonl")
        if flush_first and self._rows(self.outbox):
            self.flush()
            if any(r["incident"].get("incident_id") == iid for r in self._rows(self.outbox)):
                return Delivery(iid, "queued", detail="GRC still unreachable; already waiting in the outbox")
        if any(r.get("incident_id") == iid and r.get("digest") == _digest(record) for r in self._rows(self.sent_file)):
            return Delivery(iid, "duplicate", 200, "identical record already delivered")
        d = self._send(record)
        if d.status == "queued":
            self._append(self.outbox, {"queued_at": _now(), "reason": d.detail, "incident": record})
        return d

    def _send(self, record: dict[str, Any]) -> Delivery:
        iid = str(record.get("incident_id"))
        try:
            status, payload = self._request("POST", "/api/v1/incidents", record)
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            return Delivery(iid, "queued", None, f"GRC unreachable: {getattr(e, 'reason', e)}")
        reason = (payload or {}).get("error", "") if isinstance(payload, dict) else ""
        if status in (200, 201):
            self._append(self.sent_file, {"incident_id": iid, "digest": _digest(record), "http": status, "at": _now()})
            return Delivery(iid, "delivered" if status == 201 else "duplicate", status,
                            "stored by GRC" if status == 201 else "GRC already had this exact record")
        if status in RETRY_STATUSES:
            return Delivery(iid, "queued", status, f"GRC answered {status}; will retry")
        if status in AUTH_STATUSES:
            return Delivery(iid, "queued", status, f"GRC refused Blue's sign-in ({status}); check {TOKEN_ENV}")
        kind = "conflict" if status == 409 else "rejected"
        self._append(self.rejected_file, {"at": _now(), "http": status, "reason": reason, "incident": record})
        return Delivery(iid, kind, status, reason or f"GRC answered {status}")

    def flush(self) -> list[Delivery]:
        """Send queued incidents in the order they were queued; stop at the first one GRC cannot take yet."""
        queued = self._rows(self.outbox)
        if not queued or self.standalone:
            return []
        done: list[Delivery] = []
        keep: list[dict[str, Any]] = []
        for i, row in enumerate(queued):
            d = self._send(row["incident"])
            if d.status == "queued":
                keep = queued[i:]
                break
            done.append(d)
        self.outbox.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.outbox.with_suffix(".tmp")
        tmp.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in keep), encoding="utf-8")
        tmp.replace(self.outbox)
        return done

    def status(self) -> dict[str, Any]:
        try:
            cache = json.loads(self.cache_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cache = {}
        return {"mode": "standalone" if self.standalone else "integrated", "url": self.base_url,
                "queued": len(self._rows(self.outbox)), "rejected": len(self._rows(self.rejected_file)),
                "delivered": len(self._rows(self.sent_file)), "assets_cached_at": cache.get("fetched_at")}
