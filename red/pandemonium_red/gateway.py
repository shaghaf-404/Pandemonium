"""Cross-course API client — Red's link to GRC (Module M01 from Red's side).

Red:
  * consumes asset profiles            (API-01, GET /api/v1/assets/profile)
  * tags its traffic with run + stage  (API-02, X-Exercise-Run-ID / X-Attack-Stage)
  * publishes verified findings        (API-03, POST /api/v1/findings)

Two modes (SRS A-04):
  * "integrated" talks to the live GRC service (default http://127.0.0.1:8765)
  * "standalone" reads a local fixture and writes findings to ./out, so Red can
    be built and graded without GRC running.

Uses the Python standard library only (no extra dependencies).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from . import attestation
from .allowlist import Allowlist
from .backend import BackendClient, BackendError, backend_failure
from .exceptions import PandemoniumRedError
from .findings import Finding
from .paths import assets_root
from .trust import AUTHORIZATION_CLAIMS, TrustError, require_publishable

DEFAULT_GRC_URL = "http://127.0.0.1:8765"
FIXTURE_PATH = assets_root() / "fixtures" / "assets.sample.json"

# Attack order: most critical first (M02-01).
_CRITICALITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Built-in lab assets, used in standalone mode when no fixture file is present
# (e.g. after a plain `pip install`), so the tool works with zero extra files.
_DEFAULT_ASSETS = [
    {"asset_id": "DC-01", "ip_or_url": "10.10.30.10", "criticality_tier": "critical"},
    {"asset_id": "APP-01", "ip_or_url": "http://10.10.30.20", "criticality_tier": "high"},
    {"asset_id": "WEB-01", "ip_or_url": "http://172.16.10.10:3000", "criticality_tier": "high"},
    {"asset_id": "AI-01", "ip_or_url": "http://172.16.10.20", "criticality_tier": "medium"},
]


class GatewayError(PandemoniumRedError):
    """A problem talking to GRC."""


@dataclass
class AssetProfile:
    """One lab target, as GRC publishes it (API-01)."""

    asset_id: str
    ip_or_url: str
    criticality_tier: str
    mtd_minutes: float | None = None
    rpo_minutes: float | None = None
    applicable_standards: list = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict) -> "AssetProfile":
        return cls(
            asset_id=data.get("asset_id", ""),
            ip_or_url=data.get("ip_or_url") or data.get("ip") or data.get("hostname", ""),
            criticality_tier=str(data.get("criticality_tier", "")).lower(),
            mtd_minutes=data.get("mtd_minutes"),
            rpo_minutes=data.get("rpo_minutes"),
            applicable_standards=data.get("applicable_standards", []),
            raw=data,
        )


@dataclass
class Gateway:
    """Red's one door to the rest of the platform."""

    exercise_run_id: str
    mode: str = "integrated"  # "integrated" | "standalone"
    base_url: str = DEFAULT_GRC_URL
    fixture: Path = FIXTURE_PATH
    allowlist: Allowlist | None = None
    out_dir: Path = Path("out")  # where standalone findings are written
    # Built lazily on first GRC call, so standalone mode never needs (or validates) a URL.
    _client: BackendClient | None = field(default=None, init=False, repr=False, compare=False)
    _client_url: str = field(default="", init=False, repr=False, compare=False)

    # --- API-02: correlation tags -------------------------------------
    def headers(self, attack_stage: str) -> dict:
        """Headers to attach to EVERY attack request so Blue/GRC can correlate.

        These tags are for exercise correlation only and MUST be stripped
        before any ML feature extraction (SRS DEP-02).
        """
        return {
            "X-Exercise-Run-ID": self.exercise_run_id,
            "X-Attack-Stage": attack_stage,
        }

    # --- API-01: consume asset profiles -------------------------------
    def get_profiles(self) -> list[AssetProfile]:
        if self.mode == "standalone":
            path = Path(self.fixture)
            if path.exists():
                data = json.loads(path.read_text(encoding="utf-8"))
            else:
                # Installed via pip without the sample file: use built-in lab assets.
                data = {"assets": _DEFAULT_ASSETS}
        else:
            data = self._get("/api/v1/assets/profile")
        if isinstance(data, dict):
            data = data.get("assets", [data])
        if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
            raise GatewayError("GRC returned a malformed asset profile response "
                               "(expected an object or a list of objects)")
        return [AssetProfile.from_dict(item) for item in data]

    def prioritized_targets(self, in_scope_only: bool = True) -> list[AssetProfile]:
        """Targets ranked most-critical first (M02-01).

        With an allowlist set and ``in_scope_only``, drops any asset whose
        address is not inside Red's allowlist (M04-01) — Red never plans to
        touch an out-of-scope target.
        """
        profiles = self.get_profiles()
        if self.allowlist and in_scope_only:
            profiles = [p for p in profiles if self.allowlist.is_allowed(p.ip_or_url)]
        return sorted(profiles, key=lambda p: _CRITICALITY_RANK.get(p.criticality_tier, 99))

    # --- API-03: publish a verified finding ---------------------------
    def publish_finding(self, finding: Finding) -> dict:
        """Publish a verified finding to GRC — the final trust boundary.

        Refuses anything whose ``exploit_status`` is not ``verified`` AND anything whose
        verification does not hold up on its own (see ``trust.require_publishable``): the
        status string is not taken on faith. Nothing is mutated: an empty
        ``exercise_run_id`` is filled from this gateway's own run id in the outgoing
        payload only; a different or malformed one is refused. ``provenance`` is stamped
        ``verified`` only after those checks pass. The checks include the finding's
        verification state (an inconclusive finding is refused whatever its status says)
        and its record's strength; the payload carries ``verification_state`` and
        ``confirmation`` (``scanner`` | ``exposure`` | ``configuration`` | ``exploit``) so a scanner match is
        never presented as an exploited weakness.
        """
        # M04-03 anti-hallucination gate: never publish what isn't verified.
        try:
            run_id = require_publishable(finding, self.exercise_run_id)
        except TrustError as exc:
            raise GatewayError(str(exc)) from exc
        rec = finding.verification
        nonce = ""
        if rec is not None and rec.claim in AUTHORIZATION_CLAIMS:
            if isinstance(rec.attestation_payload, dict):
                nonce = str(rec.attestation_payload.get("evidence_nonce") or "")
            if not nonce:
                raise GatewayError("refusing to publish an authorization finding without "
                                   "a replay-safe engine attestation")
            if not attestation.claim_publication(nonce, finding.finding_id):
                raise GatewayError("refusing to publish replayed authorization evidence")
        try:
            return self._deliver(finding, run_id)
        except BaseException:
            if nonce:
                attestation.publication_failed(nonce, finding.finding_id)
            raise

    def _deliver(self, finding: Finding, run_id: str) -> dict:
        """Write or send a finding that already passed every publication check."""
        payload = finding.to_dict()
        payload["exercise_run_id"] = run_id
        payload["provenance"] = "verified"

        if self.mode == "standalone":
            self.out_dir.mkdir(parents=True, exist_ok=True)
            path = self.out_dir / f"{finding.finding_id}.json"
            path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            return {"mode": "standalone", "written": str(path)}
        return self._post("/api/v1/findings", payload)

    # --- low-level HTTP: the shared backend-service client -------------
    def _grc(self) -> BackendClient:
        if self._client is None or self._client_url != self.base_url:
            try:
                self._client = BackendClient("GRC", self.base_url, connect_timeout=5.0,
                                             total_timeout=10.0, read_timeout=10.0)
                self._client_url = self.base_url
            except BackendError as exc:
                raise backend_failure(GatewayError, exc) from exc
        return self._client

    def _get(self, path: str) -> object:
        return self._call("GET", path, None)

    def _post(self, path: str, body: dict) -> object:
        return self._call("POST", path, body)

    def _call(self, method: str, path: str, body: dict | None) -> object:
        """One GRC call; every failure is a ``GatewayError`` (never a partial success)."""
        client = self._grc()
        try:
            return client.request_json(method, path, body)
        except BackendError as exc:
            raise backend_failure(GatewayError, exc,
                                  hint="start GRC or use mode='standalone'") from exc


def _demo() -> None:
    gw = Gateway(exercise_run_id="run-0001", mode="standalone")
    print(f"run: {gw.exercise_run_id}   mode: {gw.mode}")
    print("headers:", gw.headers("recon"))
    print("targets (most critical first):")
    for p in gw.prioritized_targets(in_scope_only=False):
        print(f"  {p.criticality_tier:8} {p.asset_id:7} {p.ip_or_url}")


if __name__ == "__main__":
    _demo()
