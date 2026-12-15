"""Tiered autonomy (SRS M07-02): contain low-impact cases on Tier 3/4 assets without waiting.

The SRS splits containment by asset tier:

* **Tier 3/4** (``medium``/``low`` in GRC's profiles): SOAR may run a
  low-impact, reversible playbook by itself when the detection confidence is
  at or above a threshold;
* **Tier 1/2** (``critical``/``high``): SOAR always pauses and shows the XAI
  rationale for a human (two analysts for critical assets), as before.

Every condition below must hold, or the case simply waits in the queue for an
analyst, as every case did before this module:

1. ``autonomy.enabled`` in soar.yaml, and the kill switch is off;
2. the asset's tier is one of ``autonomy.tiers`` and it is not a protected asset;
3. the confidence is at least ``autonomy.min_confidence``. It comes from the
   deterministic detectors only (rule level, ML score, honeytoken hit),
   never from the LLM (SRS A-03);
4. no ML detection behind the case is ``uncertain`` (drift guard, SRS E02-01);
5. the evidence carries no prompt-injection or command-injection taint;
6. the playbook SOAR's rules pick is on ``autonomy.playbooks`` (low impact,
   reversible, with a time-to-live).

The approval is recorded as ``policy:autonomy`` in the append-only approvals
table and the audit chain, with the confidence, tier and threshold it used,
and goes through the same guards and parameter hash as a human approval. The
mode is SOAR's ``default_mode``, so in the range it stays dry-run until the
team has added the playbook to ``live_playbooks``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import guards
from .engine import SoarError

POLICY = "policy:autonomy"
#: Confidence a rule detection carries, by its Sigma level.
LEVEL_CONFIDENCE = {"critical": 0.97, "high": 0.9, "medium": 0.7, "low": 0.5, "informational": 0.2}
#: SRS numeric tiers.
TIER_LEVEL = {"critical": 1, "high": 2, "medium": 3, "low": 4}


@dataclass
class Policy:
    enabled: bool = False
    tiers: set[str] = field(default_factory=lambda: {"medium", "low"})
    min_confidence: float = 0.9
    playbooks: set[str] = field(default_factory=lambda: {"block_ip_edge", "rate_limit_llm_endpoint"})

    @classmethod
    def from_config(cls, raw: dict[str, Any] | None) -> "Policy":
        raw = raw or {}
        p = cls(enabled=bool(raw.get("enabled", False)), min_confidence=float(raw.get("min_confidence", 0.9)))
        if raw.get("tiers") is not None:
            p.tiers = {str(t).lower() for t in raw["tiers"]}
        if raw.get("playbooks") is not None:
            p.playbooks = {str(b) for b in raw["playbooks"]}
        if p.tiers & {"critical", "high"}:
            raise ValueError("autonomy.tiers may only hold medium and low (SRS tier 3 and 4); "
                             "tier 1 and 2 assets always wait for a human")
        return p


def detection_confidence(d: dict[str, Any]) -> float:
    ex = d.get("explanation") or {}
    if d.get("layer") == "ml" and ex.get("score") is not None:
        return float(ex["score"])
    if d.get("layer") == "deception":
        return 0.99                      # a honeytoken has no legitimate use
    return LEVEL_CONFIDENCE.get(str(d.get("severity") or "").lower(), 0.5)


def confidence(detections: list[dict[str, Any]]) -> tuple[float, dict[str, Any]]:
    """Highest detector confidence, nudged up when independent layers agree."""
    if not detections:
        return 0.0, {"detectors": 0}
    scores = [detection_confidence(d) for d in detections]
    layers = sorted({d.get("layer") for d in detections if d.get("layer")})
    best = max(scores)
    if len(layers) >= 2:
        best = min(0.99, best + 0.05)
    return round(best, 4), {"detectors": len(detections), "layers": layers, "best_single": round(max(scores), 4)}


def uncertain(detections: list[dict[str, Any]]) -> list[str]:
    out = []
    for d in detections:
        u = (d.get("explanation") or {}).get("uncertainty") or {}
        if u.get("uncertain"):
            out.append(f"{d.get('detector')}: {', '.join(u.get('reasons') or ['uncertain'])}")
    return out


def decide(soar, case_id: str, detections: list[dict[str, Any]]) -> dict[str, Any]:
    """Whether this case may be contained without a human, and every reason it may not."""
    pol = Policy.from_config(getattr(soar.cfg, "autonomy", None))
    case = soar.store.case(case_id)
    if case is None:
        raise SoarError("unknown_case", case_id)
    facts = case["facts"]
    tier = str(facts.get("asset_criticality") or "").lower() or None
    conf, basis = confidence(detections)
    why: list[str] = []
    if not pol.enabled:
        why.append("autonomy is off in soar.yaml")
    if soar.cfg.halted:
        why.append("kill switch is on")
    if tier not in pol.tiers:
        why.append(f"asset tier {TIER_LEVEL.get(tier, '?')} ({tier or 'unknown'}) needs a human")
    try:
        guards.check_asset(facts.get("asset_id"), soar.cfg)
    except guards.GuardError as exc:
        why.append(str(exc))
    if conf < pol.min_confidence:
        why.append(f"confidence {conf:.2f} is below {pol.min_confidence:.2f}")
    drift = uncertain(detections)
    if drift:
        why.append("ML is uncertain (possible drift): " + "; ".join(drift[:3]))
    if (case.get("taint") or {}).get("tainted"):
        why.append("evidence carries injection taint")
    return {"auto": not why, "reasons": why, "confidence": conf, "basis": basis, "tier": tier,
            "tier_level": TIER_LEVEL.get(tier), "threshold": pol.min_confidence, "policy": pol}


def run(soar, case_id: str, detections: list[dict[str, Any]]) -> dict[str, Any]:
    """Contain the case by policy when :func:`decide` allows it; otherwise leave it for an analyst."""
    d = decide(soar, case_id, detections)
    pol: Policy = d.pop("policy")
    if not d["auto"]:
        if pol.enabled:
            soar._audit(POLICY, "autonomy_declined", case_id, reasons=d["reasons"], confidence=d["confidence"],
                        tier=d["tier"])
        return {**d, "action": None}
    try:
        a = soar.propose(case_id, actor="soar:autonomy")
    except SoarError as exc:
        soar._audit(POLICY, "autonomy_declined", case_id, reasons=[str(exc)], confidence=d["confidence"], tier=d["tier"])
        return {**d, "auto": False, "reasons": [str(exc)], "action": None}
    if a["playbook"] not in pol.playbooks:
        reason = f"{a['playbook']} is not a low-impact playbook for autonomy; left for an analyst"
        soar._audit(POLICY, "autonomy_declined", case_id, a["action_id"], reasons=[reason], confidence=d["confidence"])
        return {**d, "auto": False, "reasons": [reason], "action": a}
    a = soar.policy_approve(a["action_id"], POLICY, confidence=d["confidence"], tier=d["tier"],
                            threshold=d["threshold"], basis=d["basis"])
    return {**d, "action": a}
