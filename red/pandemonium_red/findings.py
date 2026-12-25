"""The finding data model — the contract Red shares with Blue and GRC.

A finding is only ever reported after the verifier confirms it, so
``exploit_status`` and ``verified_poc`` are the trustworthy fields. The
fields follow the CNC 418 cross-course schema, and a multi-step attack is
represented explicitly as an ordered ``chain`` rather than one flat record.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

EXPLOIT_STATUS = ("unverified", "verified", "failed", "rejected")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str = "find") -> str:
    """A short unique id, e.g. ``find-1a2b3c4d``."""
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


@dataclass
class ChainStep:
    """One step in a multi-step attack chain."""

    order: int
    target: str
    technique: str  # MITRE technique id or a short name
    description: str = ""
    evidence: str = ""  # what proved this step worked

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class VerificationRecord:
    """What, exactly, backs a ``verified`` status.

    Written only by the verification layer (``VerifierRegistry`` verifiers, or the
    engine evidence adapter) and re-checked by ``Gateway.publish_finding``. A
    ``verified`` finding without a valid record is never published.

    ``independently_validated`` is True only when the observation was produced by a
    check the verification layer itself ran (a re-scan, an out-of-band callback, a
    differential request) — never when it was copied from the party that proposed the
    finding. ``strength`` says how strong the oracle is: ``"oracle"`` (a
    deterministic check of the specific claim) or ``"scanner"`` (a scanner's own
    template match: real tool output, but not an exploit proof).
    """

    claim: str                      # the vulnerability claim this supports
    oracle: str                     # the method that observed it
    source: str                     # producing engine / verifier
    asset: str                      # the finding's asset id this was verified for
    target: str                     # address / endpoint the observation was made against
    observed: str                   # what was actually observed
    independently_validated: bool = False
    strength: str = "oracle"        # "oracle" | "scanner"
    binding: str = ""               # digest tying the record to asset + proof text
    differential: dict | None = None  # typed authorization evidence, when applicable
    exercise_run_id: str = ""
    attestation: str = ""
    attestation_payload: dict | None = None
    sensitive_values: tuple = field(default_factory=tuple, repr=False, compare=False)
    sensitive_fields: tuple = field(default_factory=tuple, repr=False, compare=False)

    def to_dict(self) -> dict:
        from .redaction import redact_structure

        data = asdict(self)
        data.pop("sensitive_values", None)
        data.pop("sensitive_fields", None)
        return redact_structure(data, self.sensitive_fields, self.sensitive_values)


@dataclass
class Finding:
    """A single verified (or pending) finding."""

    target_asset: str
    title: str
    finding_id: str = field(default_factory=lambda: new_id())
    exercise_run_id: str = ""
    cwe_id: str | None = None
    stride_category: str | None = None
    mitre_technique_id: str | None = None
    cvss_vector: str | None = None
    exploit_status: str = "unverified"
    verified_poc: str = ""  # reproducible evidence, filled by the verifier
    chain: list[ChainStep] = field(default_factory=list)
    created_at: str = field(default_factory=_now)
    # why the finding is not verified (e.g. "inconclusive: ...") — informational only
    status_note: str = ""
    # True when the engine could not complete the test. Always an *unverified* finding
    # (exploit_status stays "unverified" so the contract with GRC is unchanged); this flag
    # keeps "could not test" distinguishable from "tested, not proven" and from "disproved".
    inconclusive: bool = False
    # What the engine did observe for a finding that did not verify, one short line each.
    # Informational only: it is never proof, never feeds ``verified_poc`` or the record.
    unverified_evidence: list[str] = field(default_factory=list)
    # what backs a "verified" status; required by Gateway.publish_finding
    verification: VerificationRecord | None = None
    sensitive_values: tuple = field(default_factory=tuple, repr=False, compare=False)
    sensitive_fields: tuple = field(default_factory=tuple, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.exploit_status not in EXPLOIT_STATUS:
            raise ValueError(
                f"exploit_status must be one of {EXPLOIT_STATUS}, got {self.exploit_status!r}"
            )

    # --- serialization -------------------------------------------------
    def to_dict(self) -> dict:
        from .redaction import redact_structure

        data = asdict(self)
        data.pop("sensitive_values", None)
        data.pop("sensitive_fields", None)
        data["chain"] = [step.to_dict() for step in self.chain]
        data["verification"] = self.verification.to_dict() if self.verification else None
        # ``inconclusive`` is exposed through the derived state, not as a second flag.
        data.pop("inconclusive", None)
        data["verification_state"] = self.verification_state
        data["confirmation"] = self.confirmation
        return redact_structure(data, self.sensitive_fields, self.sensitive_values)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_sarif(self) -> dict:
        """Wrap this finding as a minimal SARIF 2.1.0 log (one result)."""
        from .redaction import redact_structure

        # Only an exploit-level confirmation is an "error"; a scanner match or a confirmed
        # exposure or configuration weakness is a "warning" (detected, not exploited); anything unverified is a "note".
        confirmation = self.confirmation
        level = {"exploit": "error", "exposure": "warning", "configuration": "warning",
                 "scanner": "warning"}.get(confirmation, "note")
        document = {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [
                {
                    "tool": {"driver": {"name": "Pandemonium-Red", "rules": []}},
                    "results": [
                        {
                            "ruleId": self.mitre_technique_id or self.cwe_id or "finding",
                            "level": level,
                            "message": {"text": self.title},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": self.target_asset}
                                    }
                                }
                            ],
                            "properties": {
                                "finding_id": self.finding_id,
                                "exercise_run_id": self.exercise_run_id,
                                "exploit_status": self.exploit_status,
                                "verification_state": self.verification_state,
                                "confirmation": confirmation,
                                "status_note": self.status_note,
                                "cwe_id": self.cwe_id,
                                "stride_category": self.stride_category,
                                "cvss_vector": self.cvss_vector,
                                "verified_poc": self.verified_poc,
                                "chain": [step.to_dict() for step in self.chain],
                            },
                        }
                    ],
                }
            ],
        }
        return redact_structure(document, self.sensitive_fields, self.sensitive_values)

    @property
    def is_verified(self) -> bool:
        return self.exploit_status == "verified" and not self.inconclusive

    @property
    def verification_state(self) -> str:
        """``verified`` | ``unverified`` | ``inconclusive`` | ``rejected`` | ``failed``.

        Derived from ``exploit_status`` and ``inconclusive`` so the two can never
        disagree: an inconclusive flag on a ``verified`` status makes the finding
        ``inconclusive``, never ``verified``.
        """
        if self.inconclusive:
            return "inconclusive"
        return self.exploit_status

    @property
    def confirmation(self) -> str:
        """How strongly the finding is confirmed: ``none`` | ``scanner`` | ``exposure`` | ``configuration`` | ``exploit``.

        ``scanner``: a scanner template matched; nothing was exploited. ``exposure``: a
        re-scan independently showed the service is reachable; nothing was exploited.
        ``configuration``: response headers show a weak configuration (CORS, framing); the attack
        was not demonstrated. ``exploit``: a claim-specific oracle reproduced the weakness. ``none``: not verified,
        or the verification record does not hold up. Derived from the record, never stored.
        """
        from .trust import confirmation_level  # local import: trust imports this module
        return confirmation_level(self)
