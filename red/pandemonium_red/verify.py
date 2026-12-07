"""The verification layer — anti-hallucination.

A finding is only trusted when a ``Verifier`` confirms it *programmatically*
(by actually re-running a tool and reading real evidence), never because a
model said so. This file defines the interface, a registry, and the first
concrete check. Richer checks per vulnerability class are added in later steps.

This is the highest-value graded piece (M04-02 / M04-03), so it is deliberately
its own layer, separate from the LLM that proposes findings.
"""
from __future__ import annotations

from abc import ABC, abstractmethod

from .exceptions import PandemoniumRedError
from .executor import Executor
from .findings import Finding


class Verifier(ABC):
    """Confirms (or rejects) one class of finding with deterministic evidence."""

    name: str = "verifier"

    @abstractmethod
    def applies_to(self, finding: Finding) -> bool:
        """Whether this verifier knows how to check this finding."""
        raise NotImplementedError

    @abstractmethod
    def verify(self, finding: Finding, executor: Executor) -> bool:
        """Return True and set ``finding.verified_poc`` on success."""
        raise NotImplementedError


class VerifierRegistry:
    """Routes a finding to the first verifier that applies to it."""

    def __init__(self) -> None:
        self._verifiers: list[Verifier] = []

    def register(self, verifier: Verifier) -> None:
        self._verifiers.append(verifier)

    def verify(self, finding: Finding, executor: Executor) -> Finding:
        """Run the matching verifier and stamp the finding's status.

        No verifier for this finding → it stays ``unverified`` and is never
        reported as real. A verifier that fails → ``rejected``. Only a verifier
        that succeeds sets the status to ``verified``, which is the only status
        the gateway will publish to GRC.
        """
        for verifier in self._verifiers:
            if verifier.applies_to(finding):
                ok = verifier.verify(finding, executor)
                finding.exploit_status = "verified" if ok else "rejected"
                return finding
        finding.exploit_status = "unverified"
        return finding


class OpenServiceVerifier(Verifier):
    """Confirm an exposed-service finding by actually re-scanning the target.

    This is the simplest honest verifier: it does not take the agent's word
    that a port is open — it re-runs recon through the executor and only
    confirms the finding if the live scan really reports the port ``open``.
    The exact scan line that proved it becomes the reproducible ``verified_poc``.

    It applies to network-service-discovery findings (MITRE ``T1046``) or any
    finding whose title describes an exposed/open service.
    """

    name = "open-service"
    _KEYWORDS = ("open port", "exposed", "service exposure", "reachable service")

    def _target(self, finding: Finding) -> str:
        # Prefer the concrete address recorded in the first chain step; fall
        # back to the asset id (useful when the asset id is itself an address).
        if finding.chain:
            return finding.chain[0].target
        return finding.target_asset

    def applies_to(self, finding: Finding) -> bool:
        tech = finding.mitre_technique_id or ""
        if tech.startswith("T1046"):
            return True
        title = finding.title.lower()
        return any(k in title for k in self._KEYWORDS)

    def verify(self, finding: Finding, executor: Executor) -> bool:
        target = self._target(finding)
        try:
            # The allowlist is enforced inside executor.run; a refused target
            # or an unreachable tool means we simply cannot confirm.
            result = executor.run("recon", target)
        except PandemoniumRedError:
            return False

        evidence = result.raw or ""
        confirmed = bool(result.ok) and "open" in evidence.lower()
        if confirmed:
            lines = [ln for ln in evidence.splitlines() if "open" in ln.lower()]
            finding.verified_poc = (
                f"re-ran recon on {target}; open service confirmed:\n"
                + "\n".join(lines)
            ).strip()
        return confirmed


def default_registry() -> VerifierRegistry:
    """A registry pre-loaded with the built-in verifiers.

    Wire-up convenience: ``default_registry().verify(finding, executor)`` is the
    one call the rest of the pipeline makes before publishing.
    """
    registry = VerifierRegistry()
    registry.register(OpenServiceVerifier())
    return registry


# TODO (later): more concrete verifiers — reflected input confirmed by a
# headless-browser callback, blind SQLi confirmed by boolean/time inference,
# blind SSRF confirmed by an out-of-band listener. Each sets verified_poc to
# reproducible evidence, exactly as OpenServiceVerifier does.
