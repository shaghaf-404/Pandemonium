"""The orchestrator — one closed loop, end to end.

This is the piece that makes the separate layers work together as a single
round, with no AI in the loop yet:

    gateway.prioritized_targets  ->  propose a candidate finding per target
    verifier (re-scans to confirm)  ->  verified / rejected
    gateway.publish_finding  ->  only the verified ones reach GRC

The design mirrors how it will work once the LLM arrives: today a target simply
becomes an "exposed service" hypothesis; later the planner proposes richer
hypotheses. Either way the hypothesis is never trusted until the verifier
confirms it with a real tool run — so swapping the proposer for an LLM changes
only ``_propose``, nothing downstream.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .exceptions import PandemoniumRedError
from .executor import Executor
from .findings import ChainStep, Finding
from .gateway import AssetProfile, Gateway, GatewayError
from .verify import VerifierRegistry, default_registry


@dataclass
class RoundResult:
    """What one round did, in numbers plus the findings it produced."""

    targets: int = 0
    verified: int = 0
    rejected: int = 0
    published: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def summary(self) -> str:
        return (
            f"round: {self.targets} target(s) -> "
            f"{self.verified} verified, {self.rejected} rejected, "
            f"{self.published} published to GRC"
        )


class Campaign:
    """Runs rounds against the prioritized targets the gateway hands us."""

    def __init__(
        self,
        gateway: Gateway,
        executor: Executor,
        registry: VerifierRegistry | None = None,
    ) -> None:
        self.gateway = gateway
        self.executor = executor
        self.registry = registry or default_registry()

    def run_round(self, attack_stage: str = "recon") -> RoundResult:
        """Attack every allowlisted target once, confirm, and publish."""
        result = RoundResult()
        for asset in self.gateway.prioritized_targets():
            result.targets += 1

            finding = self._propose(asset, attack_stage)
            # The verifier re-runs a real scan; only its verdict is trusted.
            self.registry.verify(finding, self.executor)
            result.findings.append(finding)

            if finding.is_verified:
                result.verified += 1
                # Mirror the confirmed evidence into the chain step.
                if finding.chain and finding.verified_poc:
                    finding.chain[0].evidence = finding.verified_poc
                try:
                    self.gateway.publish_finding(finding)
                    result.published += 1
                except GatewayError:
                    pass  # gate refused it; it simply doesn't reach GRC
            else:
                result.rejected += 1
        return result

    def _propose(self, asset: AssetProfile, attack_stage: str) -> Finding:
        """Build one candidate finding for a target (no AI yet).

        It carries the concrete address in a chain step so the verifier knows
        exactly what to scan. It is deliberately *unverified* until the
        verifier confirms it.
        """
        return Finding(
            target_asset=asset.asset_id,
            title=f"Exposed service on {asset.asset_id}",
            exercise_run_id=self.gateway.exercise_run_id,
            mitre_technique_id="T1046",
            stride_category="Information Disclosure",
            chain=[
                ChainStep(
                    order=1,
                    target=asset.ip_or_url,
                    technique="T1046",
                    description=f"network service recon ({attack_stage})",
                )
            ],
        )


def _demo() -> None:
    """Run one standalone round with a stub executor, so the loop is visible.

    `python3 -m pandemonium_red.orchestrator` prints a round summary without
    needing HexStrike or GRC running.
    """
    from pathlib import Path
    from tempfile import mkdtemp

    from .allowlist import Allowlist
    from .executor import Executor as _Executor
    from .executor import ToolResult as _ToolResult

    class _StubExecutor(_Executor):
        def _run(self, tool, target, **kwargs):
            return _ToolResult(tool=tool, target=target, ok=True, raw="22/tcp open ssh")

    lab = Allowlist.from_entries(["172.16.10.0/24", "10.10.30.0/24"])
    out = Path(mkdtemp()) / "out"
    gw = Gateway(exercise_run_id="run-0001", mode="standalone", allowlist=lab, out_dir=out)
    camp = Campaign(gw, _StubExecutor(lab))
    print(camp.run_round().summary)
    print(f"findings written under: {out}")


if __name__ == "__main__":
    _demo()
