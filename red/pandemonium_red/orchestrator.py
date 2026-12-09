"""The orchestrator — the closed loop, now driven by a planner (the brain).

For each target the gateway hands us, the planner proposes an attack; the
verifier confirms it with a real tool run; only a confirmed finding is
published. If an attempt is not confirmed, the planner is asked again with the
failure in hand and proposes a different move — the 'chess' adaptation — up to
``max_attempts`` per target.

The planner only *proposes*. The allowlist (in the executor) and the verifier
stay in force, so swapping ``RulePlanner`` for ``LLMPlanner`` adds intelligence
without widening what Red can touch or letting an unconfirmed finding through.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .exceptions import PandemoniumRedError
from .executor import Executor
from .findings import ChainStep, Finding
from .gateway import AssetProfile, Gateway, GatewayError
from .planner import AttackAction, Planner, RulePlanner
from .verify import VerifierRegistry, default_registry, recon_confirms, web_vuln_hits

_MAX_EVIDENCE = 600  # keep chain-step evidence readable


@dataclass
class RoundResult:
    """What one round did, in numbers plus the findings it produced."""

    targets: int = 0
    attempts: int = 0
    verified: int = 0
    rejected: int = 0
    published: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def summary(self) -> str:
        return (
            f"round: {self.targets} target(s), {self.attempts} attempt(s) -> "
            f"{self.verified} verified, {self.rejected} rejected, "
            f"{self.published} published to GRC"
        )


class Campaign:
    """Runs rounds against the prioritized targets the gateway hands us."""

    def __init__(
        self,
        gateway: Gateway,
        executor: Executor,
        planner: Planner | None = None,
        registry: VerifierRegistry | None = None,
    ) -> None:
        self.gateway = gateway
        self.executor = executor
        self.planner = planner or RulePlanner()
        self.registry = registry or default_registry()

    def run_round(self, attack_stage: str = "recon", max_attempts: int = 3) -> RoundResult:
        """Attack every allowlisted target, adapting on failure, then publish."""
        result = RoundResult()
        for asset in self.gateway.prioritized_targets():
            result.targets += 1
            result.findings.append(
                self._attack_target(asset, attack_stage, max_attempts, result)
            )
        return result

    def _attack_target(
        self,
        asset: AssetProfile,
        attack_stage: str,
        max_attempts: int,
        result: RoundResult,
    ) -> Finding:
        """Try moves against one target until one is confirmed or we run out."""
        history: list[AttackAction] = []
        last: Finding | None = None

        for _ in range(max_attempts):
            action = self.planner.propose(asset, history)
            if action is None:
                break
            result.attempts += 1

            finding = action.to_finding(self.gateway.exercise_run_id, attack_stage)
            # The verifier re-runs a real tool; only its verdict is trusted.
            self.registry.verify(finding, self.executor)
            last = finding

            if finding.is_verified:
                result.verified += 1
                if finding.chain and finding.verified_poc:
                    finding.chain[0].evidence = finding.verified_poc
                try:
                    self.gateway.publish_finding(finding)
                    result.published += 1
                except GatewayError:
                    pass  # gate refused it; it simply doesn't reach GRC
                return finding

            history.append(action)  # remember the failure; plan around it

        result.rejected += 1
        return last if last is not None else self._no_op_finding(asset)

    def _no_op_finding(self, asset: AssetProfile) -> Finding:
        """A placeholder when the planner had nothing to propose at all."""
        return Finding(
            target_asset=asset.asset_id,
            title=f"No attack proposed for {asset.asset_id}",
            exercise_run_id=self.gateway.exercise_run_id,
            exploit_status="unverified",
        )

    # -- advanced: multi-step attack chaining (M03) ------------------------

    def run_campaign(self) -> RoundResult:
        """Build a real multi-step attack chain per target, then publish.

        Unlike :meth:`run_round` (independent attempts), each step here depends
        on the one before it: we only escalate to a web scan once recon has
        confirmed a live service. The result is a single finding whose ``chain``
        is a genuine kill-chain, with real evidence at every step.
        """
        result = RoundResult()
        for asset in self.gateway.prioritized_targets():
            result.targets += 1
            finding = self._chain_attack(asset)
            result.findings.append(finding)
            result.attempts += len(finding.chain)

            if finding.is_verified:
                result.verified += 1
                try:
                    self.gateway.publish_finding(finding)
                    result.published += 1
                except GatewayError:
                    pass
            else:
                result.rejected += 1
        return result

    def _chain_attack(self, asset: AssetProfile) -> Finding:
        """Run recon -> (escalate to) web scan as one dependent chain."""
        target = asset.ip_or_url
        finding = Finding(
            target_asset=asset.asset_id,
            title=f"Attack chain on {asset.asset_id}",
            exercise_run_id=self.gateway.exercise_run_id,
            mitre_technique_id="T1046",
            stride_category="Information Disclosure",
            exploit_status="unverified",
        )

        # Step 1 — recon (service discovery).
        recon_raw = self._safe_run("recon", target)
        finding.chain.append(
            ChainStep(order=1, target=target, technique="T1046",
                      description="Service discovery", evidence=recon_raw[:_MAX_EVIDENCE])
        )
        if not recon_confirms(recon_raw):
            return finding  # dead end: nothing live to escalate against

        # Step 2 — web vulnerability scan (reached only because a service is live).
        web_raw = self._safe_run("web_scan", target)
        finding.chain.append(
            ChainStep(order=2, target=target, technique="T1190",
                      description="Web vulnerability scan", evidence=web_raw[:_MAX_EVIDENCE])
        )
        hits = web_vuln_hits(web_raw)
        if hits:
            finding.title = f"Exploitable web vulnerability on {asset.asset_id}"
            finding.mitre_technique_id = "T1190"
            finding.stride_category = "Tampering"
            finding.exploit_status = "verified"
            finding.verified_poc = "\n".join(hits)
        return finding

    def _safe_run(self, tool: str, target: str) -> str:
        """Run a tool, returning its raw output ('' if blocked or unreachable)."""
        try:
            return self.executor.run(tool, target).raw or ""
        except PandemoniumRedError:
            return ""


def _demo() -> None:
    """Run one standalone round with a stub executor, so the loop is visible.

    `python3 -m pandemonium_red.orchestrator` prints a round summary without
    needing HexStrike, GRC, or an LLM running (uses the RulePlanner).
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
