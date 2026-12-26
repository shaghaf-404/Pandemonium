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

from .engines import (
    ApplicationContext,
    EngineRegistry,
    HttpClient,
    RequestBudget,
    SessionManager,
    to_finding,
)
from .exceptions import PandemoniumRedError
from .executor import Executor
from .findings import ChainStep, Finding
from .gateway import AssetProfile, Gateway, GatewayError
from .ledger import RunLedger
from .planner import AttackAction, Planner, RulePlanner
from .trust import DETECTED_LEVELS
from .verify import VerifierRegistry, default_registry, recon_confirms, web_vuln_hits

_MAX_EVIDENCE = 600  # keep chain-step evidence readable


def discovery_note_finding(asset_id: str, exercise_run_id: str, note: str) -> Finding:
    """Surface an engine's ``last_discovery_note`` as an informational finding.

    When an engine drops generated hypotheses to keep operator-configured probes
    within a capacity cap, that reduced coverage must reach the operator rather
    than being silently lost between the engine, ``run`` and the report. This
    builds a non-vulnerability notice for it: ``exploit_status="unverified"`` means
    the Gateway never publishes it and it appears only in the report's non-verified
    section, exactly like the engine's other operational notices. Shared by the
    orchestrator and the ``webcheck`` CLI so both run paths report it identically.
    """
    return Finding(
        target_asset=asset_id,
        title=f"Web & Session coverage note for {asset_id}",
        exercise_run_id=exercise_run_id,
        exploit_status="unverified",
        status_note=note,
    )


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
    def exploit_confirmed(self) -> int:
        """Findings whose own oracle reproduced the weakness."""
        return sum(1 for f in self.findings if f.confirmation == "exploit")

    @property
    def detected_only(self) -> int:
        """Verified findings that were detected (scanner match / reachable service), not exploited."""
        return sum(1 for f in self.findings if f.confirmation in DETECTED_LEVELS)

    @property
    def summary(self) -> str:
        return (
            f"round: {self.targets} target(s), {self.attempts} attempt(s) -> "
            f"{self.verified} verified ({self.exploit_confirmed} exploit-confirmed, "
            f"{self.detected_only} detected only), {self.rejected} rejected, "
            f"{self.published} published to GRC"
        )


@dataclass
class CampaignResult:
    """The outcome of a multi-round chess campaign."""

    exercise_run_id: str
    rounds: list[RoundResult] = field(default_factory=list)
    compromised: list[str] = field(default_factory=list)   # exploit-confirmed only
    detected: list[str] = field(default_factory=list)      # scanner / exposure / configuration only

    @property
    def findings(self) -> list[Finding]:
        return [f for r in self.rounds for f in r.findings]

    @property
    def published(self) -> int:
        return sum(r.published for r in self.rounds)

    @property
    def summary(self) -> str:
        return (
            f"campaign: {len(self.rounds)} round(s), "
            f"{len(self.compromised)} asset(s) compromised, "
            f"{len(self.detected)} detected only, "
            f"{self.published} finding(s) published to GRC"
        )


class Campaign:
    """Runs rounds against the prioritized targets the gateway hands us."""

    def __init__(
        self,
        gateway: Gateway,
        executor: Executor,
        planner: Planner | None = None,
        registry: VerifierRegistry | None = None,
        ledger: RunLedger | None = None,
        engines: EngineRegistry | None = None,
        budget: RequestBudget | None = None,
    ) -> None:
        self.gateway = gateway
        self.executor = executor
        self.engines = engines
        # A planner without a registry keeps the original executor-only playbook;
        # pass ``RulePlanner(engines)`` (or ``engines=`` here and a rule planner)
        # to let the planner select registered engines.
        self.planner = planner or RulePlanner(engines)
        self.registry = registry or default_registry()
        self.ledger = ledger
        self.budget = budget or RequestBudget(max_requests=400, per_target=120)

    def _log(self, round_no, stage, target, action, outcome, detail=""):
        if self.ledger is not None:
            self.ledger.record(stage, target, action, outcome, detail, round=round_no)

    def run_round(self, attack_stage: str = "recon", max_attempts: int = 3) -> RoundResult:
        """Attack every allowlisted target, adapting on failure, then publish."""
        result = RoundResult()
        for asset in self.gateway.prioritized_targets():
            result.targets += 1
            result.findings.extend(
                self._attack_target(asset, attack_stage, max_attempts, result)
            )
        return result

    def _attack_target(
        self,
        asset: AssetProfile,
        attack_stage: str,
        max_attempts: int,
        result: RoundResult,
    ) -> list[Finding]:
        """Try moves against one target until one is confirmed or we run out."""
        history: list[AttackAction] = []
        produced: list[Finding] = []
        last: Finding | None = None

        for _ in range(max_attempts):
            action = self.planner.propose(asset, history)
            if action is None:
                break
            result.attempts += 1

            if action.engine:
                engine_findings = self._run_engine(action, asset, attack_stage, result)
                produced.extend(engine_findings)
                # A configuration detection is not a compromise; keep trying the
                # exploit-oriented executor playbook while preserving the finding.
                if any(f.confirmation == "exploit" for f in engine_findings):
                    return produced
                history.append(action)  # engine found nothing exploitable; plan around it
                continue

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
                return produced + [finding]

            history.append(action)  # remember the failure; plan around it

        if produced:
            if not any(f.is_verified for f in produced):
                result.rejected += 1
            return produced + ([last] if last is not None else [])
        result.rejected += 1
        return [last if last is not None else self._no_op_finding(asset)]

    # -- engine execution --------------------------------------------------

    def _run_engine(
        self,
        action: AttackAction,
        asset: AssetProfile,
        attack_stage: str,
        result: RoundResult,
    ) -> list[Finding]:
        """Run one registered engine through the shared HTTP/budget/evidence layers."""
        engine = self.engines.by_name(action.engine) if self.engines is not None else None
        if engine is None:
            return [self._engine_note(asset, f"engine {action.engine!r} is not registered")]

        allowlist = self.gateway.allowlist or getattr(self.executor, "allowlist", None)
        if allowlist is None:
            return [self._engine_note(asset, "no allowlist is configured; engine not executed")]
        if not allowlist.is_allowed(asset.ip_or_url):
            return [self._engine_note(asset, "target is outside the allowlist; engine not executed")]

        http = HttpClient(
            allowlist, self.budget,
            timeout=5.0, total_timeout=8.0,
            follow_redirects=False,
            default_headers=self.gateway.headers(attack_stage),
        )
        ctx = ApplicationContext(
            asset_id=asset.asset_id, base_url=asset.ip_or_url,
            exercise_run_id=self.gateway.exercise_run_id,
            sensitive_names=tuple(getattr(getattr(engine, "config", None),
                                          "sensitive_fields", ()) or ()),
            # Carry the planner's engine-execution strategy to the engine through
            # the shared run(ctx, ...) interface (the access-control engine reads
            # it to choose Traditional / SDCT; other engines ignore it).
            strategy=getattr(action, "strategy", ""),
        )
        ctx.crawl(http)  # one bounded hop; engines reason over what it found
        if ctx.discovery_state != "ok":
            return [self._engine_note(
                asset, f"discovery failed ({ctx.discovery_state}): {ctx.discovery_error}")]
        if not ctx.headers and not ctx.endpoints:
            # Discovery never reached the application: do not spend three more
            # timeouts on checks that cannot observe anything.
            return [self._engine_note(asset, "application did not answer discovery; engine skipped")]

        try:
            results = engine.run(ctx, SessionManager(), http, self.budget)
        except PandemoniumRedError as exc:
            return [self._engine_note(asset, f"engine failed safely: {type(exc).__name__}: {exc}")]

        findings: list[Finding] = []
        for test_result in results:
            finding = to_finding(test_result, exercise_run_id=self.gateway.exercise_run_id,
                                 asset_id=asset.asset_id)
            findings.append(finding)
            self._log(0, "engine", asset.asset_id, test_result.category.value,
                      test_result.status.value, test_result.test_id)
            if not finding.is_verified:
                continue
            result.verified += 1
            try:
                self.gateway.publish_finding(finding)
                result.published += 1
                self._log(0, "publish", asset.asset_id, "report to GRC", "published",
                          finding.finding_id)
            except GatewayError:
                self._log(0, "publish", asset.asset_id, "report to GRC", "rejected")
        note = getattr(engine, "last_discovery_note", "")
        if note:
            # Generated coverage was trimmed to protect configured probes; report
            # it as an informational notice, never as a vulnerability.
            findings.append(
                discovery_note_finding(asset.asset_id, self.gateway.exercise_run_id, note))
            self._log(0, "engine", asset.asset_id, "coverage", "note", "discovery")
        return findings

    def _engine_note(self, asset: AssetProfile, note: str) -> Finding:
        return Finding(
            target_asset=asset.asset_id,
            title=f"Engine not run for {asset.asset_id}",
            exercise_run_id=self.gateway.exercise_run_id,
            exploit_status="unverified",
            status_note=note,
        )

    def _no_op_finding(self, asset: AssetProfile) -> Finding:
        """A placeholder when the planner had nothing to propose at all."""
        return Finding(
            target_asset=asset.asset_id,
            title=f"No attack proposed for {asset.asset_id}",
            exercise_run_id=self.gateway.exercise_run_id,
            exploit_status="unverified",
        )

    # -- advanced: multi-step attack chaining (M03) ------------------------

    def run_campaign(self, skip: set[str] | None = None, round_no: int = 0) -> RoundResult:
        """Build a real multi-step attack chain per target, then publish.

        Unlike :meth:`run_round` (independent attempts), each step here depends
        on the one before it: we only escalate to a web scan once recon has
        confirmed a live service. The result is a single finding whose ``chain``
        is a genuine kill-chain, with real evidence at every step. Targets in
        ``skip`` (already compromised in an earlier round) are passed over.
        """
        skip = skip or set()
        result = RoundResult()
        for asset in self.gateway.prioritized_targets():
            if asset.asset_id in skip:
                continue
            result.targets += 1
            finding = self._chain_attack(asset, round_no)
            result.findings.append(finding)
            result.attempts += len(finding.chain)

            if finding.is_verified:
                result.verified += 1
                try:
                    self.gateway.publish_finding(finding)
                    result.published += 1
                    self._log(round_no, "publish", finding.target_asset,
                              "report to GRC", "published", finding.finding_id)
                except GatewayError:
                    self._log(round_no, "publish", finding.target_asset,
                              "report to GRC", "rejected")
            else:
                result.rejected += 1
        return result

    def run_chess(self, rounds: int = 3) -> CampaignResult:
        """Run the closed loop over several rounds — the 'chess' campaign.

        Each round re-pulls the prioritized targets (so a GRC risk update takes
        effect in integrated mode), skips assets already compromised, and stops
        early once a round makes no new progress — the campaign has converged.
        """
        out = CampaignResult(exercise_run_id=self.gateway.exercise_run_id)
        compromised: set[str] = set()   # exploit-confirmed
        detected: set[str] = set()      # scanner / exposure / configuration: detected, not exploited
        for n in range(1, rounds + 1):
            round_result = self.run_campaign(skip=compromised | detected, round_no=n)
            if round_result.targets == 0:
                break  # every remaining target is already resolved
            out.rounds.append(round_result)
            # A scanner match is evidence of a vulnerability, not of a compromise: only an
            # exploit-level confirmation marks an asset compromised.
            new_exploited = {f.target_asset for f in round_result.findings if f.confirmation == "exploit"}
            new_detected = {f.target_asset for f in round_result.findings
                            if f.confirmation in DETECTED_LEVELS} - compromised
            if not new_exploited and not new_detected:
                break  # no further progress this round: campaign has converged
            compromised |= new_exploited
            detected |= new_detected
        detected -= compromised
        out.compromised = sorted(compromised)
        out.detected = sorted(detected)
        return out

    def _chain_attack(self, asset: AssetProfile, round_no: int = 0) -> Finding:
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
        live = recon_confirms(recon_raw, target)
        self._log(round_no, "recon", target, "service discovery", "open" if live else "none")
        finding.chain.append(
            ChainStep(order=1, target=target, technique="T1046",
                      description="Service discovery", evidence=recon_raw[:_MAX_EVIDENCE])
        )
        if not live:
            return finding  # dead end: nothing live to escalate against

        # Step 2 — web vulnerability scan (reached only because a service is live).
        web_raw = self._safe_run("web_scan", target)
        hits = web_vuln_hits(web_raw, target)
        self._log(round_no, "web_scan", target, "web vulnerability scan",
                  "vuln" if hits else "none", hits[0][:80] if hits else "")
        finding.chain.append(
            ChainStep(order=2, target=target, technique="T1190",
                      description="Web vulnerability scan", evidence=web_raw[:_MAX_EVIDENCE])
        )
        if hits:
            # The chain only *proposes* the escalation. Scan text seen here is never
            # trusted by itself: the finding goes through the same VerifierRegistry as
            # every other path, which re-runs the scan and decides the status. The title
            # claims only what a scan saw; it is promoted only to what verification proved.
            finding.title = f"Web vulnerability scan match on {asset.asset_id}"
            finding.mitre_technique_id = "T1190"
            finding.stride_category = "Tampering"
            self.registry.verify(finding, self.executor)
            level = finding.confirmation
            if level == "exploit":   # a scanner verifier words its own title ("not exploited")
                finding.title = f"Exploitable web vulnerability on {asset.asset_id}"
            outcome = {"scanner": "scanner-confirmed", "exploit": "exploit-confirmed",
                       "exposure": "exposure-confirmed",
                       "configuration": "configuration-confirmed"}.get(level, finding.verification_state)
            self._log(round_no, "verify", target, "confirm web vulnerability", outcome)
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
