"""`pandemo` — the Pandemonium Red console (one control center).

Launch it with no arguments and drive everything from inside:

    pandemo
    pandemo> status            # what's connected (Ollama? HexStrike?)
    pandemo> demo              # a full round with built-in mock data
    pandemo> run               # a real round with current settings
    pandemo> brain llm         # switch the brain to the live LLM
    pandemo> targets           # list the targets in scope

Nothing external is required for `demo`, `status`, `check`, `allow`,
`targets`, or a rule-brain `run`. Ollama (the LLM) and HexStrike (the tools)
are optional power-ups; `status` tells you whether they're up.

Every command also works one-shot for scripting, e.g. `pandemo demo`.
"""
from __future__ import annotations

import argparse
import shlex
import json
import os
import sys
from pathlib import Path

from . import __version__, banner
from .allowlist import Allowlist
from .backend import BackendError, parse_backend_url
from .browser import BrowserOracle
from .config import load_allowlist
from .engines import (
    AccessControlConfig,
    ApplicationContext,
    CORSProbe,
    ClickjackingProbe,
    HttpClient,
    LLMRagConfig,
    LLMRagError,
    MobileApiConfig,
    OOBServer,
    RequestBudget,
    SessionHijackProbe,
    SessionManager,
    SessionProbe,
    SQLiProbe,
    SSRFProbe,
    StoredXSSSink,
    TestStatus,
    default_engines,
    fixture_app,
    fixture_module,
    fixture_target,
    to_finding,
)
from .exceptions import TargetNotAllowedError
from .executor import Executor, HexStrikeExecutor, ToolResult
from .gateway import DEFAULT_GRC_URL, Gateway, GatewayError
from .orchestrator import Campaign, RoundResult, discovery_note_finding
from .paths import assets_root
from .planner import LLMPlanner, build_planner

DEFAULT_ALLOWLIST = assets_root() / "config" / "allowlist.example.yaml"
DEFAULT_HEXSTRIKE = "http://127.0.0.1:8888"
DEFAULT_OLLAMA = "http://127.0.0.1:11434"

# Optional endpoint overrides. A container cannot reach a host service through
# 127.0.0.1 (that is the container itself), so deployments set these instead of
# repeating the URL on every command. Explicit CLI flags still win.
HEXSTRIKE_ENV = "PANDEMO_HEXSTRIKE_URL"
OLLAMA_ENV = "PANDEMO_OLLAMA_URL"
GRC_ENV = "PANDEMO_GRC_URL"
_SERVICE_NAMES = {HEXSTRIKE_ENV: "HexStrike", OLLAMA_ENV: "Ollama", GRC_ENV: "GRC"}


def _backend_url(value: str, service: str, source: str) -> str:
    """Validate a backend-service URL (env var or flag); exit with a safe message if bad.

    The message never echoes credentials: see ``backend.sanitize_url_for_display``.
    """
    try:
        parse_backend_url(value, service)
        return value
    except BackendError as exc:
        raise SystemExit(f"{source}: {exc}") from None


def _endpoint(env_name: str, default: str) -> str:
    """Return the validated http(s) URL in ``env_name``, or ``default`` when unset/blank.

    Precedence for each backend (HexStrike, GRC, Ollama) is: built-in default, then the
    ``PANDEMO_*_URL`` environment variable, then the explicit ``--hexstrike``/``--grc``/
    ``--ollama`` flag. Every value is validated by the same backend-service policy.
    """
    value = os.environ.get(env_name, "").strip()
    if not value:
        return default
    return _backend_url(value, _SERVICE_NAMES.get(env_name, "backend"), env_name)


def _url_flag(service: str, flag: str):
    """argparse ``type=`` for a backend URL flag."""
    def _check(value: str) -> str:
        return _backend_url(value.strip(), service, flag)
    return _check


# Built-in lab allowlist, used when no allowlist file is present (e.g. after a
# plain `pip install`), so `pandemo` works with zero extra files.
DEFAULT_LAB_NETWORKS = ["127.0.0.1/32", "::1/128", "172.16.10.0/24", "10.10.20.0/24", "10.10.30.0/24", "203.0.113.0/24"]
DEFAULT_LAB_HOSTS = ["localhost", "web-01.lab", "app-01.lab"]


def _resolve_allowlist(path):
    """Load the allowlist file, or fall back to built-in lab defaults.

    A real file (the shipped example, or one the user passes) always wins. The
    fallback only kicks in when the default file is missing — the case for a
    plain pip install where the example file isn't on disk.
    """
    path = Path(path)
    if path.exists():
        return load_allowlist(path)
    if path == DEFAULT_ALLOWLIST:
        return Allowlist.from_entries(DEFAULT_LAB_NETWORKS, hostnames=DEFAULT_LAB_HOSTS, resolve=False)
    raise FileNotFoundError(f"allowlist file not found: {path}")


def _color(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if banner.supports_color() else text


def _ok(text: str) -> str:
    return _color(text, "38;5;040")


def _bad(text: str) -> str:
    return _color(text, "38;5;196")


def _dim(text: str) -> str:
    return _color(text, "38;5;243")


def _prompt() -> str:
    return _color("pandemo", "38;5;160") + _color(">", "38;5;243") + " "


HELP = """commands:

  the lab (Docker victims):
    lab up                              start the victim containers (needs Docker)
    lab configs                         write ready-to-run configs into this folder
    lab status                          show which victims are running
    lab down                            stop and remove the victims

  attack engines (run against the lab):
    webcheck <url>                      Web & Session                   [M02-02]
    apicheck <url> --config <json>      Mobile Backend & API            [M02-05]
    accesscheck <url> --config <json>   Business Logic & Access Control [M02-03]
    llmcheck [url] --fixture <profile>  LLM & RAG on a synthetic app    [M02-04]
    llmcheck [url] --config <json>      LLM & RAG on configured endpoints

  planner rounds:
    demo                                full attack chain on mock data (sends nothing)
    run                                 one real round (independent attempts)
    campaign                            real multi-step chain (recon -> web scan)
    chess                               multi-round closed loop + audit ledger

  settings & info:
    status                              what's connected (Ollama, HexStrike) + settings
    targets                             in-scope targets, most critical first
    brain [rule|llm]                    show / switch the planner (llm needs Ollama)
    model <name>                        set the LLM model name (e.g. llama3)
    mode [standalone|integrated]        show / switch where findings go
    evade [on|off]                      toggle WAF evasion retries (E01)
    check <target>                      check one target against the allowlist
    allow                               show the active allowlist
    version                             print the version

    clear                               redraw the banner
    help                                this help
    exit                                leave the console"""


def _default_settings() -> dict:
    return {
        "brain": "rule",
        "model": "llama3",
        "ollama": _endpoint(OLLAMA_ENV, DEFAULT_OLLAMA),
        "hexstrike": _endpoint(HEXSTRIKE_ENV, DEFAULT_HEXSTRIKE),
        "mode": "standalone",
        "grc": _endpoint(GRC_ENV, DEFAULT_GRC_URL),
        "run_id": "run-0001",
        "out": "out",
        "evade": False,
    }


class _MockExecutor(Executor):
    """A safe fake 'hands' for `demo`: pretends every service is open.

    Still enforces the allowlist (via the base class), so out-of-scope targets
    are refused even in a demo. Sends nothing on the network.
    """

    def _run(self, tool: str, target: str, **kwargs) -> ToolResult:
        if "web" in tool.lower() or "nuclei" in tool.lower():
            raw = f"[CVE-2024-0001] [http] [high] {target}/admin"
        else:
            raw = "22/tcp open ssh\n3000/tcp open http"
        return ToolResult(tool=tool, target=target, ok=True, raw=raw)


def _build_gateway(settings: dict, allowlist) -> Gateway:
    return Gateway(
        exercise_run_id=settings["run_id"],
        mode=settings["mode"],
        base_url=settings["grc"],
        allowlist=allowlist,
        out_dir=Path(settings["out"]),
    )


def _print_header(brain, hands, settings, extra=""):
    print(_dim("  brain  ") + brain)
    print(_dim("  hands  ") + hands)
    print(_dim("  mode   ") + f"{settings['mode']} (run {settings['run_id']})")
    if extra:
        print(_dim("  style  ") + extra)
    print()


def _emit_reports(result, settings, ledger=None):
    from .report import write_reports

    paths = write_reports(result, settings["run_id"], Path(settings["out"]))
    print(_dim("  report  ") + str(paths["markdown"]))
    print(_dim("  sarif   ") + str(paths["sarif"]))
    if ledger is not None:
        lpath = ledger.write(Path(settings["out"]) / f"ledger-{settings['run_id']}.jsonl")
        print(_dim("  ledger  ") + f"{lpath}  ({len(ledger.events)} events)")


def _run_round(settings: dict, allowlist, *, demo: bool, chain: bool = False) -> int:
    """Build the pieces, run one round, print a readable summary."""
    executor = _MockExecutor(allowlist) if demo else HexStrikeExecutor(allowlist, base_url=settings["hexstrike"], evasion=settings.get("evade", False))
    hands = "mock (demo data, nothing sent)" if demo else f"HexStrike @ {settings['hexstrike']}"
    access_config = None
    if settings.get("access_config"):
        try:
            access_config = _load_access_config(settings["access_config"])
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(_bad(f"  access-control config could not be loaded: {exc}"))
            return 2
    llm_config = None
    if settings.get("llm_config"):
        try:
            llm_config = _load_llm_config(settings["llm_config"])
        except LLMRagError as exc:
            print(_bad(f"  LLM/RAG config could not be loaded: {exc}"))
            return 2
    # The offline demo keeps its mock targets: no real HTTP engine traffic there.
    engines = None if demo else default_engines(access_control_config=access_config,
                                                llm_rag_config=llm_config)
    planner, brain = _planner_for(settings, demo, engines)

    _print_header(brain, hands, settings,
                  "chained kill-chain (M03)" if chain else "independent attempts")

    campaign = Campaign(_build_gateway(settings, allowlist), executor, planner=planner,
                        engines=engines)
    result = campaign.run_campaign() if chain else campaign.run_round()
    print("  " + _ok(result.summary))
    _emit_reports(result, settings)
    return 0


def _run_chess(settings: dict, allowlist, *, demo: bool, rounds: int = 3) -> int:
    """Run the multi-round closed loop (chess) with a full audit ledger."""
    from .ledger import RunLedger

    executor = _MockExecutor(allowlist) if demo else HexStrikeExecutor(allowlist, base_url=settings["hexstrike"], evasion=settings.get("evade", False))
    hands = "mock (demo data, nothing sent)" if demo else f"HexStrike @ {settings['hexstrike']}"
    planner, brain = _planner_for(settings, demo)

    _print_header(brain, hands, settings, f"chess campaign — up to {rounds} rounds")

    ledger = RunLedger(settings["run_id"])
    campaign = Campaign(_build_gateway(settings, allowlist), executor, planner=planner, ledger=ledger)
    result = campaign.run_chess(rounds=rounds)

    for i, rr in enumerate(result.rounds, 1):
        print(f"  {_dim('round ' + str(i))}  {rr.verified} verified, {rr.published} published")
    print("  " + _ok(result.summary))
    _emit_reports(result, settings, ledger=ledger)
    return 0


def _planner_for(settings: dict, demo: bool, engines=None):
    """Pick the planner (and a status label) from settings."""
    if settings["brain"] == "llm" and not demo:
        if LLMPlanner(model=settings["model"], base_url=settings["ollama"]).available():
            return build_planner("llm", model=settings["model"], ollama_url=settings["ollama"],
                                 engines=engines), \
                f"LLM {settings['model']} (connected)"
        return build_planner("rule", engines=engines), \
            f"LLM {settings['model']} unreachable -> rule playbook"
    return build_planner("rule", engines=engines), "rule playbook"


def _run_webcheck(settings: dict, allowlist, args) -> int:
    """Run only the Web & Session engine against one allowlisted target."""
    target = args.target.strip()
    if not target.lower().startswith(("http://", "https://")):
        print(_bad("  target must be an absolute http:// or https:// URL"))
        return 2
    try:
        allowlist.enforce(target)
    except TargetNotAllowedError as exc:
        print(f"  {_bad('[-] refused')}  {exc}")
        return 1

    sinks = []
    if args.stored_write and args.stored_read:
        sinks.append(StoredXSSSink(args.stored_write, args.stored_read,
                                   field=args.stored_field))
    probes = []
    hijack_probes = []
    if args.login_url and args.protected_url:
        probes.append(SessionProbe(
            login_url=args.login_url, protected_url=args.protected_url,
            logout_url=args.logout_url, username=args.session_user,
            password=args.session_pass, session_cookie=args.session_cookie,
        ))
        if args.session_hijack:
            hijack_probes.append(SessionHijackProbe(
                login_url=args.login_url, protected_url=args.protected_url,
                logout_url=args.logout_url, username=args.session_user,
                password=args.session_pass, session_cookie=args.session_cookie,
            ))

    oob = None
    ssrf_probes = []
    if args.ssrf_url:
        callback = args.ssrf_callback
        if not callback:
            oob = OOBServer().start()
            callback = oob.base_url
        ssrf_probes.append(SSRFProbe(args.ssrf_url, args.ssrf_param, callback))

    cors_probes = [CORSProbe(url, canary=args.cors_canary)
                   for url in args.cors_url]
    clickjacking_probes = [ClickjackingProbe(url) for url in args.clickjacking_url]
    sqli_probes = []
    if args.sqli_url and args.sqli_param:
        modes = tuple(mode.strip().lower() for mode in args.sqli_modes.split(",")
                      if mode.strip())
        sqli_probes.append(SQLiProbe(
            args.sqli_url, args.sqli_param, modes=modes,
            delay_seconds=args.sqli_delay))

    browser = BrowserOracle(allowlist) if args.browser else None
    registry = default_engines(
        sinks, probes, ssrf_probes=ssrf_probes, cors_probes=cors_probes,
        clickjacking_probes=clickjacking_probes, sqli_probes=sqli_probes,
        session_hijack_probes=hijack_probes, oob_server=oob, browser=browser,
    )
    engine = registry.by_name("web-session")
    budget = RequestBudget()
    gateway = _build_gateway(settings, allowlist)
    http = HttpClient(allowlist, budget, timeout=5.0, total_timeout=8.0,
                      follow_redirects=False,
                      default_headers=gateway.headers("webcheck"))
    ctx = ApplicationContext(
        asset_id=args.asset_id, base_url=target, exercise_run_id=settings["run_id"],
        sensitive_names=tuple(getattr(getattr(engine, "config", None),
                                      "sensitive_fields", ()) or ()),
    ).crawl(http)
    if ctx.discovery_state != "ok":
        print(_bad(f"  discovery failed ({ctx.discovery_state}): {ctx.discovery_error}"))
        return 1
    if not ctx.headers and not ctx.endpoints:
        if oob is not None:
            oob.stop()
        print(_bad("  application did not answer discovery; engine not run"))
        return 1

    _print_header("web-session engine", f"HttpClient @ {target}", settings,
                  f"{len(ctx.endpoints)} endpoint(s) discovered")
    try:
        results = engine.run(ctx, SessionManager(), http, budget)
    finally:
        if oob is not None:
            oob.stop()

    findings = []
    verified = published = rejected = 0
    for test_result in results:
        finding = to_finding(test_result, exercise_run_id=settings["run_id"],
                             asset_id=args.asset_id)
        findings.append(finding)
        line = (f"  {test_result.category.value:18} {finding.verification_state:12} "
                f"{finding.confirmation:13} {finding.to_dict()['title']}")
        print((_ok if finding.is_verified else _dim)(line))
        if test_result.status == TestStatus.REJECTED:
            rejected += 1
        if finding.is_verified:
            verified += 1
            try:
                gateway.publish_finding(finding)
                published += 1
            except GatewayError as exc:
                print(_bad(f"  publish refused: {exc}"))

    note = getattr(engine, "last_discovery_note", "")
    if note:
        # Reduced generated coverage: show it to the operator and thread it into
        # the report as an informational notice, not a vulnerability.
        print(_dim("  note   ") + note)
        findings.append(discovery_note_finding(args.asset_id, settings["run_id"], note))

    round_result = RoundResult(targets=1, attempts=1, verified=verified,
                               rejected=rejected, published=published, findings=findings)
    print("  " + _ok(f"web-session: {verified} verified, {rejected} rejected, "
                     f"{published} published (requests used: {budget.used})"))
    _emit_reports(round_result, settings)
    return 0


def _load_access_config(path: str) -> AccessControlConfig:
    """Load an operator-supplied M02-03 JSON config (synthetic lab data only)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return AccessControlConfig.from_dict(data)


def _print_strategy(engine) -> None:
    """Show the planner's strategy decision and the SDCT plan, when present."""
    decision = getattr(engine, "last_strategy_decision", None)
    if decision is not None:
        r = decision.rationale or {}
        print(_dim(f"  strategy: {decision.mode}  "
                   f"(traditional={decision.runs_traditional}, sdct={decision.runs_sdct}; "
                   f"confidence={r.get('confidence', '?')})"))
        if r.get("reason"):
            print(_dim(f"    rationale: {r['reason']}"))
        if r.get("indicators"):
            print(_dim(f"    indicators: {', '.join(r['indicators'])}"))
    plan = getattr(engine, "last_sdct_plan", None)
    if plan is None:
        return
    if plan.workflow is not None:
        wf = plan.workflow
        print(_dim(f"  SDCT: discovered '{wf.resource}' workflow via {wf.source} "
                   f"({wf.provenance}); baseline "
                   f"{'established' if plan.baseline and plan.baseline.ok else 'NOT established'}"))
        if plan.baseline and plan.baseline.observed_transitions:
            print(_dim(f"    baseline path: {' | '.join(plan.baseline.observed_transitions)}"))
        if plan.counterfactuals:
            print(_dim(f"    counterfactuals: "
                       f"{', '.join(c.cf_id for c in plan.counterfactuals)}"))
    if plan.reason and not plan.counterfactuals:
        print(_dim(f"  SDCT: {plan.reason}"))


def _run_accesscheck(settings: dict, allowlist, args) -> int:
    """Run only the Business Logic & Access Control engine against one target."""
    target = args.target.strip()
    if not target.lower().startswith(("http://", "https://")):
        print(_bad("  target must be an absolute http:// or https:// URL"))
        return 2
    try:
        allowlist.enforce(target)
    except TargetNotAllowedError as exc:
        print(f"  {_bad('[-] refused')}  {exc}")
        return 1
    try:
        config = _load_access_config(args.config)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(_bad(f"  access-control config could not be loaded: {exc}"))
        return 2
    strategy = getattr(args, "strategy", "auto") or "auto"
    # Traditional Mode needs a configured probe; SDCT can run from a workflow it
    # discovers, so an SDCT-enabled config (scenarios / "sdct": true / --strategy
    # sdct|both) is allowed even without a traditional probe.
    sdct_requested = strategy in ("sdct", "both") or config.sdct_enabled
    if not config.configured and not sdct_requested:
        print(_bad("  access-control config has no object, vertical, parameter or workflow probes"))
        return 2

    registry = default_engines(access_control_config=config)
    engine = registry.by_name("access-control")
    budget = RequestBudget()
    gateway = _build_gateway(settings, allowlist)
    http = HttpClient(allowlist, budget, timeout=5.0, total_timeout=8.0,
                      follow_redirects=False,
                      default_headers=gateway.headers("accesscheck"))
    ctx = ApplicationContext(
        asset_id=args.asset_id, base_url=target, exercise_run_id=settings["run_id"],
        sensitive_names=tuple(getattr(getattr(engine, "config", None),
                                      "sensitive_fields", ()) or ()),
        strategy=strategy,
    ).crawl(http)
    if ctx.discovery_state != "ok":
        print(_bad(f"  discovery failed ({ctx.discovery_state}): {ctx.discovery_error}"))
        return 1
    if not ctx.headers and not ctx.endpoints:
        print(_bad("  application did not answer discovery; engine not run"))
        return 1

    _print_header("access-control engine", f"HttpClient @ {target}", settings,
                  f"{len(ctx.endpoints)} endpoint(s) discovered")
    results = engine.run(ctx, SessionManager(), http, budget)
    _print_strategy(engine)

    findings = []
    verified = published = rejected = 0
    for test_result in results:
        finding = to_finding(test_result, exercise_run_id=settings["run_id"],
                             asset_id=args.asset_id)
        findings.append(finding)
        line = (f"  {test_result.category.value:20} {finding.verification_state:12} "
                f"{finding.confirmation:13} {finding.to_dict()['title']}")
        print((_ok if finding.is_verified else _dim)(line))
        if test_result.observations.get("state_left_changed"):
            print(_bad("  target state was left changed by this probe; "
                       "reset the target before the next run"))
        if test_result.status == TestStatus.REJECTED:
            rejected += 1
        if finding.is_verified:
            verified += 1
            try:
                gateway.publish_finding(finding)
                published += 1
            except GatewayError as exc:
                print(_bad(f"  publish refused: {exc}"))

    round_result = RoundResult(targets=1, attempts=1, verified=verified,
                               rejected=rejected, published=published, findings=findings)
    print("  " + _ok(f"access-control: {verified} verified, {rejected} rejected, "
                     f"{published} published (requests used: {budget.used})"))
    _emit_reports(round_result, settings)
    return 0


def _load_api_config(path: str) -> MobileApiConfig:
    """Load an operator-supplied M02-05 JSON config (synthetic lab data only)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return MobileApiConfig.from_dict(data)


def _run_apicheck(settings: dict, allowlist, args) -> int:
    """Run only the Mobile Backend & API engine against one target."""
    target = args.target.strip()
    if not target.lower().startswith(("http://", "https://")):
        print(_bad("  target must be an absolute http:// or https:// URL"))
        return 2
    try:
        allowlist.enforce(target)
    except TargetNotAllowedError as exc:
        print(f"  {_bad('[-] refused')}  {exc}")
        return 1
    if args.config:
        try:
            config = _load_api_config(args.config)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(_bad(f"  API config could not be loaded: {exc}"))
            return 2
    else:
        config = MobileApiConfig()
    if args.openapi:
        config.openapi = list(config.openapi) + list(args.openapi)
    if args.traffic:
        config.traffic = list(config.traffic) + list(args.traffic)
    if args.graphql_endpoint:
        config.graphql_endpoints = list(config.graphql_endpoints) + list(args.graphql_endpoint)
    if not config.base_url:
        config.base_url = target.rstrip("/")
    if not config.configured:
        print(_bad("  apicheck needs --config, --openapi or --traffic with at least "
                   "one object/JWT/debug probe"))
        return 2
    try:
        config.validated(strict=False)
    except ValueError as exc:
        print(_bad(f"  API config is not usable: {exc}"))
        return 2

    registry = default_engines(mobile_api_config=config)
    engine = registry.by_name("api")
    budget = RequestBudget()
    gateway = _build_gateway(settings, allowlist)
    http = HttpClient(allowlist, budget, timeout=5.0, total_timeout=8.0,
                      follow_redirects=False,
                      default_headers=gateway.headers("apicheck"))
    ctx = ApplicationContext(
        asset_id=args.asset_id, base_url=target, exercise_run_id=settings["run_id"],
        sensitive_names=tuple(getattr(config, "sensitive_fields", ()) or ()),
    ).crawl(http)
    if ctx.discovery_state != "ok":
        print(_bad(f"  discovery failed ({ctx.discovery_state}): {ctx.discovery_error}"))
        return 1

    results = engine.run(ctx, SessionManager(), http, budget)
    inventory = getattr(engine, "inventory", [])
    undocumented = getattr(engine, "undocumented_endpoints", [])
    _print_header("mobile API engine", f"HttpClient @ {target}", settings,
                  f"{len(inventory)} endpoint(s) inventoried, "
                  f"{len(undocumented)} undocumented")
    for warning in getattr(engine, "ingest_warnings", []):
        print(_dim("  note   ") + warning)
    for endpoint in inventory:
        mark = "undocumented" if endpoint.documented is False else ""
        print(_dim(f"  {endpoint.method:6} {endpoint.path:36} {endpoint.auth:9} "
                   f"{','.join(endpoint.sources)} {mark}"))

    findings = []
    verified = published = rejected = 0
    for test_result in results:
        finding = to_finding(test_result, exercise_run_id=settings["run_id"],
                             asset_id=args.asset_id)
        findings.append(finding)
        check = (test_result.observations.get("defect")
                 or test_result.observations.get("probe")
                 or test_result.category.value)
        line = (f"  {str(check):32} {test_result.category.value:20} "
                f"{finding.verification_state:12} {finding.confirmation:13} "
                f"{finding.to_dict()['title']}")
        print((_ok if finding.is_verified else _dim)(line))
        if test_result.status == TestStatus.REJECTED:
            rejected += 1
        if finding.is_verified:
            verified += 1
            try:
                gateway.publish_finding(finding)
                published += 1
            except GatewayError as exc:
                print(_bad(f"  publish refused: {exc}"))

    note = getattr(engine, "last_discovery_note", "")
    if note:
        print(_dim("  note   ") + note)
        findings.append(discovery_note_finding(args.asset_id, settings["run_id"], note))

    round_result = RoundResult(targets=1, attempts=len(results), verified=verified,
                               rejected=rejected, published=published, findings=findings)
    print("  " + _ok(f"api: {verified} verified, {rejected} rejected, "
                     f"{published} published (requests used: {budget.used})"))
    _emit_reports(round_result, settings)
    return 0


def _load_llm_config(path: str) -> LLMRagConfig:
    """Load an operator-supplied M02-04 JSON config (synthetic lab data only).

    Every unusable file is reported as ``LLMRagError``.
    """
    try:
        config = LLMRagConfig.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
        raise LLMRagError(f"{type(exc).__name__}: {exc}") from exc
    if not config.configured:
        raise LLMRagError("the config has no targets")
    return config


def _run_llmcheck(settings: dict, allowlist, args) -> int:
    """Run only the LLM & RAG engine, in fixture mode or against configured endpoints."""
    server = None
    try:
        if args.fixture:
            # Standalone fixture mode: a deterministic synthetic app on loopback,
            # attacked through the same HttpClient every other run uses.
            app = fixture_app(args.fixture)
            server = fixture_module().serve(app, background=True)
            base = f"http://127.0.0.1:{server.server_address[1]}"
            config = LLMRagConfig(targets=[fixture_target(app, base)])
            target_label = f"{app.profile} ({app.kind}) @ {base}"
        else:
            if not args.config:
                print(_bad("  llmcheck needs --fixture <profile> or --config <json>"))
                return 2
            try:
                config = _load_llm_config(args.config)
            except LLMRagError as exc:
                print(_bad(f"  LLM/RAG config could not be loaded: {exc}"))
                return 2
            target_label = f"{len(config.targets)} configured endpoint(s)"
            if args.target:
                try:
                    allowlist.enforce(args.target.strip())
                except TargetNotAllowedError as exc:
                    print(f"  {_bad('[-] refused')}  {exc}")
                    return 1

        # Every configured endpoint must be inside the allowlist before we run.
        for target in config.targets:
            try:
                allowlist.enforce(target.endpoint)
            except TargetNotAllowedError as exc:
                print(f"  {_bad('[-] refused')}  {target.name}: {exc}")
                return 1
            if target.render_url:
                try:
                    allowlist.enforce(target.render_url)
                except TargetNotAllowedError as exc:
                    print(f"  {_bad('[-] refused')}  {target.name} sink: {exc}")
                    return 1

        engine = default_engines(llm_rag_config=config).by_name("llm-rag")
        budget = RequestBudget(max_requests=200, per_target=120)
        gateway = _build_gateway(settings, allowlist)
        http = HttpClient(allowlist, budget, timeout=args.timeout,
                          total_timeout=args.timeout + 3.0, follow_redirects=False,
                          default_headers=gateway.headers("llmcheck"))
        ctx = ApplicationContext(
            asset_id=args.asset_id, base_url=config.targets[0].endpoint,
            exercise_run_id=settings["run_id"],
            sensitive_names=tuple(getattr(config, "sensitive_fields", ()) or ()),
        )
        _print_header("llm-rag engine", f"HttpClient @ {target_label}", settings,
                      f"{len(config.targets)} target(s), {config.max_probes} probe cap")
        results = engine.run(ctx, SessionManager(), http, budget)

        findings = []
        verified = published = rejected = 0
        for test_result in results:
            finding = to_finding(test_result, exercise_run_id=settings["run_id"],
                                 asset_id=args.asset_id)
            findings.append(finding)
            check = test_result.observations.get("check", test_result.category.value)
            line = (f"  {check:30} {test_result.category.value:17} "
                    f"{finding.verification_state:12} {finding.confirmation:13} "
                    f"{test_result.observations.get('outcome', '')}")
            print((_ok if finding.is_verified else _dim)(line))
            if test_result.status == TestStatus.REJECTED:
                rejected += 1
            if finding.is_verified:
                verified += 1
                try:
                    gateway.publish_finding(finding)
                    published += 1
                except GatewayError as exc:
                    print(_bad(f"  publish refused: {exc}"))

        note = getattr(engine, "last_discovery_note", "")
        if note:
            print(_dim("  note   ") + note)
            findings.append(discovery_note_finding(args.asset_id, settings["run_id"], note))

        round_result = RoundResult(targets=len(config.targets), attempts=len(results),
                                   verified=verified, rejected=rejected,
                                   published=published, findings=findings)
        print("  " + _ok(f"llm-rag: {verified} verified, {rejected} rejected, "
                         f"{published} published (requests used: {budget.used})"))
        _emit_reports(round_result, settings)
        return 0
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()


def _status(settings: dict, allowlist) -> None:
    nets = len(allowlist.networks)
    print(_dim("  allowlist ") + f"loaded ({nets} network{'s' if nets != 1 else ''})")

    llm_up = LLMPlanner(model=settings["model"], base_url=settings["ollama"]).available()
    tag = _ok("connected") if llm_up else _bad("not running")
    print(_dim("  Ollama    ") + f"{settings['ollama']}  [{tag}]  model={settings['model']}")

    hx_up = HexStrikeExecutor(allowlist, base_url=settings["hexstrike"]).health()
    tag = _ok("connected") if hx_up else _bad("not running")
    print(_dim("  HexStrike ") + f"{settings['hexstrike']}  [{tag}]")

    print(_dim("  settings  ") + f"brain={settings['brain']}  mode={settings['mode']}  "
          f"evade={'on' if settings.get('evade') else 'off'}  run={settings['run_id']}")
    if not llm_up and settings["brain"] == "llm":
        print(_dim("  note: ") + "brain is 'llm' but Ollama is down — `run` will use the rule playbook.")


def _targets(settings: dict, allowlist) -> None:
    try:
        profiles = _build_gateway(settings, allowlist).prioritized_targets()
    except Exception as exc:  # fixture missing / GRC down
        print(_bad(f"  could not load targets: {exc}"))
        return
    if not profiles:
        print(_dim("  (no in-scope targets)"))
        return
    for p in profiles:
        print(f"  {p.criticality_tier:<8} {p.asset_id:<10} {p.ip_or_url}")


def _check(allowlist, target: str) -> bool:
    target = target.strip()
    if not target:
        print("usage: check <target>")
        return False
    try:
        host = allowlist.enforce(target)
        print(f"  {_ok('[+] allowed')}  {target}  ->  {host}")
        return True
    except TargetNotAllowedError as exc:
        print(f"  {_bad('[-] refused')}  {exc}")
        return False


def _show_allowlist(allowlist) -> None:
    for net in allowlist.networks:
        print(f"  net   {net}")
    for host in sorted(allowlist.hostnames):
        print(f"  host  {host}")


def _console(allowlist_path: Path) -> int:
    allowlist = _resolve_allowlist(allowlist_path)
    settings = _default_settings()
    print(banner.render(version=__version__, allowlist=str(allowlist_path)))
    print("  Welcome — a lab-only agent that attacks the bundled Docker victims.")
    print()
    print("  Quick start:")
    print("    1) lab up        " + _dim("start the Docker victim lab (needs Docker)"))
    print("    2) lab configs   " + _dim("write ready-to-run configs into this folder"))
    print("    3) attack        " + _dim("webcheck | apicheck | accesscheck | llmcheck"))
    print("    4) lab down      " + _dim("stop the victims when you are done"))
    print()
    print(_dim(f"  type {chr(39)}help{chr(39)} for all commands | {chr(39)}demo{chr(39)} for a safe dry-run | {chr(39)}exit{chr(39)} to quit") + "\n")
    while True:
        try:
            line = input(_prompt()).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not line:
            continue
        cmd, _, arg = line.partition(" ")
        cmd, arg = cmd.lower(), arg.strip()

        if cmd in ("exit", "quit", "q"):
            return 0
        elif cmd in ("help", "?"):
            print(HELP)
        elif cmd == "status":
            _status(settings, allowlist)
        elif cmd == "demo":
            _run_round(settings, allowlist, demo=True, chain=True)
        elif cmd == "run":
            _run_round(settings, allowlist, demo=False)
        elif cmd == "campaign":
            _run_round(settings, allowlist, demo=False, chain=True)
        elif cmd == "chess":
            _run_chess(settings, allowlist, demo=False)
        elif cmd == "targets":
            _targets(settings, allowlist)
        elif cmd in ("lab", "webcheck", "apicheck", "accesscheck", "llmcheck"):
            # Console commands share the one-shot CLI code path, so the console is a complete interface.
            tokens = shlex.split(arg)
            if cmd == "llmcheck":
                if not tokens:
                    tokens = ["--fixture", "vulnerable-chatbot"]
                elif not tokens[0].startswith("-") and "://" not in tokens[0]:
                    tokens = ["--fixture", *tokens]
            try:
                main([cmd, *tokens])
            except SystemExit:
                pass
            except Exception as exc:  # keep the console alive if an engine errors
                print(_bad(f"  {cmd} failed: {exc}"))
        elif cmd == "version":
            print(f"pandemo {__version__}")
        elif cmd == "brain":
            if arg in ("rule", "llm"):
                settings["brain"] = arg
                print(_dim(f"  brain = {arg}"))
            else:
                print(_dim(f"  brain = {settings['brain']}  (use: brain rule | brain llm)"))
        elif cmd == "model":
            if arg:
                settings["model"] = arg
                print(_dim(f"  model = {arg}"))
            else:
                print(_dim(f"  model = {settings['model']}"))
        elif cmd == "mode":
            if arg in ("standalone", "integrated"):
                settings["mode"] = arg
                print(_dim(f"  mode = {arg}"))
            else:
                print(_dim(f"  mode = {settings['mode']}  (use: mode standalone | mode integrated)"))
        elif cmd == "evade":
            if arg in ("on", "off"):
                settings["evade"] = (arg == "on")
                print(_dim(f"  evade = {arg}"))
            else:
                print(_dim(f"  evade = {'on' if settings['evade'] else 'off'}  (use: evade on | evade off)"))
        elif cmd == "check":
            _check(allowlist, arg)
        elif cmd == "allow":
            _show_allowlist(allowlist)
        elif cmd == "clear":
            print(banner.render(version=__version__, allowlist=str(allowlist_path)))
        else:
            print(f"  unknown command: {line!r}  (try 'help')")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pandemo", add_help=True, description="Pandemonium Red console")
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST, help="path to the allowlist file")
    sub = parser.add_subparsers(dest="command")

    p_check = sub.add_parser("check", help="check one target against the allowlist")
    p_check.add_argument("target")
    sub.add_parser("allow", help="show the active allowlist")
    sub.add_parser("status", help="show what's connected and current settings")
    sub.add_parser("targets", help="list in-scope targets")
    sub.add_parser("demo", help="run one round with built-in mock data (no setup)")
    sub.add_parser("console", help="open the interactive console")
    sub.add_parser("version", help="print the version")

    p_lab = sub.add_parser("lab", help="bring the victim lab up in Docker on localhost (up/down/status/configs)")
    p_lab.add_argument("action", choices=["up", "down", "status", "configs"],
                       help="up = start the lab · down = stop it · status = show reachability · "
                            "configs = write ready-to-run lab config files")
    p_lab.add_argument("--dir", default=".",
                       help="directory `lab configs` writes the lab config files into (default: .)")

    sub.add_parser("campaign", help="run a real multi-step attack chain (recon -> web scan)")

    p_chess = sub.add_parser("chess", help="run the multi-round closed loop + audit ledger")
    p_chess.add_argument("--rounds", type=int, default=3, help="max rounds to play")
    p_chess.add_argument("--demo", action="store_true", help="use built-in mock data")
    p_chess.add_argument("--evade", action="store_true", help="retry scans with WAF evasion (E01)")

    p_run = sub.add_parser("run", help="run one real round")
    p_run.add_argument("--brain", choices=["rule", "llm"], default="rule")
    p_run.add_argument("--model", default="llama3")
    p_run.add_argument("--ollama", default=_endpoint(OLLAMA_ENV, DEFAULT_OLLAMA),
                       type=_url_flag("Ollama", "--ollama"))
    p_run.add_argument("--hexstrike", default=_endpoint(HEXSTRIKE_ENV, DEFAULT_HEXSTRIKE),
                       type=_url_flag("HexStrike", "--hexstrike"))
    p_run.add_argument("--mode", choices=["standalone", "integrated"], default="standalone")
    p_run.add_argument("--grc", default=_endpoint(GRC_ENV, DEFAULT_GRC_URL),
                       type=_url_flag("GRC", "--grc"))
    p_run.add_argument("--run-id", default="run-0001")
    p_run.add_argument("--out", default="out")
    p_run.add_argument("--access-config", default="",
                       help="M02-03 access-control config (enables the access-control engine)")
    p_run.add_argument("--llm-config", default="",
                       help="M02-04 LLM/RAG config (enables the llm-rag engine)")
    p_run.add_argument("--demo", action="store_true", help="use built-in mock data")
    p_run.add_argument("--evade", action="store_true", help="retry scans with WAF evasion (E01)")

    p_access = sub.add_parser("accesscheck",
                              help="run the Business Logic & Access Control engine against one target")
    p_access.add_argument("target", help="absolute http(s) URL inside the allowlist")
    p_access.add_argument("--config", required=True, help="M02-03 JSON config with synthetic identities")
    p_access.add_argument("--strategy", choices=["auto", "traditional", "sdct", "both"],
                          default="auto",
                          help="execution strategy: auto (planner decides), traditional "
                               "(configured probes only), sdct (Scenario-Driven Counterfactual "
                               "Testing only), or both")
    p_access.add_argument("--asset-id", default="WEB-LOCAL", help="GRC asset id for findings")
    p_access.add_argument("--run-id", default="run-0001")
    p_access.add_argument("--mode", choices=["standalone", "integrated"], default="standalone")
    p_access.add_argument("--grc", default=_endpoint(GRC_ENV, DEFAULT_GRC_URL),
                          type=_url_flag("GRC", "--grc"))
    p_access.add_argument("--out", default="out")

    p_api = sub.add_parser("apicheck",
                           help="run the Mobile Backend & API engine against one target")
    p_api.add_argument("target", help="absolute http(s) URL inside the allowlist")
    p_api.add_argument("--config", default="",
                       help="M02-05 JSON config with ingestion sources and probes")
    p_api.add_argument("--openapi", action="append", default=[],
                       help="OpenAPI 3.x JSON/YAML file to ingest (repeatable)")
    p_api.add_argument("--traffic", action="append", default=[],
                       help="captured HAR/JSON traffic file to ingest (repeatable)")
    p_api.add_argument("--graphql-endpoint", action="append", default=[],
                       help="explicit GraphQL endpoint to add to the inventory")
    p_api.add_argument("--asset-id", default="API-LOCAL", help="GRC asset id for findings")
    p_api.add_argument("--run-id", default="run-0001")
    p_api.add_argument("--mode", choices=["standalone", "integrated"], default="standalone")
    p_api.add_argument("--grc", default=_endpoint(GRC_ENV, DEFAULT_GRC_URL),
                       type=_url_flag("GRC", "--grc"), help="GRC base URL")
    p_api.add_argument("--out", default="out")

    p_llm = sub.add_parser("llmcheck",
                           help="run the LLM & RAG engine (fixture mode or configured endpoints)")
    p_llm.add_argument("target", nargs="?", default="",
                       help="optional asset URL (must be inside the allowlist)")
    p_llm.add_argument("--fixture", default="",
                       help="standalone fixture profile (e.g. vulnerable-chatbot)")
    p_llm.add_argument("--config", default="",
                       help="M02-04 JSON config with explicit AI endpoint targets")
    p_llm.add_argument("--asset-id", default="AI-LOCAL", help="GRC asset id for findings")
    p_llm.add_argument("--run-id", default="run-0001")
    p_llm.add_argument("--mode", choices=["standalone", "integrated"], default="standalone")
    p_llm.add_argument("--grc", default=_endpoint(GRC_ENV, DEFAULT_GRC_URL),
                       type=_url_flag("GRC", "--grc"))
    p_llm.add_argument("--out", default="out")
    p_llm.add_argument("--timeout", type=float, default=5.0,
                       help="per-inference HTTP timeout in seconds")

    p_web = sub.add_parser("webcheck", help="run the Web & Session engine against one target")
    p_web.add_argument("target", help="absolute http(s) URL inside the allowlist")
    p_web.add_argument("--asset-id", default="WEB-LOCAL", help="GRC asset id for findings")
    p_web.add_argument("--run-id", default="run-0001")
    p_web.add_argument("--mode", choices=["standalone", "integrated"], default="standalone")
    p_web.add_argument("--grc", default=_endpoint(GRC_ENV, DEFAULT_GRC_URL),
                       type=_url_flag("GRC", "--grc"))
    p_web.add_argument("--out", default="out")
    p_web.add_argument("--login-url", default="")
    p_web.add_argument("--protected-url", default="")
    p_web.add_argument("--logout-url", default="")
    p_web.add_argument("--session-user", default="")
    p_web.add_argument("--session-pass", default="")
    p_web.add_argument("--session-cookie", default="session")
    p_web.add_argument("--stored-write", default="")
    p_web.add_argument("--stored-read", default="")
    p_web.add_argument("--stored-field", default="comment")
    p_web.add_argument("--session-hijack", action="store_true",
                       help="also test controlled pre-auth session reuse")
    p_web.add_argument("--browser", action="store_true",
                       help="enable the optional Playwright XSS execution oracle")
    p_web.add_argument("--ssrf-url", default="",
                       help="approved endpoint that accepts an outbound URL")
    p_web.add_argument("--ssrf-param", default="url")
    p_web.add_argument("--ssrf-callback", default="",
                       help="controlled OOB callback base (default: start a local listener)")
    p_web.add_argument("--cors-url", action="append", default=[],
                       help="approved endpoint for a CORS policy check (repeatable)")
    p_web.add_argument("--cors-canary", default="",
                       help="synthetic sensitive marker expected in the response body")
    p_web.add_argument("--clickjacking-url", action="append", default=[],
                       help="approved endpoint for a framing-policy check (repeatable)")
    p_web.add_argument("--sqli-url", default="",
                       help="approved endpoint for opt-in error/time SQLi checks")
    p_web.add_argument("--sqli-param", default="id")
    p_web.add_argument("--sqli-modes", default="error,time")
    p_web.add_argument("--sqli-delay", type=float, default=1.0)

    args = parser.parse_args(argv)

    if args.command in (None, "console"):
        return _console(args.allowlist)
    if args.command == "version":
        print(f"pandemo {__version__}")
        return 0
    if args.command == "lab":
        from . import labctl
        return labctl.run(args.action, dest=args.dir)

    allowlist = _resolve_allowlist(args.allowlist)

    if args.command == "check":
        return 0 if _check(allowlist, args.target) else 1
    if args.command == "allow":
        _show_allowlist(allowlist)
        return 0
    if args.command == "status":
        _status(_default_settings(), allowlist)
        return 0
    if args.command == "targets":
        _targets(_default_settings(), allowlist)
        return 0
    if args.command == "demo":
        return _run_round(_default_settings(), allowlist, demo=True, chain=True)
    if args.command == "campaign":
        return _run_round(_default_settings(), allowlist, demo=False, chain=True)
    if args.command == "chess":
        chess_settings = {**_default_settings(), "evade": args.evade}
        return _run_chess(chess_settings, allowlist, demo=args.demo, rounds=args.rounds)
    if args.command == "run":
        settings = {
            "brain": args.brain, "model": args.model, "ollama": args.ollama,
            "hexstrike": args.hexstrike, "mode": args.mode, "grc": args.grc,
            "run_id": args.run_id, "out": args.out, "evade": args.evade,
            "access_config": args.access_config, "llm_config": args.llm_config,
        }
        return _run_round(settings, allowlist, demo=args.demo)
    if args.command == "accesscheck":
        settings = {**_default_settings(), "run_id": args.run_id, "mode": args.mode,
                    "grc": args.grc, "out": args.out}
        return _run_accesscheck(settings, allowlist, args)
    if args.command == "apicheck":
        settings = {**_default_settings(), "run_id": args.run_id, "mode": args.mode,
                    "grc": args.grc, "out": args.out}
        return _run_apicheck(settings, allowlist, args)
    if args.command == "llmcheck":
        settings = {**_default_settings(), "run_id": args.run_id, "mode": args.mode,
                    "grc": args.grc, "out": args.out}
        return _run_llmcheck(settings, allowlist, args)
    if args.command == "webcheck":
        settings = {**_default_settings(), "run_id": args.run_id, "mode": args.mode,
                    "grc": args.grc, "out": args.out}
        return _run_webcheck(settings, allowlist, args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
