"""The six response playbooks: load them, pick one for an incident, build checked parameters.

The pick is deterministic code over the incident's evidence (techniques,
source zone, target asset, user and process fields), not the LLM: triage is
advisory (E6 showed a planted "treat as benign" line flips about half of its
verdicts), so its suggestion is only shown next to the proposal.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import guards
from .config import Environment, SoarConfig

DIR = Path(__file__).with_name("playbooks")
REQUIRED_KEYS = {"id", "title", "summary", "contract_action", "scenarios", "params", "approvals", "rollback", "verify"}
PARAM_KINDS = {"ip", "user", "process", "int", "bool", "soc_ip"}

CREDENTIAL = ("T1110", "T1558", "T1078", "T1098", "T1136", "T1003", "T1552", "T1555")
LATERAL = ("T1021", "T1046", "T1018", "T1570", "T1210", "T1135", "T1018", "T1595", "T1049", "T1016")
LLM_HINTS = ("prompt", "jailbreak", "llm", "injection_llm", "AML.")


@dataclass
class Playbook:
    id: str
    title: str
    summary: str
    contract_action: str
    scenarios: list[str]
    params: dict[str, dict[str, Any]]
    approvals: str
    rollback: dict[str, Any]
    verify: list[str]
    when: str = ""
    ttl_hours: float | None = None
    attack_mitigations: list[str] = field(default_factory=list)
    nist_csf: list[str] = field(default_factory=list)

    @property
    def rollback_supported(self) -> bool:
        return self.rollback.get("supported") in (True, "partial")


def load_all(directory: Path = DIR) -> dict[str, Playbook]:
    books = {}
    for path in sorted(directory.glob("*.yaml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        missing = REQUIRED_KEYS - set(raw)
        if missing:
            raise ValueError(f"{path.name}: missing {sorted(missing)}")
        if raw["id"] != path.stem:
            raise ValueError(f"{path.name}: id {raw['id']!r} must match the file name")
        for name, spec in raw["params"].items():
            if spec.get("kind") not in PARAM_KINDS:
                raise ValueError(f"{path.name}: param {name} has unknown kind {spec.get('kind')!r}")
        books[raw["id"]] = Playbook(**{k: raw[k] for k in raw if k in Playbook.__dataclass_fields__})
    return books


def build_params(pb: Playbook, facts: dict[str, Any], cfg: SoarConfig, env: Environment,
                 overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Fill and check every parameter. Raises GuardError on any bad or protected value."""
    overrides = overrides or {}
    out: dict[str, Any] = {}
    for name, spec in pb.params.items():
        src = spec.get("from")
        if name in overrides:
            value = overrides[name]
        elif src and src.startswith("adapter."):
            _, settings = env.adapter_for(pb.id)
            value = settings.get(src.split(".", 1)[1], spec.get("default"))
        elif src:
            value = facts.get(src)
        else:
            value = spec.get("default")
        required = spec.get("required", True)
        kind = spec["kind"]
        if kind == "soc_ip":
            out[name] = env.soc_ip
            continue
        if value in (None, ""):
            if required:
                raise guards.GuardError("missing_param", f"{pb.id} needs {name} ({spec.get('help', '')}) and the evidence has none")
            out[name] = spec.get("default")
            continue
        if kind == "ip" and spec.get("on_refused") == "drop":
            # Verification-only values: one the guards refuse (a loopback client, a
            # protected address) is left out and never used, instead of refusing the action.
            try:
                out[name] = guards.check_ip(value, cfg, env, field=name)
            except guards.GuardError:
                out[name] = None
        elif kind == "ip":
            out[name] = guards.check_ip(value, cfg, env, field=name)
        elif kind == "user":
            out[name] = guards.check_user(value, cfg)
        elif kind == "process":
            out[name] = guards.check_process(value)
        elif kind == "int":
            try:
                n = int(value)
            except (TypeError, ValueError):
                raise guards.GuardError("bad_int", f"{name}={value!r}") from None
            if not spec.get("min", 0) <= n <= spec.get("max", 10**6):
                raise guards.GuardError("out_of_range", f"{name}={n} outside {spec.get('min')}..{spec.get('max')}")
            out[name] = n
        elif kind == "bool":
            out[name] = value if isinstance(value, bool) else str(value).lower() in ("1", "true", "yes")
    return out


def _has(techniques: list[str], prefixes: tuple[str, ...]) -> bool:
    return any(t.startswith(p) for t in techniques for p in prefixes)


def select(facts: dict[str, Any], env: Environment) -> list[tuple[str, str]]:
    """Ranked (playbook, reason) candidates for an incident; empty means no containment fits."""
    techs = [str(t) for t in facts.get("mitre_techniques") or []]
    text = " ".join(str(x) for x in (facts.get("categories") or []) + list(facts.get("detectors") or [])).lower()
    src, asset = facts.get("source_ip"), (facts.get("asset_id") or "")
    src_inside = env.is_internal(src)
    out: list[tuple[str, str]] = []

    def add(pb: str, why: str) -> None:
        if pb not in [p for p, _ in out]:
            out.append((pb, why))

    if asset.startswith("AI-") or any(h.lower() in text for h in LLM_HINTS) or _has(techs, ("AML.",)):
        add("rate_limit_llm_endpoint", "prompt abuse against the LLM endpoint")
    if facts.get("user") and _has(techs, CREDENTIAL):
        add("disable_ad_account", f"credential abuse with account {facts['user']}")
    if facts.get("process") and facts.get("host_ip"):
        add("kill_process_isolate_endpoint", f"malicious process {facts['process']} on {facts['host_ip']}")
    if src and src_inside:
        why = "inside host scanning or moving laterally" if _has(techs, LATERAL) else "inside host is the attack source"
        if float(facts.get("same_subnet_share") or 0) >= 0.5:
            # most of its traffic stays on its own VLAN and never crosses the core firewall
            add("quarantine_switchport", "inside host attacks its own VLAN, which the core firewall never sees")
        add("isolate_host_core", why)
        add("quarantine_switchport", "stronger isolation: also stops same-VLAN traffic")
    elif src:
        add("block_ip_edge", "outside source attacking the lab")
    return out
