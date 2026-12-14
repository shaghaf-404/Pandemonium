"""SOAR settings: environments, allowlists, protected targets, approval rules."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..replay.compose import BLUE_DIR

CONFIG_PATH = BLUE_DIR / "configs" / "soar" / "soar.yaml"
VAR = BLUE_DIR / "var" / "soar"
MODES = ("dry-run", "live")


@dataclass
class Environment:
    name: str
    allow: list[ipaddress.IPv4Network]
    adapters: dict[str, dict[str, Any]]
    playbook_adapters: dict[str, str]
    dry_run_only: bool = False
    probes: dict[str, str] = field(default_factory=dict)
    services: dict[str, str] = field(default_factory=dict)
    internal: list[ipaddress.IPv4Network] = field(default_factory=list)
    soc_ip: str | None = None
    assets: dict[str, str] = field(default_factory=dict)
    #: Playbooks allowed to run live here; None means every playbook (no list in soar.yaml).
    live_playbooks: set[str] | None = None

    def is_internal(self, ip: str | None) -> bool:
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            return False
        return any(addr in n for n in self.internal)

    def adapter_for(self, playbook: str) -> tuple[str, dict[str, Any]]:
        name = self.playbook_adapters.get(playbook)
        if not name:
            raise KeyError(f"environment {self.name!r} has no adapter for playbook {playbook!r}")
        return name, dict(self.adapters.get(name) or {})


@dataclass
class SoarConfig:
    default_mode: str = "dry-run"
    proposal_ttl_minutes: float = 30.0
    approvals: dict[str, int] = field(default_factory=lambda: {"default": 1, "critical": 2, "rollback": 1})
    max_active_actions: int = 25
    min_prefix_v4: int = 32
    kill_switch_file: Path = VAR / "HALT"
    protected_cidrs: list[ipaddress.IPv4Network] = field(default_factory=list)
    protected_assets: set[str] = field(default_factory=set)
    protected_users: set[str] = field(default_factory=set)
    environments: dict[str, Environment] = field(default_factory=dict)
    var_dir: Path = VAR
    #: Tiered autonomy for Tier 3/4 assets (soar/autonomy.py, SRS M07-02).
    autonomy: dict[str, Any] = field(default_factory=dict)

    def env(self, name: str) -> Environment:
        if name not in self.environments:
            raise KeyError(f"unknown SOAR environment {name!r}; known: {sorted(self.environments)}")
        return self.environments[name]

    def required_approvals(self, criticality: str | None) -> int:
        return int(self.approvals.get("critical", 2)) if criticality == "critical" else int(self.approvals.get("default", 1))

    @property
    def halted(self) -> bool:
        return Path(self.kill_switch_file).exists()


#: Device keys for the EVE-NG range, one KEY=value per line. Git-ignored (var/),
#: copied from configs/soar/range.env.example and filled in by hand.
RANGE_ENV = VAR / "range.env"


def read_env_file(path: Path | str) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return out
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        if k.strip() and v:
            out[k.strip()] = v
    return out


def load_secrets(path: Path | str | None = None) -> list[str]:
    """Put the range keys into this process's environment (a variable already set wins). Returns the names."""
    import os
    loaded = []
    for k, v in read_env_file(path or RANGE_ENV).items():
        if k not in os.environ:
            os.environ[k] = v
            loaded.append(k)
    return loaded


def _nets(values) -> list[ipaddress.IPv4Network]:
    return [ipaddress.ip_network(str(v), strict=False) for v in values or []]


def load(path: Path | str | None = None, var_dir: Path | str | None = None) -> SoarConfig:
    raw = yaml.safe_load(Path(path or CONFIG_PATH).read_text(encoding="utf-8")) or {}
    var = Path(var_dir) if var_dir else VAR
    prot = raw.get("protected") or {}
    lim = raw.get("limits") or {}
    envs = {}
    for name, spec in (raw.get("environments") or {}).items():
        envs[name] = Environment(name=name, allow=_nets(spec.get("allow_cidrs")),
                                 adapters=spec.get("adapters") or {},
                                 playbook_adapters=spec.get("playbook_adapters") or {},
                                 dry_run_only=bool(spec.get("dry_run_only")),
                                 probes={str(k): str(v) for k, v in (spec.get("probes") or {}).items()},
                                 services={str(k): str(v) for k, v in (spec.get("services") or {}).items()},
                                 internal=_nets(spec.get("internal_cidrs")), soc_ip=spec.get("soc_ip"),
                                 assets={str(k): str(v) for k, v in (spec.get("assets") or {}).items()},
                                 live_playbooks=None if spec.get("live_playbooks") is None
                                 else {str(p) for p in spec.get("live_playbooks") or []})
    kill = Path(raw.get("kill_switch_file") or "var/soar/HALT")
    if not kill.is_absolute():
        kill = (var / kill.name) if var_dir else BLUE_DIR / kill
    mode = raw.get("default_mode", "dry-run")
    if mode not in MODES:
        raise ValueError(f"default_mode must be one of {MODES}")
    return SoarConfig(
        default_mode=mode,
        proposal_ttl_minutes=float(raw.get("proposal_ttl_minutes", 30)),
        approvals={**{"default": 1, "critical": 2, "rollback": 1}, **(raw.get("approvals") or {})},
        max_active_actions=int(lim.get("max_active_actions", 25)),
        min_prefix_v4=int(lim.get("min_prefix_v4", 32)),
        kill_switch_file=kill,
        protected_cidrs=_nets(prot.get("cidrs")),
        protected_assets={a.upper() for a in prot.get("assets") or []},
        protected_users={u.lower() for u in prot.get("users") or []},
        environments=envs,
        var_dir=var,
        autonomy=dict(raw.get("autonomy") or {}),
    )
