"""Safety rails every adapter call passes through, whatever asked for it.

Red controls much of what reaches SOAR: addresses in packets, user names in
log-on events, process names, HTTP paths. Any of it can end up as a
containment parameter. So each parameter is checked here against a strict
pattern before it is put into an API body, a switch command or a PowerShell
line, and the target is checked against the environment's allowlist and the
protected list. A check that fails raises :class:`GuardError`; nothing is
sent and the refusal is written to the audit log.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from .config import Environment, SoarConfig


class GuardError(ValueError):
    """A containment parameter or target was refused."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


# sAMAccountName: at most 20 characters, no spaces or shell/PowerShell metacharacters.
USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")
# Process image name, for example beacon or evil.exe.
PROCESS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# Cisco IOS interface names, for example GigabitEthernet0/1.
IFACE_RE = re.compile(r"^(GigabitEthernet|FastEthernet|Ethernet|TenGigabitEthernet)[0-9]{1,2}(/[0-9]{1,2}){1,2}$")
ASSET_RE = re.compile(r"^[A-Z0-9][A-Z0-9-]{0,31}$")
AGENT_RE = re.compile(r"^[0-9]{3,5}$")
CONTAINER_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")


def check_ip(value: Any, cfg: SoarConfig, env: Environment, field: str = "ip") -> str:
    """One IPv4 host inside the environment's allowlist and outside every protected range."""
    text = str(value or "").strip()
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError:
        raise GuardError("bad_ip", f"{field}={text!r} is not an IPv4 address") from None
    if net.version != 4:
        raise GuardError("bad_ip", f"{field}={text!r}: only IPv4 lab addresses are handled")
    if net.prefixlen < cfg.min_prefix_v4:
        raise GuardError("too_wide", f"{field}={text!r} covers {net.num_addresses} addresses; only single hosts are blocked")
    ip = net.network_address
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or str(ip).endswith(".255"):
        raise GuardError("bad_ip", f"{field}={text!r} is not a host address")
    for p in cfg.protected_cidrs:
        if ip in p:
            raise GuardError("protected", f"{field}={ip} is in protected range {p} (SOC, management or control plane)")
    if not any(ip in a for a in env.allow):
        raise GuardError("not_allowlisted", f"{field}={ip} is outside the {env.name} allowlist")
    return str(ip)


def check_user(value: Any, cfg: SoarConfig) -> str:
    text = str(value or "")
    if "\\" in text:              # DOMAIN\user -> user
        text = text.split("\\", 1)[1]
    if "@" in text:               # user@domain -> user
        text = text.split("@", 1)[0]
    if not USER_RE.fullmatch(text):
        raise GuardError("bad_user", f"user {value!r} does not match {USER_RE.pattern}")
    if text.lower() in cfg.protected_users:
        raise GuardError("protected", f"user {text!r} is protected (break-glass or service account)")
    return text


def check_process(value: Any) -> str:
    text = str(value or "")
    if not PROCESS_RE.fullmatch(text):
        raise GuardError("bad_process", f"process {value!r} does not match {PROCESS_RE.pattern}")
    return text


def check_iface(value: Any) -> str:
    text = str(value or "")
    if not IFACE_RE.fullmatch(text):
        raise GuardError("bad_interface", f"interface {value!r} is not an access port name")
    return text


def check_asset(value: Any, cfg: SoarConfig) -> str | None:
    if value in (None, ""):
        return None
    text = str(value)
    if not ASSET_RE.fullmatch(text):
        raise GuardError("bad_asset", f"asset {value!r} does not match {ASSET_RE.pattern}")
    if text.upper() in cfg.protected_assets:
        raise GuardError("protected", f"asset {text} is protected")
    return text


def check_choice(value: Any, pattern: re.Pattern, code: str) -> str:
    text = str(value or "")
    if not pattern.fullmatch(text):
        raise GuardError(code, f"{value!r} does not match {pattern.pattern}")
    return text


def check_mode(mode: str, cfg: SoarConfig, env: Environment, playbook: str | None = None) -> None:
    if mode not in ("dry-run", "live"):
        raise GuardError("bad_mode", f"mode {mode!r}")
    if mode == "live" and env.dry_run_only:
        raise GuardError("dry_run_only", f"environment {env.name} is dry-run only")
    if mode == "live" and playbook and env.live_playbooks is not None and playbook not in env.live_playbooks:
        raise GuardError("playbook_dry_run_only",
                         f"{playbook} is still dry-run only in {env.name}; add it to live_playbooks in soar.yaml once the team trusts it")
    if mode == "live" and cfg.halted:
        raise GuardError("halted", f"kill switch ({cfg.kill_switch_file.name} in the SOAR state folder) is on; no containment is applied")
