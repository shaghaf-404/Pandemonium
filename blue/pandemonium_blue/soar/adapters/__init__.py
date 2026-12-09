"""One adapter per device; swap a vendor by swapping the adapter named in configs/soar/soar.yaml."""
from __future__ import annotations

from typing import Any, Callable

from .ad import ActiveDirectory
from .base import Adapter, AdapterError, Call, CallResult, Outcome
from .dockerlab import Agent, DockerNet, LinuxAccount, Netfilter
from .fortigate import FortiGate
from .llmapp import LlmApp
from .opnsense import OPNsense
from .sitelock import SiteLock
from .switch import Switch
from .wazuh import Wazuh

REGISTRY: dict[str, type[Adapter]] = {
    "fortigate": FortiGate, "opnsense": OPNsense, "switch": Switch, "ad": ActiveDirectory, "wazuh": Wazuh,
    "llmapp": LlmApp, "netfilter": Netfilter, "dockernet": DockerNet, "linuxacct": LinuxAccount, "agent": Agent,
    "sitelock": SiteLock,
}


def make(name: str, settings: dict[str, Any], mode: str, env=None, playbook: str | None = None,
         sender: Callable[[Call], CallResult] | None = None) -> Adapter:
    cls = REGISTRY.get(name)
    if cls is None:
        raise KeyError(f"unknown adapter {name!r}; known: {sorted(REGISTRY)}")
    if cls is Netfilter:
        return Netfilter(settings, mode, env, sender, chain="core" if playbook == "isolate_host_core" else "edge")
    return cls(settings, mode, env, sender)


__all__ = ["Adapter", "AdapterError", "Call", "CallResult", "Outcome", "REGISTRY", "make"]
