"""Cisco vIOS-L2 access switch over SSH (Netmiko): move a port to the quarantine VLAN.

The port is looked up from the host's address in the adapter settings (the
IP plan), never taken from evidence. Before the change the adapter reads the
port's current access VLAN so rollback can put it back exactly; the port is
bounced so the host notices the move.
"""
from __future__ import annotations

import re
from typing import Any

from ..guards import GuardError, check_iface
from .base import Adapter, Call, Outcome


class Switch(Adapter):
    name = "switch"
    device = "Cisco vIOS-L2 (Netmiko over SSH)"

    def port_for(self, ip: str) -> str:
        port = (self.settings.get("ports") or {}).get(ip)
        if not port:
            raise GuardError("no_port", f"no switch port is mapped for {ip} in configs/soar/soar.yaml")
        return check_iface(port)

    def _show(self, port: str, purpose: str) -> Call:
        return Call("ssh-cli", str(self.settings["host"]), purpose, "show", None, [f"show interfaces {port} switchport"])

    def _config(self, lines: list[str], purpose: str) -> Call:
        return Call("ssh-cli", str(self.settings["host"]), purpose, "config", None, lines)

    @staticmethod
    def _vlan(output: Any) -> int | None:
        m = re.search(r"Access Mode VLAN:\s*(\d+)", str(output or ""))
        return int(m.group(1)) if m else None

    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        port, qvlan = self.port_for(p["ip"]), int(self.settings.get("quarantine_vlan", 999))
        before = self.send(self._show(port, "read the port's current VLAN"))
        prev = self._vlan(before.output)
        cfg = self._config([f"interface {port}", f"description PANDEMO-QUARANTINE {action_id}",
                            f"switchport access vlan {qvlan}", "shutdown", "no shutdown"],
                           "move the port to the quarantine VLAN and bounce it")
        out = self.run("apply", [cfg])
        out.results.insert(0, before)
        out.state = {"port": port, "previous_vlan": prev, "quarantine_vlan": qvlan}
        if not self.dry_run and prev is None:
            out.ok = False
            out.note = "could not read the port's VLAN before the change"
        return out

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        port = state.get("port") or self.port_for(p["ip"])
        out = self.run("verify", [self._show(port, "read the port back")])
        q = state.get("quarantine_vlan", self.settings.get("quarantine_vlan", 999))
        if self.dry_run:
            self.check(out, "port_in_quarantine", None, f"{port} access VLAN {q}")
        else:
            got = self._vlan(out.results[0].output) if out.results else None
            self.check(out, "port_in_quarantine", got == int(q), f"{port} access VLAN {got}, wanted {q}")
        return self.finish_verify(out)

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        port = state.get("port") or self.port_for(p["ip"])
        prev = state.get("previous_vlan")
        if not self.dry_run and prev is None:
            return Outcome("rollback", False, note="previous VLAN unknown; restore the port by hand")
        lines = [f"interface {port}", "no description", f"switchport access vlan {int(prev or 20)}", "shutdown", "no shutdown"]
        return self.run("rollback", [self._config(lines, "restore the port's VLAN")])
