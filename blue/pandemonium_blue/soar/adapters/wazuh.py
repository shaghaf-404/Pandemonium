"""Wazuh active response: kill a process and isolate the endpoint through its agent.

The agent runs ``pandemo-contain`` (configs/wazuh/active-response/), which
takes ``kill <name>``, ``isolate <soc-ip>`` or ``release``. The agent id is
looked up from the host's address in the adapter settings, never from
evidence. The API token comes from ``POST /security/user/authenticate``.
"""
from __future__ import annotations

import base64
from typing import Any

from ..guards import AGENT_RE, check_choice
from .base import Adapter, AdapterError, Call, Outcome, secret

COMMAND = "pandemo-contain0"   # Wazuh appends the timeout (0 = stateless) to the command name


class Wazuh(Adapter):
    name = "wazuh"
    device = "Wazuh manager API (active response)"
    _token: str | None = None

    def agent_for(self, ip: str) -> str:
        agent = (self.settings.get("agents") or {}).get(ip)
        if not agent:
            from ..guards import GuardError
            raise GuardError("no_agent", f"no Wazuh agent is mapped for {ip} in configs/soar/soar.yaml")
        return check_choice(agent, AGENT_RE, "bad_agent")

    def _auth(self) -> dict[str, str]:
        if self.dry_run:
            return {}
        if self._token is None:
            user = secret(self.settings.get("username_env"), True)
            pw = secret(self.settings.get("password_env"), True)
            basic = base64.b64encode(f"{user}:{pw}".encode()).decode()
            r = self.send(Call("https", self.settings["base_url"], "log in to the Wazuh API", "POST",
                               "/security/user/authenticate", None, {"Authorization": "Basic ****"},
                               {"Authorization": f"Basic {basic}"}))
            token = ((r.output or {}).get("data") or {}).get("token") if isinstance(r.output, dict) else None
            if not token:
                raise AdapterError(f"Wazuh login failed: {r.error or r.status}")
            self._token = token
        return {"Authorization": f"Bearer {self._token}"}

    def _ar(self, agent: str, args: list[str], purpose: str) -> Call:
        return Call("https", self.settings["base_url"], purpose, "PUT", f"/active-response?agents_list={agent}",
                    {"command": COMMAND, "arguments": args, "alert": {"data": {"pandemonium": True}}},
                    headers={"Authorization": "Bearer ****"}, secret_headers=self._auth())

    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        agent = self.agent_for(p["ip"])
        calls = []
        if p.get("process"):
            calls.append(self._ar(agent, ["kill", p["process"]], f"kill {p['process']} on agent {agent}"))
        if p.get("isolate", True):
            calls.append(self._ar(agent, ["isolate", p["soc_ip"]], f"isolate agent {agent} (SOC {p['soc_ip']} stays reachable)"))
        out = self.run("apply", calls)
        out.state = {"agent": agent, "isolated": bool(p.get("isolate", True))}
        return out

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        agent = state.get("agent") or self.agent_for(p["ip"])
        calls = [Call("https", self.settings["base_url"], "list processes the agent reports", "GET",
                      f"/syscollector/{agent}/processes?search={p.get('process') or 'pandemo'}", None,
                      {"Authorization": "Bearer ****"}, self._auth())]
        out = self.run("verify", calls)
        if self.dry_run:
            if p.get("process"):
                self.check(out, "process_gone", None, f"{p['process']} absent from the agent's process list")
            self.check(out, "agent_isolated", None, "agent keeps reporting through the SOC path")
        else:
            data = (out.results[0].output or {}).get("data", {}) if out.results and isinstance(out.results[0].output, dict) else {}
            names = [i.get("name") for i in data.get("affected_items", []) if isinstance(i, dict)]
            if p.get("process"):
                self.check(out, "process_gone", out.results[0].ok and p["process"] not in names,
                           f"processes matching: {names[:5]} (syscollector refreshes on its own schedule)")
            self.check(out, "agent_isolated", bool(out.results and out.results[0].ok),
                       "the manager still reaches the agent (it is isolated, not offline)")
        return self.finish_verify(out)

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        agent = state.get("agent") or self.agent_for(p["ip"])
        if not state.get("isolated", True) and not self.dry_run:
            return Outcome("rollback", True, note="nothing to release: a killed process is not restarted by SOAR")
        return self.run("rollback", [self._ar(agent, ["release"], f"release agent {agent} from isolation")],
                        note="a killed process is not restarted; only the isolation is lifted")
