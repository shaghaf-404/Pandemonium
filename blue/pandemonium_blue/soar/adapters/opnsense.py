"""OPNsense core firewall: isolate one inside host with an alias.

A floating rule set up once by hand blocks traffic from and to the alias
``PANDEMO_ISOLATE`` on every internal interface, with a pass rule above it
for the SOC net so analysts can still reach the host. The adapter only adds
or removes the host's address in that alias (``alias_util``), which takes
effect without a full rule reload.

Existing states: OPNsense keeps established connections until their state
expires, so ``kill_states`` drops the host's states right after the alias
change; otherwise a reverse shell opened before the block would survive it.
"""
from __future__ import annotations

import base64
from typing import Any
from urllib.parse import quote

from .base import Adapter, Call, Outcome, secret


class OPNsense(Adapter):
    name = "opnsense"
    device = "OPNsense (REST API, alias_util)"

    def _call(self, method: str, path: str, purpose: str, body: Any = None) -> Call:
        key = secret(self.settings.get("key_env"), required=not self.dry_run)
        sec = secret(self.settings.get("secret_env"), required=not self.dry_run)
        auth = {"Authorization": "Basic " + base64.b64encode(f"{key}:{sec}".encode()).decode()} if key else {}
        return Call("https", self.settings["base_url"], purpose, method, path, body,
                    headers={"Authorization": "Basic ****"}, secret_headers=auth)

    @property
    def alias(self) -> str:
        return quote(self.settings.get("alias", "PANDEMO_ISOLATE"))

    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        calls = [
            self._call("POST", f"/api/firewall/alias_util/add/{self.alias}", "add the host to the isolation alias",
                       {"address": p["ip"]}),
            self._call("POST", "/api/diagnostics/firewall/kill_states", "drop the host's open connections",
                       {"filter": p["ip"]}),
        ]
        return self.run("apply", calls)

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        out = self.run("verify", [self._call("GET", f"/api/firewall/alias_util/list/{self.alias}", "list the alias")])
        if self.dry_run:
            self.check(out, "alias_member", None, f"{p['ip']} listed in {self.alias}")
        else:
            rows = (out.results[0].output or {}).get("rows", []) if out.results and isinstance(out.results[0].output, dict) else []
            found = any(r.get("ip") == p["ip"] or r.get("address") == p["ip"] for r in rows if isinstance(r, dict))
            self.check(out, "alias_member", found, f"{p['ip']} listed in {self.alias}")
        return self.finish_verify(out)

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        return self.run("rollback", [self._call("POST", f"/api/firewall/alias_util/delete/{self.alias}",
                                                "remove the host from the isolation alias", {"address": p["ip"]})])
