"""FortiGate edge firewall (FortiOS REST API v2): block one outside address.

The block is an address object ``PANDEMO-<ip>`` added to the address group
that an existing deny policy at the top of the edge policy list uses
(``block_group``, created once by hand with policy ``policy_id``). Adding a
member changes nothing else on the box, and rollback removes exactly that
member and object.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import quote

from .base import Adapter, Call, Outcome, secret


class FortiGate(Adapter):
    name = "fortigate"
    device = "FortiGate (FortiOS REST API)"

    def _call(self, method: str, path: str, purpose: str, body: Any = None, ok=(200,)) -> Call:
        vdom = self.settings.get("vdom", "root")
        sep = "&" if "?" in path else "?"
        token = secret(self.settings.get("token_env"), required=not self.dry_run)
        return Call("https", self.settings["base_url"], purpose, method, f"{path}{sep}vdom={quote(vdom)}", body,
                    headers={"Authorization": "Bearer ****"},
                    secret_headers={"Authorization": f"Bearer {token}"} if token else {}, ok_codes=ok)

    def _names(self, ip: str) -> tuple[str, str]:
        return f"PANDEMO-{ip}", quote(self.settings.get("block_group", "PANDEMO-BLOCK"))

    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        obj, group = self._names(p["ip"])
        calls = [
            self._call("POST", "/api/v2/cmdb/firewall/address", "create an address object for the attacker",
                       {"name": obj, "subnet": f"{p['ip']} 255.255.255.255", "comment": f"pandemonium {action_id}"}),
            self._call("POST", f"/api/v2/cmdb/firewall/addrgrp/{group}/member", "add it to the deny group",
                       {"name": obj}),
        ]
        return self.run("apply", calls, note=f"deny policy {self.settings.get('policy_id')} drops group {group}")

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        obj, group = self._names(p["ip"])
        calls = [
            self._call("GET", f"/api/v2/cmdb/firewall/addrgrp/{group}/member/{quote(obj)}", "read the member back"),
            self._call("GET", f"/api/v2/monitor/firewall/policy?policyid={self.settings.get('policy_id')}",
                       "read the deny policy's hit counters"),
        ]
        out = self.run("verify", calls)
        if self.dry_run:
            self.check(out, "member_present", None, f"{obj} in {group}")
            self.check(out, "deny_hits", None, "deny policy counts packets from the attacker")
        else:
            self.check(out, "member_present", bool(out.results and out.results[0].ok), f"{obj} in {group}")
            hits = None
            if len(out.results) > 1 and out.results[1].ok and isinstance(out.results[1].output, dict):
                rows = out.results[1].output.get("results") or []
                hits = sum(int(r.get("hit_count", 0)) for r in rows if isinstance(r, dict))
            self.check(out, "deny_hits", hits is not None, f"deny policy hit_count={hits}")
        return self.finish_verify(out)

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        obj, group = self._names(p["ip"])
        calls = [
            self._call("DELETE", f"/api/v2/cmdb/firewall/addrgrp/{group}/member/{quote(obj)}", "remove the group member"),
            self._call("DELETE", f"/api/v2/cmdb/firewall/address/{quote(obj)}", "delete the address object"),
        ]
        return self.run("rollback", calls)
