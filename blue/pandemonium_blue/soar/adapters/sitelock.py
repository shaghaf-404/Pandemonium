"""The test shop on this PC (``pandemonium-blue localsite``): lock an abused account.

Stands in for the directory in the local live test. ``POST /admin/lock``
locks the account, after the adapter has read whether it was locked already
(so rollback never unlocks an account someone else locked). Verification
reads the account back and tries a sign-in as that account: a locked account
gets HTTP 423 whatever the password, so no password is needed for the check.
"""
from __future__ import annotations

import base64
import os
from typing import Any

from .base import Adapter, Call, Outcome, secret


class SiteLock(Adapter):
    name = "sitelock"
    device = "Test shop admin API (127.0.0.1)"

    def _admin(self, method: str, path: str, purpose: str, body: Any = None) -> Call:
        env_name = self.settings.get("token_env")
        if env_name and not os.environ.get(env_name):
            # the console may have started before the shop made its token: read the shop's file
            from ...localsite.site import admin_token
            tok = admin_token(create=False)
            if tok:
                os.environ[env_name] = tok
        token = secret(env_name, required=not self.dry_run)
        return Call("https", self.settings["base_url"], purpose, method, path, body,
                    headers={"Authorization": "Bearer ****"},
                    secret_headers={"Authorization": f"Bearer {token}"} if token else {})

    def _accounts(self, result) -> dict[str, dict[str, Any]]:
        out = result.output if isinstance(result.output, dict) else {}
        return {a.get("user"): a for a in out.get("accounts", []) if isinstance(a, dict)}

    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        before = self.send(self._admin("GET", "/admin/accounts", "read the accounts before"))
        out = self.run("apply", [self._admin("POST", "/admin/lock", f"lock {p['user']}",
                                             {"user": p["user"], "tag": action_id})])
        out.results.insert(0, before)
        was = self._accounts(before).get(p["user"], {}).get("locked") if before.sent else None
        out.state = {"was_locked": bool(was)}
        return out

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        u = p["user"]
        out = self.run("verify", [self._admin("GET", "/admin/accounts", "read the account back")])
        r = out.results[0]
        self.check(out, "account_locked", self._accounts(r).get(u, {}).get("locked") is True if r.sent else None,
                   f"{u} locked" if not r.sent else str(self._accounts(r).get(u)))
        probe = Call("https", self.settings["base_url"], f"must fail: sign in as {u}", "POST", "/login", None,
                     headers={"Authorization": "Basic ****"},
                     secret_headers={"Authorization": "Basic " + base64.b64encode(f"{u}:soar-verify".encode()).decode()},
                     ok_codes=(423,))
        r2 = self.send(probe)
        out.results.append(r2)
        self.check(out, "sign_in_refused", (r2.status == 423) if r2.sent else None,
                   f"HTTP {r2.status}" if r2.sent else "expect HTTP 423 Locked")
        return self.finish_verify(out)

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        if state.get("was_locked"):
            return Outcome("rollback", True, note=f"{p['user']} was locked before SOAR acted; left locked")
        out = self.run("rollback", [self._admin("POST", "/admin/unlock", f"unlock {p['user']}", {"user": p["user"]})])
        if not self.dry_run and out.ok:
            r = self.send(self._admin("GET", "/admin/accounts", "read the account back"))
            out.results.append(r)
            self.check(out, "account_unlocked", self._accounts(r).get(p["user"], {}).get("locked") is False,
                       str(self._accounts(r).get(p["user"])))
        return out
