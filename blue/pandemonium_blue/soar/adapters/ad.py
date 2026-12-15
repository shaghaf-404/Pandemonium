"""Active Directory (DC-01) over WinRM: disable an abused account.

The user name passed ``guards.check_user`` (letters, digits, ``.``, ``_``,
``-`` only), and it is still put inside a single-quoted PowerShell string, so
a name like ``bob'; Remove-ADUser x; '`` can never become code.

Kerberos tickets already issued stay valid until they expire, so the script
also stamps the account and resets nothing else; the DC refuses new TGS
requests for a disabled account once the TGT is older than 20 minutes.
"""
from __future__ import annotations

from typing import Any

from .base import Adapter, Call, Outcome

APPLY = """$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$u = Get-ADUser -Identity '{user}' -Properties Enabled
$prev = $u.Enabled
Disable-ADAccount -Identity '{user}'
Set-ADUser -Identity '{user}' -Replace @{{info = 'PANDEMO {action_id}: disabled by SOAR after analyst approval'}}
[pscustomobject]@{{user = '{user}'; was_enabled = $prev}} | ConvertTo-Json -Compress"""

VERIFY = """$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$u = Get-ADUser -Identity '{user}' -Properties Enabled, LockedOut
[pscustomobject]@{{user = '{user}'; enabled = $u.Enabled}} | ConvertTo-Json -Compress"""

ROLLBACK = """$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
Enable-ADAccount -Identity '{user}'
Set-ADUser -Identity '{user}' -Clear info"""


class ActiveDirectory(Adapter):
    name = "ad"
    device = "Active Directory DC-01 (PowerShell over WinRM)"

    def _ps(self, script: str, purpose: str) -> Call:
        return Call("winrm-ps", str(self.settings["host"]), purpose, None, None, script)

    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        out = self.run("apply", [self._ps(APPLY.format(user=p["user"], action_id=action_id), "disable the account")])
        if out.results and isinstance(out.results[0].output, str) and "was_enabled" in out.results[0].output:
            out.state["was_enabled"] = '"was_enabled":true' in out.results[0].output.replace(" ", "").lower()
        return out

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        out = self.run("verify", [self._ps(VERIFY.format(user=p["user"]), "read the account back")])
        if self.dry_run:
            self.check(out, "account_disabled", None, "Enabled is False")
        else:
            text = str(out.results[0].output or "").replace(" ", "").lower() if out.results else ""
            self.check(out, "account_disabled", '"enabled":false' in text, text[:120])
        return self.finish_verify(out)

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        if state.get("was_enabled") is False:
            return Outcome("rollback", True, note="the account was already disabled before SOAR acted; left disabled")
        return self.run("rollback", [self._ps(ROLLBACK.format(user=p["user"]), "enable the account again")])
