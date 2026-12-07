"""Honeytokens: decoy accounts, files, keys and names (the deception layer).

``honeytokens.yaml`` defines them; the Sigma rules under
``rules/sigma/deception/`` detect any use of them. :func:`render` writes a
deployment kit for the lab hosts:

* ``DC01-honey-accounts.ps1``: creates the honey service account with its SPN
  and the honey admin, each with a long random password generated on the DC
  itself (never written anywhere), and turns on the audit policy 4768/4769
  need.
* ``APP01-canary.sh``: plants the canary PII file and its auditd watch.
* ``WEB01-env-backup.sh``: plants ``.env.backup`` with the fake API key and the
  decoy host name.
* ``deployed.json``: what was generated (the fake key included, since it is
  worthless by design), for the record.

The kit lands in ``var/deception/`` (not committed): the fake key is fresh per
deployment. Nothing here touches a host; a teammate runs the scripts on the
lab VMs once the EVE-NG lab is up.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFINITIONS = Path(__file__).with_name("honeytokens.yaml")

#: The value in each token that its detection rule must contain.
IDENTIFYING_FIELD = {"ad_service_account": "account", "ad_user": "account", "canary_file": "path",
                     "api_key": "prefix", "dns_name": "name"}


@dataclass
class Honeytoken:
    id: str
    kind: str
    host: str
    rule: str
    description: str = ""
    detects: list[str] = field(default_factory=list)
    attrs: dict[str, Any] = field(default_factory=dict)

    @property
    def identifier(self) -> str:
        value = str(self.attrs[IDENTIFYING_FIELD[self.kind]])
        return value.rsplit("/", 1)[-1] if self.kind == "canary_file" else value


def load(path: str | Path = DEFINITIONS) -> list[Honeytoken]:
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    out = []
    for t in doc.get("tokens") or []:
        t = dict(t)
        kind = t.pop("kind")
        if kind not in IDENTIFYING_FIELD:
            raise ValueError(f"honeytoken {t.get('id')}: unknown kind {kind!r}")
        out.append(Honeytoken(id=t.pop("id"), kind=kind, host=t.pop("host"), rule=t.pop("rule"),
                              description=" ".join(str(t.pop("description", "")).split()),
                              detects=list(t.pop("detects", [])), attrs=t))
    return out


def _ps_accounts(tokens: list[Honeytoken]) -> str:
    lines = [
        "# Pandemonium Blue: honey accounts on DC01. Run as a Domain Admin in an elevated PowerShell.",
        "# Passwords are random, generated here, and never written down: nobody is meant to log on.",
        "#Requires -Modules ActiveDirectory",
        "$ErrorActionPreference = 'Stop'",
        "function New-HoneyPassword { -join ((48..57) + (65..90) + (97..122) + 33,35,37,64 | Get-Random -Count 32 | ForEach-Object {[char]$_}) }",
        "",
        "# Kerberos ticket events (4768, 4769) and logon events on the DC.",
        "auditpol /set /subcategory:\"Kerberos Service Ticket Operations\" /success:enable /failure:enable",
        "auditpol /set /subcategory:\"Kerberos Authentication Service\" /success:enable /failure:enable",
        "auditpol /set /subcategory:\"Logon\" /success:enable /failure:enable",
        "",
    ]
    for t in tokens:
        name = t.attrs["account"]
        desc = "SQL backup service - do not disable" if t.kind == "ad_service_account" else "Helpdesk admin (legacy)"
        lines += [
            f"# {t.id}: {t.description}",
            f"if (-not (Get-ADUser -Filter \"SamAccountName -eq '{name}'\" -ErrorAction SilentlyContinue)) {{",
            f"  New-ADUser -Name '{name}' -SamAccountName '{name}' -Description '{desc}' `",
            "    -AccountPassword (ConvertTo-SecureString (New-HoneyPassword) -AsPlainText -Force) `",
            "    -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true",
            "}",
        ]
        if t.kind == "ad_service_account":
            lines.append(f"setspn -S {t.attrs['spn']} {name}")
        lines.append("")
    lines.append("Write-Host 'Honey accounts ready. Check: Get-ADUser -Filter \"Description -like ''*backup*''\"'")
    return "\n".join(lines) + "\n"


def _sh_canary(t: Honeytoken) -> str:
    path, key = t.attrs["path"], t.attrs.get("audit_key", "pdm_canary")
    rows = ["employee_id,full_name,iban,salary_eur"] + [
        f"E{10000 + i},Synthetic Person {i},XX00TEST{secrets.randbelow(10**12):012d},{40000 + 1000 * i}"
        for i in range(1, 26)]
    body = "\n".join(rows)
    return f"""#!/bin/sh
# Pandemonium Blue: canary PII file on APP01 ({t.id}). Run as root.
# The rows are synthetic and marked as such; the file exists only to be touched.
set -eu
install -d -m 0750 "$(dirname '{path}')"
cat > '{path}' <<'CSV'
{body}
CSV
chmod 0640 '{path}'
# Any read, write or attribute change raises an auditd event with key {key}.
echo '-w {path} -p rwa -k {key}' > /etc/audit/rules.d/pandemonium-canary.rules
augenrules --load
echo "canary planted at {path}"
"""


def _sh_env(key_token: Honeytoken, dns_token: Honeytoken | None, api_key: str) -> str:
    path = key_token.attrs["path"]
    host = dns_token.attrs["name"] if dns_token else "backup-vault.pandemonium.lab"
    return f"""#!/bin/sh
# Pandemonium Blue: decoy environment backup on WEB01 ({key_token.id}). Run as root.
# Nothing reads this file. The key and the host name in it exist only here.
set -eu
cat > '{path}' <<'ENV'
# old config, keep until migration is done
DB_HOST=localhost
{key_token.attrs.get('variable', 'API_KEY')}={api_key}
BACKUP_URL=https://{host}/upload
ENV
chmod 0640 '{path}'
chown root:www-data '{path}' 2>/dev/null || true
echo "decoy written to {path}"
"""


def render(out_dir: str | Path, tokens: list[Honeytoken] | None = None) -> dict[str, Any]:
    tokens = tokens if tokens is not None else load()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    accounts = [t for t in tokens if t.kind in ("ad_service_account", "ad_user")]
    if accounts:
        (out / "DC01-honey-accounts.ps1").write_text(_ps_accounts(accounts), encoding="utf-8", newline="\r\n")
        written.append("DC01-honey-accounts.ps1")
    for t in tokens:
        if t.kind == "canary_file":
            name = f"{t.host}-canary.sh"
            (out / name).write_text(_sh_canary(t), encoding="utf-8", newline="\n")
            written.append(name)
    api_key = None
    key_token = next((t for t in tokens if t.kind == "api_key"), None)
    if key_token:
        api_key = f"{key_token.attrs['prefix']}{secrets.token_hex(16)}"
        dns_token = next((t for t in tokens if t.kind == "dns_name"), None)
        name = f"{key_token.host}-env-backup.sh"
        (out / name).write_text(_sh_env(key_token, dns_token, api_key), encoding="utf-8", newline="\n")
        written.append(name)
    record = {"tokens": [{"id": t.id, "kind": t.kind, "host": t.host, "rule": t.rule, **t.attrs} for t in tokens],
              "generated_api_key": api_key, "files": written}
    (out / "deployed.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return record
