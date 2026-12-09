"""Is SOAR ready for the EVE-NG range? ``soar check`` and ``soar assets import``.

``check`` goes through what a real network needs and says PASS, WARN or FAIL
for each, without changing anything:

* every adapter the environment's playbooks use has its address filled in
  (not a placeholder) and its key in the environment or ``var/soar/range.env``;
* with ``--reach``, every device and the Wazuh indexer answer on their port;
* the asset list is GRC's, not Blue's placeholder, and names the critical
  assets that need two approvals;
* the default mode is dry-run, and which playbooks may run live.

``import_assets`` turns GRC's inventory (CSV or JSON) into
``configs/assets/lab-assets.json``, checked against the ``asset_profile``
contract first, so criticality (and with it the number of approvals) comes
from GRC.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
import socket
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..replay.compose import BLUE_DIR
from . import config as config_mod

ASSETS_FILE = BLUE_DIR / "configs" / "assets" / "lab-assets.json"
ENV_EXAMPLE = BLUE_DIR / "configs" / "soar" / "range.env.example"
PLACEHOLDER_HOST = re.compile(r"(\.invalid|\.example|example\.com|changeme|placeholder)", re.I)
ASSET_ID = re.compile(r"^[A-Z0-9][A-Z0-9-]*$")
TIERS = ("low", "medium", "high", "critical")
ZONES = ("dmz", "users", "servers", "soc", "mgmt", "control", "edge")
NUMBERS = ("rto_minutes", "wrt_minutes", "rpo_minutes", "mtd_minutes")
REQUIRED = ("asset_id", "criticality_tier", *NUMBERS, "applicable_standards")
DEFAULT_PORTS = {"https": 443, "http": 80}
ADAPTER_PORTS = {"switch": 22, "ad": 5986}


# --------------------------------------------------------------------------- check

def _endpoint(name: str, spec: dict[str, Any]) -> tuple[str | None, int | None]:
    if spec.get("base_url"):
        u = urlparse(str(spec["base_url"]))
        return u.hostname, u.port or DEFAULT_PORTS.get(u.scheme)
    if spec.get("host"):
        return str(spec["host"]), int(spec.get("port") or ADAPTER_PORTS.get(name, 22))
    return None, None


def _reach(host: str, port: int, timeout: float = 3.0) -> tuple[bool, str]:
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"answers on {host}:{port} ({(time.time() - t0) * 1000:.0f} ms)"
    except OSError as exc:
        return False, f"{host}:{port} does not answer ({exc.__class__.__name__})"


def check(env_name: str = "lab", reach: bool = False, cfg=None, assets_file: Path = ASSETS_FILE) -> list[tuple[str, str, str]]:
    cfg = cfg or config_mod.load()
    out: list[tuple[str, str, str]] = []
    add = lambda status, name, detail: out.append((status, name, detail))  # noqa: E731
    env = cfg.env(env_name)

    add("PASS" if cfg.default_mode == "dry-run" else "WARN", "default mode",
        f"{cfg.default_mode}" + ("" if cfg.default_mode == "dry-run" else ": proposals go live unless the analyst picks dry-run"))
    if env.dry_run_only:
        add("PASS", "live playbooks", f"{env.name} is dry-run only")
    elif env.live_playbooks is None:
        add("WARN", "live playbooks", "every playbook may run live; list the trusted ones in live_playbooks")
    else:
        add("PASS", "live playbooks", ", ".join(sorted(env.live_playbooks)) or "none yet: every playbook renders its call only")
    add("WARN" if cfg.halted else "PASS", "kill switch", "ON: nothing is applied" if cfg.halted else "off")

    used = sorted(set(env.playbook_adapters.values()))
    for name in used:
        spec = env.adapters.get(name) or {}
        books = sorted(p for p, a in env.playbook_adapters.items() if a == name)
        if not spec:
            add("FAIL", f"adapter {name}", f"no settings, needed by {', '.join(books)}")
            continue
        host, port = _endpoint(name, spec)
        if host and PLACEHOLDER_HOST.search(host):
            add("FAIL", f"adapter {name}", f"address {host} is a placeholder")
        keys = sorted(str(v) for k, v in spec.items() if k.endswith("_env"))
        missing = [k for k in keys if not os.environ.get(k)]
        if missing:
            add("FAIL", f"adapter {name}", f"missing {', '.join(missing)} (set them in var/soar/range.env)")
        elif keys:
            add("PASS", f"adapter {name}", f"keys set: {', '.join(keys)}")
        if reach and host and port and not spec.get("via_container"):
            ok, detail = _reach(host, port)
            add("PASS" if ok else "FAIL", f"reach {name}", detail)

    if reach:
        from ..collect import WazuhIndexer
        from ..collect.wazuh_indexer import IndexerError
        ix = WazuhIndexer.from_env(ca_default=BLUE_DIR / "configs" / "wazuh" / "certs" / "root-ca.pem")
        try:
            st = ix.health().get("status")
            add("PASS" if st in ("green", "yellow") else "WARN", "Wazuh indexer", f"{ix.url} cluster {st}")
        except IndexerError as exc:
            add("FAIL", "Wazuh indexer", str(exc)[:160])

    try:
        data = json.loads(Path(assets_file).read_text(encoding="utf-8"))
        assets = data.get("assets") or []
    except (OSError, ValueError) as exc:
        add("FAIL", "asset list", f"{assets_file}: {exc}")
        return out
    placeholder = "PLACEHOLDER" in str(data.get("$comment", ""))
    crit = sorted(a["asset_id"] for a in assets if a.get("criticality_tier") == "critical")
    add("WARN" if placeholder else "PASS", "asset list",
        f"{len(assets)} assets, {'Blue placeholder: import GRC inventory' if placeholder else 'from GRC'}")
    add("PASS" if crit else "WARN", "two-approval assets", ", ".join(crit) or "no asset is critical")
    outside = [a["asset_id"] for a in assets if a.get("ip") and a["asset_id"].upper() not in cfg.protected_assets
               and not _inside(a["ip"], cfg.protected_cidrs) and not _inside(a["ip"], env.allow + env.internal)]
    if outside and not env.dry_run_only and not env.assets:
        add("WARN", "assets outside the allowlist", ", ".join(outside) + " (SOAR will refuse to act on them)")
    return out


def _inside(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


# --------------------------------------------------------------------------- assets

def _read_rows(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        return list(data.get("assets", []) if isinstance(data, dict) else data)
    return [dict(r) for r in csv.DictReader(text.splitlines())]


def _clean(row: dict[str, Any]) -> dict[str, Any]:
    a = {str(k).strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k}
    a = {k: v for k, v in a.items() if v not in (None, "")}
    if "asset_id" in a:
        a["asset_id"] = str(a["asset_id"]).upper()
    if "criticality_tier" in a:
        a["criticality_tier"] = str(a["criticality_tier"]).lower()
    for k in NUMBERS:
        if k in a:
            try:
                a[k] = float(a[k]) if "." in str(a[k]) else int(a[k])
            except ValueError:
                pass
    for k in ("applicable_standards", "data_classes"):
        if isinstance(a.get(k), str):
            a[k] = [s.strip() for s in re.split(r"[;|]", a[k]) if s.strip()]
    return a


def validate_asset(a: dict[str, Any]) -> list[str]:
    errs = [f"missing {k}" for k in REQUIRED if k not in a]
    if "asset_id" in a and not ASSET_ID.match(str(a["asset_id"])):
        errs.append(f"asset_id {a['asset_id']!r} must be like WEB-01")
    if a.get("criticality_tier") and a["criticality_tier"] not in TIERS:
        errs.append(f"criticality_tier {a['criticality_tier']!r} is not one of {', '.join(TIERS)}")
    if a.get("zone") and a["zone"] not in ZONES:
        errs.append(f"zone {a['zone']!r} is not one of {', '.join(ZONES)}")
    for k in NUMBERS:
        if k in a and (not isinstance(a[k], (int, float)) or a[k] < 0):
            errs.append(f"{k} must be a number of minutes")
    if "ip" in a:
        try:
            ipaddress.ip_address(str(a["ip"]))
        except ValueError:
            errs.append(f"ip {a['ip']!r} is not an address")
    if "applicable_standards" in a and not isinstance(a["applicable_standards"], list):
        errs.append("applicable_standards must be a list")
    return errs


def import_assets(source: Path | str, dest: Path = ASSETS_FILE, write: bool = True) -> dict[str, Any]:
    """Check GRC's inventory and, when it is clean and ``write`` is set, make it Blue's asset list."""
    source = Path(source)
    rows = [_clean(r) for r in _read_rows(source)]
    errors = {}
    for i, a in enumerate(rows, 1):
        e = validate_asset(a)
        if e:
            errors[a.get("asset_id") or f"row {i}"] = e
    ids = [a.get("asset_id") for a in rows]
    dupes = sorted({x for x in ids if x and ids.count(x) > 1})
    if dupes:
        errors["duplicates"] = [f"{d} appears more than once" for d in dupes]
    try:
        old_doc = json.loads(Path(dest).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        old_doc = {}
    old = {a["asset_id"]: a for a in old_doc.get("assets", [])}
    new = {a["asset_id"]: a for a in rows if a.get("asset_id")}
    changes = {
        "added": sorted(set(new) - set(old)), "removed": sorted(set(old) - set(new)),
        "criticality": sorted(f"{k}: {old[k].get('criticality_tier')} -> {new[k].get('criticality_tier')}"
                              for k in set(new) & set(old)
                              if old[k].get("criticality_tier") != new[k].get("criticality_tier")),
    }
    result = {"source": str(source), "assets": len(rows), "errors": errors, "changes": changes,
              "critical": sorted(k for k, a in new.items() if a.get("criticality_tier") == "critical"),
              "written": False}
    if write and not errors:
        doc = {"$comment": f"Asset inventory from GRC ({source.name}), imported "
                           f"{time.strftime('%Y-%m-%d', time.gmtime())} with `pandemonium-blue soar assets import`. "
                           "Each entry follows contracts/schemas/asset_profile.schema.json.",
               "assets": rows}
        if old_doc.get("hosts"):            # known non-asset machines (attacker, simulated internet), for display
            doc["hosts"] = old_doc["hosts"]
        Path(dest).write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        result["written"] = True
    return result
