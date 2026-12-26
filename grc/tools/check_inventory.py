"""Dry run for an asset inventory. Reads files only: no database, no network, nothing is written or approved.

    python grc/tools/check_inventory.py                  the proposed team inventory
    python grc/tools/check_inventory.py --inventory demo
    python grc/tools/check_inventory.py --assets my.json

It validates every record, compares the list with the other GRC inventory, Blue's asset list, the lab zones and the
lab container addresses, and reports identities that a person has to settle. Exit code: 0 valid (review points may
remain), 1 invalid records or an address outside its zone.
"""

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

GRC = Path(__file__).resolve().parents[1]
ROOT = GRC.parent
sys.path.insert(0, str(GRC))

import assets  # noqa: E402

ZONES = {"DMZ": "dmz", "Users VLAN": "users", "Servers VLAN": "servers", "SOC": "soc", "Management": "mgmt",
         "Control plane (OOB)": "control"}


def lab_zones(path):
    """Zone name -> network from the plan's table."""
    zones = {}
    for name, network in re.findall(r"^\| ([^|]+?) \| (\d+\.\d+\.\d+\.\d+/\d+) \|", path.read_text(encoding="utf-8"), re.M):
        if name in ZONES:
            zones[ZONES[name]] = ipaddress.ip_network(network)
    return zones


def lab_containers(path):
    """Asset ID -> set of lab addresses, for the lab targets that run in Docker."""
    found, service = {}, None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("networks:"):
            break
        start = re.match(r"  ([a-z0-9-]+):\s*$", line)
        service = start.group(1).upper() if start else service
        address = re.search(r"ipv4_address: ([\d.]+)", line)
        if service and address:
            found.setdefault(service, set()).add(address.group(1))
    return found


def field_problems(records):
    problems, seen = [], {}
    for index, record in enumerate(records):
        subject = record.get("asset_id", f"record {index + 1}") if isinstance(record, dict) else f"record {index + 1}"
        found = assets.violations(record)
        if not found:
            if subject in seen:
                found = [assets.violation("duplicate", "asset_id", "asset_id appears twice")]
            else:
                found = assets.duplicate_violations(record, seen)
                seen[subject] = record
            if not record.get("zone"):
                found.append(assets.violation("required", "zone", "zone is needed for a lab inventory"))
        problems += [(subject, v["message"]) for v in found]
    return problems, seen


def is_ai(record):
    return "model_prompts" in record.get("data_classes", []) or "llm" in str(record.get("asset_type", ""))


def compare(mine, other, label):
    """Identities that need a person. Records are never merged or renamed here."""
    notes = []
    for asset_id, record in mine.items():
        twin = other.get(asset_id)
        if twin:
            for field in ("hostname", "ip_or_url"):
                same = str(record[field]).casefold() == str(twin.get(field)).casefold()
                if field == "ip_or_url" and not same:
                    same = assets.host_address(record[field]) == assets.host_address(twin.get(field))
                if not same:
                    notes.append(f"{asset_id}: {field} is {record[field]} here and {twin.get(field)} in {label}")
        for other_id, candidate in other.items():
            if other_id == asset_id:
                continue
            if assets.host_address(candidate["ip_or_url"]) == assets.host_address(record["ip_or_url"]):
                notes.append(f"{asset_id} and {other_id} ({label}) have the same address {assets.host_address(record['ip_or_url'])}: "
                             "one computer renamed, or two computers? Keep both identities until the owner confirms")
            elif other_id not in mine and asset_id not in other and is_ai(record) and is_ai(candidate):
                notes.append(f"{asset_id} and {other_id} ({label}) are both AI applications: same application or two? "
                             "Keep both identities until the owner confirms")
    return notes


def check(records, others=(), zones=None, containers=None):
    problems, valid = field_problems(records)
    notes = []
    for asset_id, record in valid.items():
        address = record["ip_or_url"]
        host = assets.host_address(address)
        network = (zones or {}).get(record["zone"])
        if network and assets.valid_ip(host) and ipaddress.ip_address(host) not in network:
            problems.append((asset_id, f"{address} is outside the {record['zone']} zone {network}"))
        if not record.get("data_classes"):
            notes.append(f"{asset_id}: no data classification yet")
        planned = (containers or {}).get(asset_id)
        if planned and host not in planned:
            notes.append(f"{asset_id}: the lab container uses {', '.join(sorted(planned))}, this list says {address}")
        if record.get("confirmation") == "proposed":
            notes.append(f"{asset_id}: identity and address {address} are proposed, not confirmed by the owner")
    for label, other in others:
        notes += compare(valid, other, label)
    return problems, notes


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def index(records):
    return {r["asset_id"]: assets.upgrade_legacy(r) for r in records}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--inventory", choices=sorted(assets.INVENTORIES), default="team")
    parser.add_argument("--assets", type=Path)
    args = parser.parse_args()
    source = args.assets or assets.INVENTORIES[args.inventory]
    records = read(source)
    if not isinstance(records, list):
        parser.exit(1, "The file must contain a JSON list\n")
    others = [(f"GRC {name} inventory", index(read(path))) for name, path in assets.INVENTORIES.items()
              if path.resolve() != source.resolve()]
    blue, plan, targets = (ROOT / p for p in ("blue/configs/assets/lab-assets.json", "lab/eve-ng/topology.md",
                                               "lab/targets/compose.yaml"))
    for path in (blue, plan, targets):
        if not path.is_file():
            print(f"not compared: {path.name} is not in this checkout")
    demo = source.resolve() == assets.INVENTORIES["demo"].resolve()     # the demo uses documentation addresses
    if blue.is_file():
        others.append(("Blue's asset list", index(read(blue)["assets"])))
    problems, notes = check(records, others, None if demo or not plan.is_file() else lab_zones(plan),
                            None if demo or not targets.is_file() else lab_containers(targets))
    print(f"{source.name}: {len(records)} records, {len(problems)} problems, {len(notes)} points for the lab owners")
    for subject, message in problems:
        print(f"  PROBLEM {subject}: {message}")
    for note in notes:
        print(f"  REVIEW  {note}")
    print("Dry run only. Nothing was stored, merged or approved.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
