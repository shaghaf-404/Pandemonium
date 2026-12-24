"""Complete legacy asset profiles that GRC quarantined (see assets.py).

    python grc/tools/migrate_assets.py --db grc/var/grc.sqlite3                      # report only
    python grc/tools/migrate_assets.py --db ... --values values.json --apply         # write new versions

values.json is {"ASSET-ID": {"owner": "...", "hostname": "..."}} with values an
operator has confirmed. Nothing is guessed, and old versions are never deleted.
Stop the server first.
"""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import assets  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--values", type=Path)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if not args.db.is_file():
        parser.error(f"{args.db} does not exist")
    values = json.loads(args.values.read_text(encoding="utf-8")) if args.values else {}
    remaining = 0
    with closing(sqlite3.connect(args.db)) as db, db:
        latest = {}
        for asset_id, version, payload in db.execute(
                "SELECT asset_id, version, payload FROM asset_versions ORDER BY asset_id, version"):
            latest[asset_id] = (version, json.loads(payload))
        for asset_id, (version, profile) in latest.items():
            candidate = {**assets.upgrade_legacy(profile), **values.get(asset_id, {})}
            candidate = {k: v for k, v in candidate.items() if k not in assets.SERVER_KEYS}
            found = assets.violations(candidate)
            if found:
                remaining += 1
                print(f"{asset_id}: still invalid: " + "; ".join(v["message"] for v in found))
            elif assets.violations(profile):
                print(f"{asset_id}: valid as version {version + 1}" + ("" if args.apply else " (not written, add --apply)"))
                if args.apply:
                    stamped = {**candidate, "profile_version": version + 1, "updated_by": "migrate_assets",
                               "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
                    db.execute("INSERT INTO asset_versions VALUES (?, ?, ?)",
                               (asset_id, version + 1, json.dumps(stamped)))
    return 1 if remaining else 0


if __name__ == "__main__":
    sys.exit(main())
