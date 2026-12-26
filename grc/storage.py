"""SQLite schema, first-start data and state restored after a restart."""

import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import assets as asset_rules

EXAMPLES = Path(__file__).resolve().parent / "examples"


def load_assets(path):
    """The startup inventory. Any invalid or duplicated profile stops the server."""
    records = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(records, list):
        raise asset_rules.AssetValidationError(path.name, [asset_rules.violation(
            "type", "assets", "The asset file must contain a JSON list")])
    assets = {}
    for record in records:
        profile = asset_rules.validate(asset_rules.upgrade_legacy(record))
        asset_id = profile["asset_id"]
        if asset_id in assets:
            raise ValueError(f"Duplicate asset_id {asset_id}")
        duplicates = asset_rules.duplicate_violations(profile, assets)
        if duplicates:
            raise asset_rules.AssetValidationError(asset_id, duplicates)
        assets[asset_id] = profile
    return assets


def seed(path):
    """Load the synthetic organizational controls and AI register when the database has none."""
    with closing(sqlite3.connect(path)) as db, db:
        if not db.execute("SELECT 1 FROM org_controls LIMIT 1").fetchone():
            for control in json.loads((EXAMPLES / "org_controls.json").read_text(encoding="utf-8"))["org_controls"]:
                db.execute("INSERT INTO org_controls VALUES (?, ?)", (control["control_id"], json.dumps(control)))
        if not db.execute("SELECT 1 FROM ai_systems LIMIT 1").fetchone():
            for system in json.loads((EXAMPLES / "ai_systems.json").read_text(encoding="utf-8"))["systems"]:
                db.execute("INSERT INTO ai_systems VALUES (?, ?)", (system["system_id"], json.dumps(system)))


def restore_state(path, assets, corpus):
    """Apply stored asset versions and reviewed crosswalk decisions after a restart.

    Returns the quarantined assets: those whose stored data is incomplete or invalid
    and that have no valid profile to publish. Their rows stay in the database.
    """
    quarantine = {}
    with closing(sqlite3.connect(path)) as db:
        for asset_id, payload in db.execute("SELECT asset_id, payload FROM asset_versions ORDER BY asset_id, version"):
            profile = asset_rules.upgrade_legacy(json.loads(payload))
            found = asset_rules.violations(profile)
            if found:
                # Keep the last valid version in service and report this one instead of loading it.
                print(f"warning: ignored stored profile version {profile.get('profile_version')} of {asset_id}: "
                      + "; ".join(v["message"] for v in found), file=sys.stderr, flush=True)
                quarantine[asset_id] = {"asset_id": asset_id, "profile_version": profile.get("profile_version"),
                                        "violations": found}
                continue
            assets[asset_id] = profile
            quarantine.pop(asset_id, None)
        quarantine = {key: value for key, value in quarantine.items() if key not in assets}
        superseded = {row[0] for row in db.execute("SELECT report_id FROM documents WHERE status = 'superseded'")}
        for report_id, payload in db.execute("SELECT report_id, payload FROM compliance_reports ORDER BY created_at"):
            if report_id not in superseded:
                corpus.index_document(json.loads(payload))
        for source, target, decision, relationship, rationale, reviewer in db.execute(
            "SELECT source, target, decision, relationship, rationale, reviewer FROM crosswalk_reviews ORDER BY seq"
        ):
            if decision == "reject":
                corpus.links = [l for l in corpus.links if {l["source"], l["target"]} != {source, target}]
            else:
                corpus.add_link(source, target, relationship, rationale, "human_approved", reviewer)
    return quarantine


def claim_inventory(path, name):
    """Tie a database to one asset inventory, so that demo and team records are never mixed.

    A database written before this check existed belongs to the demo inventory, which was the only default.
    Returns an error message, or None when the database may be used.
    """
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        row = db.execute("SELECT value FROM settings WHERE key = 'asset_inventory'").fetchone()
        used = row is None and any(db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
                                   for table in ("evidence", "asset_versions", "treatments", "audit_log"))
        owner = row[0] if row else "demo" if used and name != "custom" else name
        if owner != name:
            return (f"{path} holds records of the '{owner}' asset inventory, not '{name}'. Nothing was changed. "
                    "Use a separate database (--db) or a separate Docker volume (grc/compose.team.yml)")
        db.execute("INSERT OR IGNORE INTO settings VALUES ('asset_inventory', ?)", (name,))
    return None


def init_db(path):
    # A fresh clone has no grc/var/ directory; create the parent so the first start works.
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                kind TEXT, run_id TEXT, record_id TEXT, asset_id TEXT, payload TEXT,
                PRIMARY KEY (kind, run_id, record_id)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS treatments (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                treatment_id TEXT NOT NULL, status TEXT NOT NULL,
                run_id TEXT NOT NULL, asset_id TEXT NOT NULL, payload TEXT NOT NULL,
                recorded_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                UNIQUE (treatment_id, status)
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS risk_history (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, asset_id TEXT, run_id TEXT, trigger TEXT,
                inherent INTEGER, residual INTEGER, recorded_at TEXT
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS compliance_reports (
                report_id TEXT PRIMARY KEY, source TEXT, created_at TEXT, summary TEXT, payload TEXT
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS mapping_reviews (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, report_id TEXT, clause_id TEXT, control_id TEXT,
                decision TEXT, relationship TEXT, rationale TEXT, reviewer TEXT, recorded_at TEXT
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS crosswalk_reviews (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, target TEXT, decision TEXT,
                relationship TEXT, rationale TEXT, reviewer TEXT, recorded_at TEXT
            )
        """)
        db.execute("CREATE TABLE IF NOT EXISTS optimizer_runs (seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, payload TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS threat_reviews (seq INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS conflict_reviews (seq INTEGER PRIMARY KEY AUTOINCREMENT, report_id TEXT, "
                   "conflict_id TEXT, payload TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS policies (policy_id TEXT, version INTEGER, payload TEXT, "
                   "PRIMARY KEY (policy_id, version))")
        db.execute("CREATE TABLE IF NOT EXISTS ai_usage (seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, month TEXT, "
                   "operation TEXT, model TEXT, document TEXT, incident TEXT, input_tokens INTEGER, output_tokens INTEGER, "
                   "token_source TEXT, latency_ms INTEGER, status TEXT, cost REAL, cost_kind TEXT, local INTEGER DEFAULT 0, "
                   "run_id TEXT)")
        for column, clause in (("local", "INTEGER DEFAULT 0"), ("run_id", "TEXT")):
            if column not in [row[1] for row in db.execute("PRAGMA table_info(ai_usage)")]:
                db.execute(f"ALTER TABLE ai_usage ADD COLUMN {column} {clause}")     # databases created earlier
        db.execute("CREATE TABLE IF NOT EXISTS ai_degradations (seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, "
                   "operation TEXT, primary_model TEXT, fallback_model TEXT, reason TEXT, outcome TEXT, "
                   "document TEXT, incident TEXT, run_id TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS ai_quality_checks (seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, "
                   "kind TEXT, subject TEXT, status TEXT, payload TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS ai_outcomes (seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, "
                   "operation TEXT, outcome TEXT, reason TEXT, run_id TEXT, incident TEXT, reused INTEGER DEFAULT 0)")
        db.execute("CREATE TABLE IF NOT EXISTS documents (sha256 TEXT PRIMARY KEY, source TEXT, version INTEGER, "
                   "report_id TEXT, status TEXT, pages INTEGER, languages TEXT, created_at TEXT, superseded_by TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS sla_audits (audit_id TEXT PRIMARY KEY, asset_id TEXT, source TEXT, "
                   "created_at TEXT, payload TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS sla_reviews (seq INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS recovery_plans (plan_id TEXT, version INTEGER, asset_id TEXT, payload TEXT, "
                   "PRIMARY KEY (plan_id, version))")
        for table, key in (("breach_clocks", "clock_id"), ("org_controls", "control_id"), ("ai_systems", "system_id")):
            db.execute(f"CREATE TABLE IF NOT EXISTS {table} ({key} TEXT PRIMARY KEY, payload TEXT)")
        db.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT, entry TEXT, prev_hash TEXT, hash TEXT
            )
        """)
        # Append-only at the storage layer: only the chain walker may change history,
        # and it never does. Dropping these triggers is itself tamper-evidence work.
        for operation in ("UPDATE", "DELETE"):
            db.execute(f"""
                CREATE TRIGGER IF NOT EXISTS audit_log_no_{operation.lower()}
                BEFORE {operation} ON audit_log
                BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END
            """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS asset_versions (
                asset_id TEXT, version INTEGER, payload TEXT, PRIMARY KEY (asset_id, version)
            )
        """)
