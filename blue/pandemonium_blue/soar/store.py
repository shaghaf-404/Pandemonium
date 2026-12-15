"""SQLite store for cases, actions and approvals, plus the hash-chained audit log.

The audit table is append-only twice over: SQLite triggers refuse UPDATE and
DELETE on it, and every row carries ``hash = sha256(prev_hash + row)``, so an
edit made by going around the triggers (opening the file by hand) breaks the
chain at that row and ``audit verify`` names it. The head hash also goes out
with every bus message and into every vault manifest, so a rewrite of the
whole chain would not match the copies other systems hold.

The plan names PostgreSQL for the shared deployment; the schema here is plain
SQL so it moves over unchanged. SQLite keeps Phase 5 runnable on one PC.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY, env TEXT NOT NULL, dataset TEXT, status TEXT NOT NULL,
    facts TEXT NOT NULL, incident TEXT NOT NULL, triage TEXT, taint TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS actions (
    action_id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(case_id), playbook TEXT NOT NULL,
    env TEXT NOT NULL, mode TEXT NOT NULL, adapter TEXT NOT NULL, params TEXT NOT NULL, params_hash TEXT NOT NULL,
    state TEXT NOT NULL, required_approvals INTEGER NOT NULL, reason TEXT, proposed_by TEXT NOT NULL,
    created_at TEXT NOT NULL, expires_at TEXT NOT NULL, ttl_until TEXT,
    t_approve TEXT, t_apply_start TEXT, t_contain TEXT, t_verify TEXT, t_rollback_start TEXT, t_recover TEXT,
    verified INTEGER, outcomes TEXT NOT NULL DEFAULT '[]', rollback_state TEXT, error TEXT
);
CREATE TABLE IF NOT EXISTS approvals (
    action_id TEXT NOT NULL REFERENCES actions(action_id), analyst TEXT NOT NULL, decision TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'apply', params_hash TEXT NOT NULL, comment TEXT, ts TEXT NOT NULL,
    PRIMARY KEY (action_id, analyst, kind)
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL,
    case_id TEXT, action_id TEXT, data TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS approvals_no_update BEFORE UPDATE ON approvals
BEGIN SELECT RAISE(ABORT, 'approvals are append-only'); END;
CREATE TRIGGER IF NOT EXISTS approvals_no_delete BEFORE DELETE ON approvals
BEGIN SELECT RAISE(ABORT, 'approvals are append-only'); END;
"""

JSON_COLS = {"facts", "incident", "triage", "taint", "params", "outcomes", "rollback_state", "data"}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def entry_hash(prev: str, row: dict[str, Any]) -> str:
    body = {k: row[k] for k in ("seq", "ts", "actor", "event", "case_id", "action_id", "data")}
    return hashlib.sha256((prev + canonical(body)).encode()).hexdigest()


class Store:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self.conn() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def conn(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            c = sqlite3.connect(self.path, timeout=30)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA foreign_keys=ON")
            try:
                yield c
                c.commit()
            except Exception:
                c.rollback()
                raise
            finally:
                c.close()

    # ------------------------------------------------------------------ rows

    @staticmethod
    def _row(r: sqlite3.Row | None) -> dict[str, Any] | None:
        if r is None:
            return None
        d = dict(r)
        for k in JSON_COLS & set(d):
            if isinstance(d[k], str):
                d[k] = json.loads(d[k])
        return d

    def insert(self, table: str, row: dict[str, Any]) -> None:
        cols = list(row)
        vals = [canonical(v) if k in JSON_COLS and v is not None else v for k, v in row.items()]
        with self.conn() as c:
            c.execute(f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", vals)

    def update(self, table: str, key: str, key_value: str, **fields: Any) -> None:
        if not fields:
            return
        sets = ", ".join(f"{k} = ?" for k in fields)
        vals = [canonical(v) if k in JSON_COLS and v is not None else v for k, v in fields.items()]
        with self.conn() as c:
            c.execute(f"UPDATE {table} SET {sets} WHERE {key} = ?", [*vals, key_value])

    def case(self, case_id: str) -> dict[str, Any] | None:
        with self.conn() as c:
            return self._row(c.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone())

    def cases(self) -> list[dict[str, Any]]:
        with self.conn() as c:
            return [self._row(r) for r in c.execute("SELECT * FROM cases ORDER BY created_at DESC, case_id")]

    def action(self, action_id: str) -> dict[str, Any] | None:
        with self.conn() as c:
            return self._row(c.execute("SELECT * FROM actions WHERE action_id = ?", (action_id,)).fetchone())

    def actions(self, case_id: str | None = None, states: tuple[str, ...] | None = None) -> list[dict[str, Any]]:
        q, args = "SELECT * FROM actions", []
        where = []
        if case_id:
            where.append("case_id = ?")
            args.append(case_id)
        if states:
            where.append(f"state IN ({','.join('?' * len(states))})")
            args.extend(states)
        if where:
            q += " WHERE " + " AND ".join(where)
        with self.conn() as c:
            return [self._row(r) for r in c.execute(q + " ORDER BY created_at DESC, action_id", args)]

    def approvals(self, action_id: str, kind: str | None = None) -> list[dict[str, Any]]:
        q, args = "SELECT * FROM approvals WHERE action_id = ?", [action_id]
        if kind:
            q += " AND kind = ?"
            args.append(kind)
        with self.conn() as c:
            return [self._row(r) for r in c.execute(q + " ORDER BY ts", args)]

    # ------------------------------------------------------------------ audit

    def audit(self, actor: str, event: str, case_id: str | None = None, action_id: str | None = None,
              **data: Any) -> dict[str, Any]:
        with self.conn() as c:
            last = c.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (last["seq"] + 1, last["hash"]) if last else (1, GENESIS)
            row = {"seq": seq, "ts": now(), "actor": actor, "event": event, "case_id": case_id,
                   "action_id": action_id, "data": json.loads(canonical(data))}
            row["prev_hash"], row["hash"] = prev, entry_hash(prev, row)
            c.execute("INSERT INTO audit (seq, ts, actor, event, case_id, action_id, data, prev_hash, hash) "
                      "VALUES (?,?,?,?,?,?,?,?,?)",
                      (seq, row["ts"], actor, event, case_id, action_id, canonical(row["data"]), prev, row["hash"]))
        return row

    def audit_rows(self, since: int = 0, case_id: str | None = None, action_id: str | None = None) -> list[dict[str, Any]]:
        q, args = "SELECT * FROM audit WHERE seq > ?", [since]
        if case_id:
            q += " AND case_id = ?"
            args.append(case_id)
        if action_id:
            q += " AND action_id = ?"
            args.append(action_id)
        with self.conn() as c:
            return [self._row(r) for r in c.execute(q + " ORDER BY seq", args)]

    def audit_head(self) -> dict[str, Any]:
        with self.conn() as c:
            r = c.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        return {"seq": r["seq"], "hash": r["hash"]} if r else {"seq": 0, "hash": GENESIS}

    def verify_audit(self) -> dict[str, Any]:
        """Recompute the chain. Returns the first broken row, if any."""
        prev, n = GENESIS, 0
        with self.conn() as c:
            rows = c.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        for r in rows:
            row = self._row(r)
            n += 1
            if row["seq"] != n:
                return {"ok": False, "rows": n, "broken_at": row["seq"], "reason": f"gap: expected seq {n}"}
            if row["prev_hash"] != prev:
                return {"ok": False, "rows": n, "broken_at": row["seq"], "reason": "prev_hash does not match the row before"}
            if entry_hash(prev, row) != row["hash"]:
                return {"ok": False, "rows": n, "broken_at": row["seq"], "reason": "row content changed after it was written"}
            prev = row["hash"]
        return {"ok": True, "rows": n, "head": prev}
