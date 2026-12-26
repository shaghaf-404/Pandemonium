"""Tamper-evident, append-only audit log (SRS M01-06, E04-01).

Each row stores the canonical JSON of the entry, the hash of the previous row and
``sha256(prev_hash + canonical_json)``. Rewriting, reordering or deleting a row
breaks the chain at the first affected link, which is what the verifier reports.

The database also refuses UPDATE and DELETE on ``audit_log`` (see
``storage.init_db``), so the chain is the second line of defense: an attacker who
can drop the trigger is still caught by the hash walk. Truncating the tail
cannot be detected without an external copy of the head hash. ``head`` is
published for that: keep it outside GRC and give it back later as ``anchor``
(``/api/v1/audit-log/verify?anchor=<hash>``). A chain that no longer contains the
anchor was cut or replaced. Whoever can rewrite the whole database file and also
knows no copy of the head exists outside is not detected.
"""

import hashlib
import json
from datetime import datetime, timezone

GENESIS_HASH = "0" * 64


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonical(entry):
    """The exact bytes hashed for an entry; stored verbatim so a re-format is visible."""
    return json.dumps(entry, sort_keys=True, allow_nan=False)


def link(previous_hash, entry_text):
    return hashlib.sha256((previous_hash + entry_text).encode()).hexdigest()


def append(db, entry):
    """Append one entry to the chain inside the caller's connection."""
    text = canonical(entry)
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    row = db.execute("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    previous = row[0] if row else GENESIS_HASH
    digest = link(previous, text)
    db.execute("INSERT INTO audit_log (entry, prev_hash, hash) VALUES (?, ?, ?)", (text, previous, digest))
    return {"prev_hash": previous, "hash": digest}


def walk(rows):
    """Verify a chain of ``(seq, entry, prev_hash, hash)`` rows, oldest first."""
    entries = []
    previous = GENESIS_HASH
    first_broken = None
    for seq, entry_text, prev_hash, digest in rows:
        reason = None
        try:
            entry = json.loads(entry_text)
        except (TypeError, ValueError):
            entry, reason = {"raw": entry_text}, "entry_not_json"
        if reason is None and prev_hash != previous:
            reason = "prev_hash_mismatch"
        if reason is None and canonical(entry) != entry_text:
            reason = "entry_not_canonical"
        if reason is None and link(prev_hash, entry_text) != digest:
            reason = "hash_mismatch"
        if reason is not None and first_broken is None:
            first_broken = {"seq": seq, "reason": reason, "stored_prev_hash": prev_hash, "stored_hash": digest}
        entries.append({"seq": seq, **entry, "prev_hash": prev_hash, "hash": digest, "intact": reason is None})
        previous = digest
    return {
        "entries": entries,
        "chain_valid": first_broken is None,
        "first_broken": first_broken,
        "head": previous,
        "entries_checked": len(entries),
    }


def summary(walked):
    """The verifier payload: OK, or the first broken link."""
    valid = walked["chain_valid"]
    return {
        "status": "OK" if valid else "BROKEN",
        "chain_valid": valid,
        "entries_checked": walked["entries_checked"],
        "genesis": GENESIS_HASH,
        "head": walked["head"],
        "first_broken": walked["first_broken"],
        "checked_at": now(),
    }


def report(rows, anchor=None):
    """Verify the chain. ``anchor`` is a head hash that was saved outside GRC earlier."""
    walked = walk(rows)
    result = summary(walked)
    if anchor:
        found = next((e["seq"] for e in walked["entries"] if e["hash"] == anchor), 0 if anchor == GENESIS_HASH else None)
        result["anchor"] = {"hash": anchor, "found": found is not None, "seq": found}
        if found is None:
            result["status"] = "BROKEN"
            result["first_broken"] = result["first_broken"] or {
                "seq": None, "reason": "anchor_missing", "stored_prev_hash": None, "stored_hash": None}
    return result
