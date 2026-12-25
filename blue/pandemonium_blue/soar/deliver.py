"""Send a finished case to GRC without anyone typing a command (SRS M01-05, M07-04).

GRC stores an incident once and answers 409 to a different record under the
same id. So the record goes out when the case is settled, with every time
filled in:

* the last containment was rolled back (MTTD, MTTC and MTTR are known), or
* an analyst rejected the proposal as a false positive and nothing is applied.

A containment that stays in place can be sent earlier from the case page
("Send to GRC now"); that record has no MTTR and is the final one for GRC.

Delivery never blocks or fails a containment. With GRC down the incident waits
in the outbox and goes out before the next one. Without ``PANDEMONIUM_GRC_URL``
nothing is attached.
"""
from __future__ import annotations

import threading
import time
from typing import Any

from .engine import ACTIVE, OPEN, Soar

SENT = ("grc_delivered", "grc_duplicate", "grc_queued")


def already_sent(soar: Soar, case_id: str) -> bool:
    return any(r["event"] in SENT for r in soar.store.audit_rows(case_id=case_id))


def settled(soar: Soar, case_id: str) -> bool:
    """Closed by an analyst or by a rollback, with nothing still waiting or applied."""
    case = soar.store.case(case_id)
    if not case or case["status"] not in ("recovered", "false_positive"):
        return False
    return not soar.store.actions(case_id=case_id, states=OPEN + ACTIVE)


def send(soar: Soar, case_id: str, client=None) -> dict[str, Any] | None:
    """Write the report and send the record once. None when it was sent before."""
    from . import report
    if already_sent(soar, case_id):
        return None
    out = report.write(soar, case_id, grc_client=client)
    if out["grc"] is None:
        soar._audit("soar:grc", "grc_not_sent", case_id, detail="the case has no exercise run id or no asset")
    return out


def attach(soar: Soar, client=None, background: bool = True, refresh_sec: float = 0) -> bool:
    """Send every case that settles from now on. False in standalone mode.

    ``refresh_sec``: also resend the outbox and reload GRC's criticality tiers this often.
    """
    from ..interop.grc import GrcClient
    client = client or GrcClient.from_env(state_dir=soar.cfg.var_dir.parent / "grc")
    if client.standalone:
        return False
    lock = threading.Lock()       # one at a time: the outbox is a file

    def go(case_id: str) -> None:
        try:
            with lock:
                if settled(soar, case_id):
                    send(soar, case_id, client)
        except Exception as exc:
            soar._audit("soar:grc", "grc_failed", case_id, detail=f"{type(exc).__name__}: {exc}"[:300])

    def on_settled(case_id: str) -> None:
        if background:
            threading.Thread(target=go, args=(case_id,), daemon=True).start()
        else:
            go(case_id)

    def refresh() -> None:
        from .ingest import use_grc_tiers
        while True:
            time.sleep(refresh_sec)
            try:
                with lock:
                    client.flush()
                use_grc_tiers(client)
            except Exception as exc:
                soar._audit("soar:grc", "grc_failed", detail=f"refresh: {type(exc).__name__}: {exc}"[:300])

    soar.on_settled.append(on_settled)
    if refresh_sec:
        threading.Thread(target=refresh, name="grc-refresh", daemon=True).start()
    return True
