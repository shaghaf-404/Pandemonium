"""Bring the telemetry stack up and prove it works end to end.

``check`` is the Phase 1 gate in one command: it replays a generated attack
pcap onto the live tap and waits until the same request shows up at every
hop, Suricata eve.json, Zeek http.log and a Wazuh alert in the indexer.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from .collect import WazuhIndexer, read_eve, read_zeek_log
from .collect.wazuh_indexer import IndexerError
from .replay.compose import BLUE_DIR, Compose, ComposeError, run
from .replay.pcapgen import build_smoke
from .replay.runner import DEFAULT_DATA_DIR, Replayer

CERT_DIR = BLUE_DIR / "configs" / "wazuh" / "certs"
REQUIRED_CERTS = ("root-ca.pem", "root-ca-manager.pem", "wazuh.indexer.pem", "wazuh.manager.pem",
                  "wazuh.dashboard.pem", "admin.pem")
SMOKE_SIDS = (9000001, 9000002)
SMOKE_WAZUH_RULE = "100100"


def certs_present(cert_dir: Path = CERT_DIR) -> bool:
    return all((cert_dir / name).is_file() for name in REQUIRED_CERTS)


@dataclass
class Stack:
    compose: Compose = field(default_factory=Compose)
    data_dir: Path = DEFAULT_DATA_DIR

    def _run(self, args: list[str], profiles: tuple[str, ...] = (), capture: bool = False):
        return run(self.compose.base(profiles) + args, env=self.compose.full_env(), capture=capture)

    def prepare_dirs(self) -> None:
        for sub in ("suricata", "zeek", "ingest", "offline", "pcaps", "datasets"):
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)
        # Wazuh tails these from startup; they must exist before it starts.
        for name in ("suricata-eve.json", "zeek-notice.json"):
            (self.data_dir / "ingest" / name).touch()

    def certs(self, force: bool = False) -> bool:
        """Generate Wazuh TLS certs once. Returns True if it generated them."""
        if certs_present() and not force:
            return False
        CERT_DIR.mkdir(parents=True, exist_ok=True)
        self._run(["run", "--rm", "wazuh-certs"], profiles=("certs",))
        if not certs_present():
            raise ComposeError(f"certificate generator ran but {CERT_DIR} is incomplete")
        return True

    def up(self, build: bool = True) -> None:
        self.prepare_dirs()
        if self.certs():
            print(f"generated Wazuh certificates in {CERT_DIR}")
        args = ["up", "-d"] + (["--build"] if build else [])
        self._run(args)

    def down(self, volumes: bool = False) -> None:
        self._run(["down"] + (["-v"] if volumes else []))

    def rules_update(self) -> None:
        """Fetch ET Open into the suricata-rules volume and restart Suricata."""
        self._run(["run", "--rm", "rules-update"], profiles=("tools",))
        running = Replayer(compose=self.compose).running_services()
        if "suricata" in running:
            self._run(["restart", "suricata"])

    def status(self) -> str:
        return self._run(["ps"], capture=True).stdout


@dataclass
class Hop:
    name: str
    ok: bool = False
    detail: str = "not reached"


def _wait(probe: Callable[[], str | None], timeout: float, interval: float = 2.0) -> str | None:
    deadline = time.monotonic() + timeout
    while True:
        found = probe()
        if found or time.monotonic() >= deadline:
            return found
        time.sleep(interval)


def _line_count(path: Path) -> int:
    if not path.is_file():
        return 0
    with path.open("rb") as fh:
        return sum(1 for _ in fh)


def smoke_check(stack: Stack, run_id: str | None = None, timeout: float = 180.0,
                indexer: WazuhIndexer | None = None) -> list[Hop]:
    """Replay a generated S1-style request live and follow it to Wazuh."""
    stamp = datetime.now(timezone.utc)
    run_id = run_id or f"run-{int(stamp.timestamp()) % 100000:05d}"
    stack.prepare_dirs()
    pcap = stack.data_dir / "pcaps" / f"smoke-{run_id}.pcap"
    build_smoke(run_id=run_id, start=stamp).write(pcap)

    eve = stack.data_dir / "suricata" / "eve.json"
    http_log = stack.data_dir / "zeek" / "http.log"
    eve_start, http_start = _line_count(eve) + 1, _line_count(http_log) + 1
    since = (stamp - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    hops = [Hop("tcpreplay onto tap"), Hop("Suricata alert (eve.json)"),
            Hop("Zeek http.log with run id"), Hop("Wazuh alert in indexer")]
    try:
        Replayer(compose=stack.compose, data_dir=stack.data_dir).live(pcap, topspeed=True)
        hops[0].ok, hops[0].detail = True, pcap.name
    except ComposeError as exc:
        hops[0].detail = str(exc)
        return hops

    def _start(path: Path, start: int) -> int:
        # A sensor that restarted truncates its log; then read from the top.
        # Matching on the fresh run id keeps old records from counting.
        return start if _line_count(path) >= start - 1 else 1

    def eve_probe() -> str | None:
        if not eve.is_file():
            return None
        for _, rec in read_eve(eve, {"alert"}, start_line=_start(eve, eve_start)):
            alert = rec.get("alert", {})
            agent = rec.get("http", {}).get("http_user_agent", "")
            if alert.get("signature_id") in SMOKE_SIDS and run_id in agent:
                return f"sid {alert['signature_id']} at {rec.get('timestamp')}"
        return None

    def zeek_probe() -> str | None:
        if not http_log.is_file():
            return None
        for _, rec in read_zeek_log(http_log, start_line=_start(http_log, http_start)):
            if rec.get("exercise_run_id") == run_id:
                return f"{rec.get('id.orig_h')} -> {rec.get('id.resp_h')} {rec.get('uri')}"
        return None

    indexer = indexer or WazuhIndexer.from_env(CERT_DIR / "root-ca.pem")

    def wazuh_probe() -> str | None:
        try:
            for ref, alert in indexer.alerts(since=since, rule_ids=[SMOKE_WAZUH_RULE]):
                agent = alert.get("data", {}).get("http", {}).get("http_user_agent", "")
                if run_id in agent:
                    return f"rule {alert['rule']['id']} level {alert['rule']['level']} ({ref})"
        except IndexerError:
            return None
        return None

    for hop, probe, wait in ((hops[1], eve_probe, 60), (hops[2], zeek_probe, 60), (hops[3], wazuh_probe, timeout)):
        found = _wait(probe, wait)
        hop.ok, hop.detail = bool(found), found or f"nothing after {wait:.0f}s"
    return hops


def hops_to_json(hops: list[Hop]) -> str:
    return json.dumps([hop.__dict__ for hop in hops], indent=2)
