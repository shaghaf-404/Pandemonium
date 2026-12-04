"""Push pcaps through Blue's Suricata and Zeek.

Two modes:

``offline``
    Suricata (``-r``) and Zeek (``-r``) read the pcap straight from disk in
    throwaway containers. Packet timestamps are kept, the result is
    deterministic, and nothing else needs to be running. This is the mode for
    public datasets and for CI. With ``ingest`` the output lands where the
    Wazuh manager reads replays, so alerts also show up in the dashboard.

``live``
    tcpreplay writes the pcap onto the replay tap that the running sensors
    sniff, so traffic arrives with current timestamps exactly as it would
    from the SPAN port. This is the mode for demoing the full path to Wazuh.

Every offline run writes ``replay.json`` next to its output: the pcap's
SHA-256, the image versions, the hash of every sensor config and a count of
what came out. That record ties any result back to the exact inputs.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from .compose import BLUE_DIR, Compose, ComposeError, run

DEFAULT_DATA_DIR = BLUE_DIR / "var"

SURICATA_CONFIG_FILES = ("configs/suricata/pandemonium.yaml", "configs/suricata/rules/local.rules")
ZEEK_CONFIG_GLOB = "configs/zeek/site/**/*.zeek"

_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_name(text: str) -> str:
    """Folder-safe version of a pcap or run name."""
    cleaned = _NAME_RE.sub("-", text).strip("-.")
    return cleaned or "replay"


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk):
            h.update(block)
    return h.hexdigest()


def config_fingerprint(blue_dir: Path = BLUE_DIR) -> dict[str, str]:
    """SHA-256 of every sensor config file, keyed by path relative to blue/."""
    files = [blue_dir / p for p in SURICATA_CONFIG_FILES]
    files += sorted(blue_dir.glob(ZEEK_CONFIG_GLOB))
    out = {}
    for f in files:
        if f.is_file():
            out[f.relative_to(blue_dir).as_posix()] = sha256_file(f)
    return out


def image_versions(env: dict[str, str] | None = None) -> dict[str, str]:
    env = env if env is not None else dict(os.environ)
    return {
        "suricata": env.get("SURICATA_VERSION", "8.0.8"),
        "zeek": env.get("ZEEK_VERSION", "8.0.12"),
    }


def cidr_list(nets: Iterable[str]) -> str:
    return "[" + ",".join(nets) + "]"


def suricata_offline_args(pcap_name: str, home_net: Sequence[str] | None = None,
                          sensor_name: str = "ids-01") -> list[str]:
    """Arguments for the suricata-offline service (the image entrypoint adds suricata)."""
    args = [
        "-r", f"/pcap/{pcap_name}",
        "--include", "/etc/pandemonium/suricata/pandemonium.yaml",
        "-l", "/out/suricata",
        # One thread: packet order, and so eve.json, is the same every run.
        "--runmode", "single",
        "-k", "none",
        "--set", f"sensor-name={sensor_name}",
    ]
    if home_net:
        args += ["--set", f"vars.address-groups.HOME_NET={cidr_list(home_net)}"]
    return args


def zeek_offline_args(pcap_name: str, local_nets: Sequence[str] | None = None) -> list[str]:
    args = ["zeek", "-C", "-r", f"/pcap/{pcap_name}", "/opt/pandemonium/zeek/pandemonium.zeek"]
    if local_nets:
        args.append("Site::local_nets += { " + ", ".join(local_nets) + " }")
    return args


def tcpreplay_args(pcap_name: str, multiplier: float | None = None, mbps: float | None = None,
                   topspeed: bool = False, loop: int = 1) -> list[str]:
    """Arguments for the tcpreplay service (entrypoint already sets --intf1=rply0)."""
    chosen = [x for x in (multiplier is not None, mbps is not None, topspeed) if x]
    if len(chosen) > 1:
        raise ValueError("choose one of multiplier, mbps or topspeed")
    args: list[str] = []
    if topspeed:
        args.append("--topspeed")
    elif mbps is not None:
        args.append(f"--mbps={mbps:g}")
    else:
        args.append(f"--multiplier={multiplier if multiplier is not None else 1:g}")
    if loop != 1:
        args.append(f"--loop={loop}")
    args += ["--stats=5", f"/pcap/{pcap_name}"]
    return args


def summarize_eve(path: Path) -> dict[str, Any]:
    """Counts of event types and alert signatures in an eve.json."""
    types: Counter[str] = Counter()
    sids: Counter[str] = Counter()
    bad = 0
    if path.is_file():
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    bad += 1
                    continue
                etype = rec.get("event_type", "?")
                types[etype] += 1
                if etype == "alert":
                    alert = rec.get("alert", {})
                    sids[f"{alert.get('signature_id')}:{alert.get('signature')}"] += 1
    return {"event_types": dict(sorted(types.items())), "alerts": dict(sids.most_common()), "bad_lines": bad}


def summarize_zeek(folder: Path) -> dict[str, int]:
    """Line count per Zeek log in a folder."""
    out = {}
    if folder.is_dir():
        for log in sorted(folder.glob("*.log")):
            with log.open("rb") as fh:
                out[log.stem] = sum(1 for _ in fh)
    return out


@dataclass
class ReplayResult:
    name: str
    mode: str
    out_dir: Path | None
    record: dict[str, Any] = field(default_factory=dict)

    @property
    def alert_count(self) -> int:
        return sum(self.record.get("suricata", {}).get("alerts", {}).values())


@dataclass
class Replayer:
    """Runs replays against the compose stack in ``blue/``."""

    compose: Compose = field(default_factory=Compose)
    data_dir: Path = DEFAULT_DATA_DIR
    sensor_name: str = "ids-01"
    verbose: bool = True

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(msg, flush=True)

    def output_dir(self, name: str, ingest: bool) -> Path:
        # Wazuh watches var/replay/*/; anything not meant for it goes to var/offline/.
        return self.data_dir / ("replay" if ingest else "offline") / safe_name(name)

    def offline(self, pcap: Path, name: str | None = None, ingest: bool = False,
                home_net: Sequence[str] | None = None, out_dir: Path | None = None,
                sensors: Sequence[str] = ("suricata", "zeek"), extra: dict[str, Any] | None = None,
                ) -> ReplayResult:
        pcap = Path(pcap).resolve()
        if not pcap.is_file():
            raise FileNotFoundError(pcap)
        name = name or pcap.stem
        out = Path(out_dir).resolve() if out_dir else self.output_dir(name, ingest)
        if out.exists() and any(out.iterdir()):
            raise FileExistsError(f"{out} is not empty; pick another --name or delete it")
        (out / "suricata").mkdir(parents=True, exist_ok=True)
        (out / "zeek").mkdir(parents=True, exist_ok=True)

        env = self.compose.full_env({"PCAP_DIR": str(pcap.parent), "REPLAY_OUT": str(out),
                                     "SENSOR_NAME": self.sensor_name})
        started = datetime.now(timezone.utc)
        timings = {}
        if "suricata" in sensors:
            self._log(f"suricata  <- {pcap.name}")
            t0 = time.monotonic()
            run(self.compose.run_service("suricata-offline",
                                         suricata_offline_args(pcap.name, home_net, self.sensor_name)),
                env=env, capture=True)
            timings["suricata_s"] = round(time.monotonic() - t0, 2)
        if "zeek" in sensors:
            self._log(f"zeek      <- {pcap.name}")
            t0 = time.monotonic()
            run(self.compose.run_service("zeek-offline", zeek_offline_args(pcap.name, home_net)),
                env=env, capture=True)
            timings["zeek_s"] = round(time.monotonic() - t0, 2)

        record = {
            "name": name,
            "mode": "offline",
            "ingest": ingest,
            "started": started.isoformat(),
            "finished": datetime.now(timezone.utc).isoformat(),
            "timings": timings,
            "pcap": {"file": pcap.name, "bytes": pcap.stat().st_size, "sha256": sha256_file(pcap)},
            "home_net": list(home_net) if home_net else None,
            "sensor_name": self.sensor_name,
            "images": image_versions(env),
            "configs": config_fingerprint(self.compose.project_dir),
            "suricata": summarize_eve(out / "suricata" / "eve.json"),
            "zeek": summarize_zeek(out / "zeek"),
        }
        if extra:
            record.update(extra)
        (out / "replay.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        return ReplayResult(name=name, mode="offline", out_dir=out, record=record)

    def live(self, pcap: Path, multiplier: float | None = None, mbps: float | None = None,
             topspeed: bool = False, loop: int = 1) -> ReplayResult:
        pcap = Path(pcap).resolve()
        if not pcap.is_file():
            raise FileNotFoundError(pcap)
        running = self.running_services()
        missing = {"sensor-tap", "suricata", "zeek"} - running
        if missing:
            raise ComposeError(f"live replay needs the stack up; not running: {', '.join(sorted(missing))}. "
                               "Run `pandemonium-blue stack up` first.")
        env = self.compose.full_env({"PCAP_DIR": str(pcap.parent)})
        self._log(f"tcpreplay -> rply0 <- {pcap.name}")
        run(self.compose.run_service("tcpreplay",
                                     tcpreplay_args(pcap.name, multiplier, mbps, topspeed, loop)), env=env)
        return ReplayResult(name=pcap.stem, mode="live", out_dir=None,
                            record={"pcap": {"file": pcap.name, "sha256": sha256_file(pcap)}})

    def running_services(self) -> set[str]:
        result = run(self.compose.base() + ["ps", "--status", "running", "--services"],
                     env=self.compose.full_env(), capture=True, check=False)
        if result.returncode != 0:
            return set()
        return {line.strip() for line in result.stdout.splitlines() if line.strip()}
