"""``redcheck``: Red's tools against Blue, measured.

Red (``pandemo``) drives Kali tools through HexStrike: nmap today, and the
usual web and password tools next. This module runs the same tool classes,
from Kali's own packages, against a real web application (OWASP Juice Shop,
the kind of app WEB-01 serves on port 3000) plus an SSH server with a weak
account, inside a Docker network with no route out
(``docker/redcheck/compose.yml``, ``internal: true``).

For every scenario:

1. tcpdump in the target's network namespace records the traffic to a pcap;
2. the attacker container runs one tool (or a benign visitor browses);
3. the pcap goes through Blue's own path: Suricata and Zeek (offline replay),
   the normalizer, the Sigma rules, and the pooled XGBoost model with SHAP;
4. every event from the attacker's address is labeled malicious, everything
   else benign, and the scenario is scored: did any layer alert, which rules
   fired, how many attacker flows the ML flagged, and how many benign
   visitor events raised an alert (false positives).

Results go to ``experiments/red-tools/`` (README, summary.json, per-rule
CSV). The pcaps stay in ``var/redcheck/`` so any rule change can be
re-measured without running the tools again (``redcheck score``).

Nothing here can reach a lab or outside host: the attacker only ever names
the 172.30.99.0/24 test network, and that network is internal.
"""
from __future__ import annotations

import csv
import json
import subprocess
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .replay.compose import BLUE_DIR

COMPOSE = BLUE_DIR / "docker" / "redcheck" / "compose.yml"
VAR = BLUE_DIR / "var" / "redcheck"
OUT = BLUE_DIR / "experiments" / "red-tools"
NET = "172.30.99.0/24"
TARGET = "172.30.99.10"
ATTACKER = "172.30.99.66"
VISITOR = "172.30.99.30"
WEB = f"http://{TARGET}:3000"


@dataclass
class Scenario:
    name: str
    tool: str
    technique: str             # what Red would report
    command: list[str]
    service: str = "attacker"
    timeout: int = 600
    note: str = ""
    expect: list[str] = field(default_factory=list)   # rule families an analyst expects to fire


def _sh(cmd: str) -> list[str]:
    return ["bash", "-lc", cmd]


SCENARIOS: list[Scenario] = [
    Scenario("benign-browsing", "curl", "-", _sh(
        "for i in $(seq 1 6); do for p in / /rest/products/search?q=apple /api/Quantitys /rest/languages "
        "/assets/public/images/products/apple_juice.jpg /rest/admin/application-version /api/Challenges/?name=Score%20Board "
        "/rest/products/1/reviews; do curl -s -o /dev/null -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        f"AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36' {WEB}$p; sleep 1; done; done"),
        service="visitor", note="a normal visitor: the false-positive baseline"),
    Scenario("nmap-ping-sweep", "nmap", "T1018", ["nmap", "-sn", "-n", NET], expect=["network"]),
    # what the same sweep looks like from another subnet: ICMP echo instead of ARP
    Scenario("nmap-icmp-sweep", "nmap", "T1018", ["nmap", "-sn", "-n", "-PE", "--send-ip", NET], expect=["network"]),
    Scenario("nmap-syn-scan", "nmap", "T1046", ["nmap", "-sS", "-n", "-T4", "-p", "1-10000", TARGET],
             expect=["network"]),
    Scenario("nmap-connect-scan", "nmap", "T1046", ["nmap", "-sT", "-n", "-T4", "--top-ports", "1000", TARGET],
             expect=["network"]),
    Scenario("nmap-version-scripts", "nmap", "T1046", ["nmap", "-sV", "-sC", "-n", "-p", "22,3000", TARGET],
             expect=["network", "web"], note="service versions and default NSE scripts"),
    Scenario("nmap-udp-scan", "nmap", "T1046", ["nmap", "-sU", "-n", "-T4", "--top-ports", "100", TARGET],
             expect=["network"]),
    Scenario("nikto", "nikto", "T1595.002", ["nikto", "-h", WEB, "-maxtime", "180s", "-nointeractive", "-ask", "no"],
             timeout=300, expect=["web"]),
    Scenario("gobuster-dirs", "gobuster", "T1595.003",
             ["gobuster", "dir", "-u", WEB, "-w", "/wordlists/dirs.txt", "-q", "-t", "10", "--no-error",
              "-b", "404", "--exclude-length", "9984"], expect=["web"]),
    Scenario("sqlmap", "sqlmap", "T1190",
             ["sqlmap", "-u", f"{WEB}/rest/products/search?q=apple", "--batch", "--level", "3", "--risk", "2",
              "--dbms", "sqlite", "--threads", "2"], timeout=600, expect=["web"]),
    Scenario("hydra-ssh", "hydra", "T1110.001",
             ["hydra", "-L", "/wordlists/users.txt", "-P", "/wordlists/passwords.txt", "-t", "2", "-f", "-I",
              f"ssh://{TARGET}"], expect=["network", "linux"]),
    Scenario("hydra-web-login", "hydra", "T1110.001",
             ["hydra", "-l", "admin@juice-sh.op", "-P", "/wordlists/passwords.txt", "-s", "3000", "-I", TARGET,
              "http-post-form",
              # form body (hydra 9.x mis-parses JSON with escaped colons); 1= because a failed login is a 401
              "/rest/user/login:email=^USER^&password=^PASS^:1=:F=Invalid email or password"], expect=["web"]),
]


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _compose(*args: str, check: bool = True, timeout: int | None = None, capture: bool = True):
    cmd = ["docker", "compose", "-f", str(COMPOSE), *args]
    return subprocess.run(cmd, check=check, timeout=timeout, text=True,
                          capture_output=capture, encoding="utf-8", errors="replace")


def up(log=_log) -> None:
    log("starting the target (Juice Shop + SSH) on the isolated network")
    _compose("--profile", "attack", "build", "attacker", "ssh")
    _compose("up", "-d", "web", "ssh")
    _wait_target(log)


def _target_ready() -> bool:
    """Juice Shop answers 200 and sshd accepts a connection (both share the web container's network)."""
    host = WEB.split("//", 1)[-1].split(":", 1)[0]
    r = _compose("--profile", "attack", "run", "--rm", "--no-deps", "visitor", "bash", "-lc",
                 f"curl -s -o /dev/null -w '%{{http_code}}' {WEB}/; timeout 3 bash -c '</dev/tcp/{host}/22' && echo ' ssh'",
                 check=False)
    out = r.stdout.strip()
    return "200" in out and out.endswith("ssh")


def _wait_target(log=_log, timeout: int = 180) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _target_ready():
            log("target is up")
            return
        time.sleep(5)
    raise RuntimeError(f"Juice Shop or SSH did not answer within {timeout // 60} minutes")


def ensure_target(log=_log) -> None:
    """A heavy scan (nikto) can take Juice Shop down; then later scenarios hit a closed port and
    look like misses. Check before every scenario and bring the target back if needed."""
    if _target_ready():
        return
    log("target is down after the last scenario; restarting Juice Shop + SSH")
    _compose("up", "-d", "--force-recreate", "web", "ssh")
    _wait_target(log)


def down() -> None:
    _compose("--profile", "attack", "--profile", "capture", "down", "--remove-orphans", check=False)


def capture(scenario: Scenario, log=_log) -> Path:
    """Record one scenario to var/redcheck/pcaps/<name>.pcap."""
    pcaps = VAR / "pcaps"
    pcaps.mkdir(parents=True, exist_ok=True)
    pcap = pcaps / f"{scenario.name}.pcap"
    if pcap.exists():
        pcap.unlink()
    ensure_target(log)
    cap = f"redcheck-capture-{scenario.name}"
    _compose("--profile", "capture", "run", "-d", "--rm", "--name", cap, "capture", f"/pcaps/{pcap.name}")
    time.sleep(3)
    t0 = time.time()
    log(f"{scenario.name}: {' '.join(scenario.command)[:150]}")
    try:
        r = _compose("--profile", "attack", "run", "--rm", "--no-deps", scenario.service, *scenario.command,
                     check=False, timeout=scenario.timeout)
        out = (r.stdout or "") + (r.stderr or "")
        status = r.returncode
    except subprocess.TimeoutExpired:
        out, status = "(timed out; the traffic so far is kept)", "timeout"
    time.sleep(3)
    subprocess.run(["docker", "stop", "-t", "5", cap], capture_output=True)
    (VAR / "logs").mkdir(parents=True, exist_ok=True)
    (VAR / "logs" / f"{scenario.name}.txt").write_text(out, encoding="utf-8")
    log(f"  done in {time.time() - t0:.0f}s (exit {status}), pcap {pcap.stat().st_size / 1024:,.0f} KB")
    return pcap


def label_events(src: Path, dst: Path) -> Counter:
    """Attacker address involved -> malicious; everything else benign."""
    counts: Counter = Counter()
    with src.open(encoding="utf-8") as fin, dst.open("w", encoding="utf-8") as fout:
        for line in fin:
            e = json.loads(line)
            ips = {(e.get("source") or {}).get("ip"), (e.get("destination") or {}).get("ip")}
            e["label"] = "malicious" if ATTACKER in ips else "benign"
            e["label_source"] = "redcheck"
            counts[e["label"]] += 1
            fout.write(json.dumps(e) + "\n")
    return counts


def process(scenario: Scenario, log=_log) -> dict[str, Any]:
    """Replay, normalize, label, detect (rules + ML) one scenario's pcap."""
    from .detect.runner import run_detection
    from .replay.runner import Replayer

    pcap = VAR / "pcaps" / f"{scenario.name}.pcap"
    rep = VAR / "replay" / scenario.name
    norm = VAR / "normalized" / scenario.name
    det = VAR / "detect" / scenario.name
    for d in (rep, norm, det):
        if d.exists():
            import shutil
            shutil.rmtree(d)
    Replayer().offline(pcap, name=f"redcheck-{scenario.name}", home_net=[f"{TARGET}/32"], out_dir=rep)
    subprocess.run(["python", "-m", "pandemonium_blue", "normalize", str(rep), "--out", str(norm), "--no-assets",
                    "--dataset", f"redcheck/{scenario.name}"], check=True, capture_output=True, cwd=BLUE_DIR)
    labels = label_events(norm / "events.jsonl", norm / "labeled.jsonl")
    summary = run_detection(norm / "labeled.jsonl", det)
    ml = score_ml(norm / "labeled.jsonl", det, scenario.name)
    return {"labels": dict(labels), "detect": summary, "ml": ml}


def score_ml(labeled: Path, det_dir: Path, name: str) -> dict[str, Any]:
    """The pooled XGBoost model (trained on CIC-IDS2017 + UNSW-NB15) on these flows."""
    try:
        import numpy as np
        from .detect.ml import shap_explain as sx
        from .detect.ml.features import features_from_file
        from .detect.ml.train import load_model
    except ImportError:
        return {"skipped": "install the [ml] extra"}
    pooled = BLUE_DIR / "var" / "ml" / "models" / "pooled"
    if not (pooled / "meta.json").is_file():
        return {"skipped": "no trained model (run `pandemonium-blue results`)"}
    meta = json.loads((pooled / "meta.json").read_text(encoding="utf-8"))
    fs = features_from_file(labeled, f"redcheck/{name}", det_dir / "features.npz")
    if not len(fs.y):
        return {"flows": 0}
    xgb = load_model("xgb", pooled)
    thr = meta["models"]["xgb"]["threshold"]
    rows = np.arange(len(fs.y))
    dets = sx.ml_detections(fs, xgb, thr, rows, bounds=meta.get("feature_bounds"))
    sx.write_jsonl(det_dir / "ml_detections.jsonl", dets)
    flagged = {d["event_ids"][0] for d in dets}
    mal = fs.y == 1
    hit = np.array([e in flagged for e in fs.event_id])
    return {"flows": int(len(fs.y)), "malicious_flows": int(mal.sum()), "flagged": int(hit.sum()),
            "flagged_malicious": int((hit & mal).sum()), "flagged_benign": int((hit & ~mal).sum()),
            "recall": round(float((hit & mal).sum() / mal.sum()), 3) if mal.sum() else None,
            "threshold": round(float(thr), 4)}


def score(scenario: Scenario, result: dict[str, Any]) -> dict[str, Any]:
    det_dir = VAR / "detect" / scenario.name
    rules: Counter = Counter()
    fp_rules: Counter = Counter()
    events = {}
    sensors: Counter = Counter()  # Suricata signatures and Zeek notices on attacker traffic
    labeled = VAR / "normalized" / scenario.name / "labeled.jsonl"
    with labeled.open(encoding="utf-8") as fh:
        for line in fh:
            e = json.loads(line)
            events[e["event_id"]] = e["label"]
            # protocol_anomaly alerts are parser complaints (stream/app-layer events), not attack signatures
            if e.get("kind") == "alert" and e.get("category") != "protocol_anomaly" and e["label"] == "malicious":
                sensors[f"{e.get('sensor')}: {e.get('rule_name') or e.get('message') or e.get('category')}"] += 1
    path = det_dir / "detections.jsonl"
    rule_dets = [json.loads(line) for line in path.open(encoding="utf-8")] if path.is_file() else []
    for d in rule_dets:
        bad = any(events.get(e) == "malicious" for e in d.get("event_ids", []))
        (rules if bad else fp_rules)[d.get("rule_title") or d.get("detector")] += 1
    suricata = Counter()
    eve = VAR / "replay" / scenario.name / "suricata" / "eve.json"
    if eve.is_file():
        for line in eve.open(encoding="utf-8", errors="replace"):
            if '"event_type":"alert"' in line or '"event_type": "alert"' in line:
                a = json.loads(line)
                suricata[a["alert"]["signature"]] += 1
    ml = result.get("ml", {})
    attack = scenario.name != "benign-browsing"
    detected_rule = bool(rules)
    detected_ml = bool(ml.get("flagged_malicious"))
    detected_sensor = bool(sensors)
    return {
        "scenario": scenario.name, "tool": scenario.tool, "technique": scenario.technique, "attack": attack,
        "events": sum(result["labels"].values()), "attacker_events": result["labels"].get("malicious", 0),
        "rule_detections": sum(rules.values()), "rules_fired": dict(rules.most_common()),
        "suricata_alerts": dict(suricata.most_common(8)),
        "ml_flagged_attacker_flows": ml.get("flagged_malicious"), "ml_attacker_flows": ml.get("malicious_flows"),
        "ml_recall": ml.get("recall"), "false_positive_rule_alerts": sum(fp_rules.values()),
        "false_positive_rules": dict(fp_rules.most_common()), "ml_false_positives": ml.get("flagged_benign"),
        "sensor_alerts": dict(sensors.most_common(8)),
        "detected_by_rules": detected_rule, "detected_by_ml": detected_ml, "detected_by_sensors": detected_sensor,
        "detected": (detected_rule or detected_ml or detected_sensor) if attack else None,
    }


def write_report(rows: list[dict[str, Any]], out: Path = OUT) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    attacks = [r for r in rows if r["attack"]]
    summary = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target": "OWASP Juice Shop v20.5.0 + OpenSSH (Alpine 3.22), isolated Docker network " + NET,
        "scenarios": len(rows), "attacks": len(attacks),
        "attacks_detected": sum(bool(r["detected"]) for r in attacks),
        "attacks_detected_by_rules": sum(r["detected_by_rules"] for r in attacks),
        "attacks_detected_by_ml": sum(r["detected_by_ml"] for r in attacks),
        "attacks_detected_by_sensors": sum(r.get("detected_by_sensors", False) for r in attacks),
        "benign_false_positive_alerts": sum(r["false_positive_rule_alerts"] for r in rows),
        "rows": rows,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    with (out / "scenarios.csv").open("w", newline="", encoding="utf-8") as fh:
        cols = ["scenario", "tool", "technique", "events", "attacker_events", "detected", "detected_by_rules",
                "detected_by_ml", "detected_by_sensors", "rule_detections", "ml_flagged_attacker_flows", "ml_attacker_flows", "ml_recall",
                "false_positive_rule_alerts", "ml_false_positives"]
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

    def yn(v):
        return "n/a" if v is None else ("yes" if v else "**no**")

    lines = [
        "# Red tools vs Blue", "",
        f"Generated {summary['generated']} by `pandemonium-blue redcheck run`.", "",
        "The tool classes Red drives through HexStrike, run from Kali's own packages against "
        f"{summary['target']}. Every packet went through Blue's own path: Suricata and Zeek, the normalizer, "
        "the Sigma rules and the pooled XGBoost model (trained only on CIC-IDS2017 and UNSW-NB15, so this is "
        "also an out-of-distribution test).", "",
        f"**{summary['attacks_detected']} of {summary['attacks']} attacks detected** "
        f"({summary['attacks_detected_by_rules']} by Blue's Sigma rules, {summary['attacks_detected_by_ml']} by ML, "
        f"{summary['attacks_detected_by_sensors']} by Suricata or Zeek signatures); "
        f"{summary['benign_false_positive_alerts']} rule alerts on benign traffic.", "",
        "| Scenario | Tool | ATT&CK | Attacker events | Detected | Rules | ML flagged | Sensors | Rules that fired |",
        "|---|---|---|---:|---|---|---|---|---|",
    ]
    for r in rows:
        fired = ", ".join(f"{k} ({v})" for k, v in list(r["rules_fired"].items())[:4]) or "-"
        if not r["attack"]:
            fired = ("false positives: " + ", ".join(f"{k} ({v})" for k, v in r["false_positive_rules"].items())
                     ) if r["false_positive_rules"] else "none (good)"
        ml = (f"{r['ml_flagged_attacker_flows']}/{r['ml_attacker_flows']}"
              if r["ml_attacker_flows"] is not None else "n/a")
        lines.append(f"| {r['scenario']} | {r['tool']} | {r['technique']} | {r['attacker_events']:,} | "
                     f"{yn(r['detected'])} | {yn(r['detected_by_rules']) if r['attack'] else '-'} | {ml} | "
                     f"{yn(r.get('detected_by_sensors')) if r['attack'] else '-'} | {fired} |")
    lines += ["", "Suricata (ET Open + local rules) alerts per scenario are in `summary.json`. Raw tool output: "
              "`var/redcheck/logs/`. Rerun the scoring after a rule change without re-attacking: "
              "`pandemonium-blue redcheck score`.", ""]
    (out / "README.md").write_text("\n".join(lines), encoding="utf-8")
    return summary


def run(names: list[str] | None = None, *, attack: bool = True, keep_up: bool = False, log=_log) -> dict[str, Any]:
    chosen = [s for s in SCENARIOS if not names or s.name in names]
    if attack:
        up(log)
        try:
            for s in chosen:
                capture(s, log)
        finally:
            if not keep_up:
                down()
    rows = []
    for s in chosen:
        if not (VAR / "pcaps" / f"{s.name}.pcap").is_file():
            log(f"{s.name}: no pcap, skipped")
            continue
        log(f"{s.name}: replaying through Suricata and Zeek, normalizing, detecting")
        res = process(s, log)
        row = score(s, res)
        rows.append(row)
        verdict = "n/a" if row["detected"] is None else ("DETECTED" if row["detected"] else "MISSED")
        log(f"  {verdict}  rules: {row['rule_detections']}  ml: {row['ml_flagged_attacker_flows']}/"
            f"{row['ml_attacker_flows']}  false-positive alerts: {row['false_positive_rule_alerts']}")
    if names:
        # keep earlier rows for the scenarios not rerun
        old = OUT / "summary.json"
        if old.is_file():
            prev = {r["scenario"]: r for r in json.loads(old.read_text(encoding="utf-8"))["rows"]}
            prev.update({r["scenario"]: r for r in rows})
            rows = [prev[s.name] for s in SCENARIOS if s.name in prev]
    return write_report(rows)
