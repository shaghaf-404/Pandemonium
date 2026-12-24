"""Benchmark GET /api/v1/assets/profile (SRS M01-02: < 500 ms).

Starts its own GRC server on a temporary database unless --url is given, sends
warm-up requests, then measures N sequential requests (a new HTTP connection
each, like a simple client) for the full list and for one asset.

    python grc/tools/benchmark.py --requests 1000 --out grc/docs/benchmark_results.json
"""

import argparse
import json
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

GRC = Path(__file__).resolve().parent.parent


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def measure(url, count):
    samples, errors = [], 0
    for _ in range(count):
        started = time.perf_counter()
        try:
            with urllib.request.urlopen(url, timeout=10) as response:
                response.read()
                errors += response.status != 200
        except OSError:
            errors += 1
        samples.append((time.perf_counter() - started) * 1000)
    samples.sort()
    return {
        "samples": count,
        "errors": errors,
        "error_rate_percent": round(100 * errors / count, 2),
        "average_ms": round(statistics.fmean(samples), 3),
        "median_ms": round(statistics.median(samples), 3),
        "p95_ms": round(samples[min(count - 1, int(round(0.95 * (count - 1))))], 3),
        "p99_ms": round(samples[min(count - 1, int(round(0.99 * (count - 1))))], 3),
        "max_ms": round(samples[-1], 3),
        "min_ms": round(samples[0], 3),
        "under_500ms_percent": round(100 * sum(1 for s in samples if s < 500) / count, 2),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="Base URL of a running GRC (default: start one)")
    parser.add_argument("--requests", type=int, default=1000)
    parser.add_argument("--warmup", type=int, default=50)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    process = None
    base = args.url
    if not base:
        folder = tempfile.mkdtemp()
        port = free_port()
        process = subprocess.Popen([sys.executable, str(GRC / "server.py"), "--db", f"{folder}/bench.sqlite3",
                                    "--port", str(port), "--no-seed"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        base = f"http://127.0.0.1:{port}"
        for _ in range(100):
            try:
                urllib.request.urlopen(base + "/api/v1/health").read()
                break
            except OSError:
                time.sleep(0.1)
    try:
        targets = {"all_profiles": base + "/api/v1/assets/profile",
                   "one_profile": base + "/api/v1/assets/profile?asset_id=WEB-01"}
        for url in targets.values():
            measure(url, args.warmup)
        results = {name: measure(url, args.requests) for name, url in targets.items()}
        assets = len(json.loads(urllib.request.urlopen(targets["all_profiles"]).read()))
    finally:
        if process:
            process.terminate()
            process.wait(timeout=10)
    report = {
        "requirement": "SRS M01-02: GET /api/v1/assets/profile in < 500 ms",
        "measured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "environment": {"python": platform.python_version(), "platform": platform.platform(),
                        "processor": platform.processor() or platform.machine(), "assets_in_register": assets,
                        "client": "sequential urllib, new TCP connection per request, loopback",
                        "warmup_requests": args.warmup},
        "results": results,
        "passes": all(r["max_ms"] < 500 for r in results.values()),
    }
    text = json.dumps(report, indent=2)
    print(text)
    if args.out:
        args.out.write_text(text + "\n")


if __name__ == "__main__":
    main()
