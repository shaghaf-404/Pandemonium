"""SIM-EXT: ordinary visitors on the simulated internet.

Opens the pages in SIM_URLS now and then, so Blue sees benign traffic next to
Red's. It sends plain GET requests only.
"""
import os
import random
import time
import urllib.request

URLS = [u.strip() for u in os.environ.get("SIM_URLS", "").split(",") if u.strip()]
INTERVAL = max(1.0, float(os.environ.get("SIM_INTERVAL_SEC", "20")))
AGENT = "Mozilla/5.0 (X11; Linux x86_64) SIM-EXT"


def main() -> None:
    if not URLS:
        raise SystemExit("SIM_URLS is empty")
    while True:
        url = random.choice(URLS)
        try:
            request = urllib.request.Request(url, headers={"User-Agent": AGENT})
            with urllib.request.urlopen(request, timeout=5) as reply:
                print(url, reply.status)
        except OSError as exc:
            print(url, "failed:", exc)
        time.sleep(random.uniform(0.5, 1.5) * INTERVAL)


if __name__ == "__main__":
    main()
