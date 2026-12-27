# Runs once on EVE. Pings from the monitoring network; where that fails, WS-01's own answer or FW-CORE's block log decides. Reads only, opens nothing.
import json, os, re, subprocess, time
from concurrent.futures import ThreadPoolExecutor
def ping(a):
    r = subprocess.run(["ping", "-c1", "-W2", a], capture_output=True, text=True).stdout; m = re.search(r"= [\d.]+/([\d.]+)/", r); return float(m[1]) if m else None
T = [("FW-CORE", "10.10.99.1"), ("CORE-SW", "10.10.99.4"), ("Wazuh", "10.10.40.10"), ("WS-01", "10.10.20.21"), ("DC-01", "10.10.30.10"), ("APP-01", "10.10.30.20")]
t0 = time.time()
with ThreadPoolExecutor(6) as ex: R = list(ex.map(lambda t: ping(t[1]), T))
time.sleep(1.5); f = "/opt/pandemonium/blue/var/zeek/syslog.log"; blocked = set()
with open(f, "rb") as h: h.seek(max(0, os.path.getsize(f) - 200000)); L = h.read().decode("utf8", "replace").splitlines()[1:]
import datetime as dt
for l in L:
    try: e = json.loads(l)
    except ValueError: continue
    if dt.datetime.fromisoformat(e["ts"][:19] + "+00:00").timestamp() < t0 - 2 or "filterlog" not in e.get("message", ""): continue
    a = e["message"].split("]: ", 1)[-1].split(",")
    if len(a) > 19 and a[6] == "block" and a[16] == "icmp" and a[18] == "10.10.40.10": blocked.add(a[19])      # only a block logged for this very ping counts
for (n, a), r in zip(T, R): print(f"{'ok' if r is not None else 'fw' if a in blocked else 'bad'}|{n}|{a}|{'' if r is None else f'{r:.0f}' if r >= 1 else '<1'}")
