# Writes one file to stdout in order, fetched in 16 MB pieces over 6 connections. Never more than 6 pieces in memory.
import sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
url, size, P = sys.argv[1], int(sys.argv[2]), 16 << 20
def get(a):
    b = min(a + P, size) - 1
    for t in range(8):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"Range": f"bytes={a}-{b}"}), timeout=40) as r:
                d = r.read()
            if r.status == 206 and len(d) == b - a + 1: return d
        except Exception as e: print("again", a, e, file=sys.stderr)
        time.sleep(2 + t)
    raise SystemExit("gave up at " + str(a))
t0 = time.time()
with ThreadPoolExecutor(6) as ex:
    starts = list(range(0, size, P)); q = [ex.submit(get, a) for a in starts[:6]]; n = 6; done = 0
    while q:
        d = q.pop(0).result(); sys.stdout.buffer.write(d); done += len(d)
        if n < len(starts): q.append(ex.submit(get, starts[n])); n += 1
        print(f"{done/1e6:.0f} of {size/1e6:.0f} MB, {done/1e6/(time.time()-t0):.1f} MB/s", file=sys.stderr, flush=True)
