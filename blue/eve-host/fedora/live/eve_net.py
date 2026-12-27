# Runs on EVE. FW-CORE's and CORE-SW's own logs plus Zeek's web requests, in plain words. Reads only.
import json, os, queue, re, threading, time, datetime as dt
C = dt.timezone(dt.timedelta(hours=2)); Z = "/opt/pandemonium/blue/var/zeek/"; q = queue.Queue()
G, R, Y, B, D, N = "\033[1;32m", "\033[1;97;41m", "\033[1;33m", "\033[1;34m", "\033[2m", "\033[0m"
H = {"10.10.20.21":"WS-01","10.10.30.20":"APP-01","10.10.30.10":"DC-01","10.10.30.50":"test web server","10.10.40.10":"Wazuh","10.10.20.1":"FW-CORE","10.10.30.1":"FW-CORE","10.10.40.1":"FW-CORE","10.10.99.3":"FW-CORE","10.10.99.4":"CORE-SW"}
P = {"80":"web","443":"web (https)","8090":"API","22":"SSH","139":"file sharing","445":"file sharing","3389":"Remote Desktop","8080":"web","53":"DNS","88":"Kerberos","389":"directory","1514":"log agent"}
nm = lambda a: H.get(a, a); pt = lambda p: f"port {p}" + (f", {P[p]}" if p in P else "")
def follow(name, fn, back):
    p = Z + name; pos = None; ino = None
    while True:
        try:
            s = os.stat(p)
            if pos is None: pos = max(0, s.st_size - back); ino = s.st_ino
            elif s.st_ino != ino or s.st_size < pos: pos = 0; ino = s.st_ino
            if s.st_size > pos:
                with open(p, "rb") as f: f.seek(pos); b = f.read()
                k = b.rfind(b"\n") + 1; pos += k
                for l in b[:k].decode("utf8", "replace").splitlines():
                    try: fn(json.loads(l))
                    except Exception: pass
        except OSError: pass
        time.sleep(1)
def T(e): return dt.datetime.fromisoformat(e["ts"][:19] + "+00:00").timestamp()
def sysl(e):
    h, m = e["id.orig_h"], e.get("message", "").strip()
    if h == "10.10.99.4":
        m = m.split(": ", 1)[-1]; q.put((T(e), "CORE-SW", D, "sign of life" if "MARK" in m else m[:70])); return
    if "filterlog" not in m:
        if "changed configuration" in m: q.put((T(e), "FW-CORE", Y, "configuration changed"))
        return
    a = m.split("]: ", 1)[-1].split(",")
    if len(a) < 20 or a[7] != "in" or a[8] != "4": return
    s, d, port = a[18], a[19], a[21] if len(a) > 21 and a[16] in ("tcp", "udp") else ""
    if d.endswith(".255") or a[16] == "icmp" and (s == "10.10.40.10" or s == "10.10.20.21" and d in ("10.10.30.10", "10.10.30.20")): return                    # broadcasts and our own ping table
    if a[6] == "block" and port and int(port) > 32767 and s == "10.10.40.10": return            # late packets of an old agent connection
    if a[6] == "block": q.put((T(e), "FW-CORE", R, f"BLOCKED   {nm(s)} to {nm(d)}" + (f", {pt(port)}" if port else ""))); return
    if s == "10.10.40.10" or port in ("514", "1514"): return                                  # our own management and log traffic
    q.put((T(e), "FW-CORE", G, f"allowed   {nm(s)} to {nm(d)}" + (f", {pt(port)}" if port else "")))
def http(e):
    if e.get("user_agent") == "pandemonium-check" or e["id.orig_h"] == "10.10.40.10": return
    u = e.get("uri", "")
    if u == "/" and e["id.resp_h"] == "10.10.30.20": return
    bad = re.search(r"(?i)union\s+select|<script|' ?or ?'|\.git|\.\./", u)
    q.put((T(e), "Zeek", Y if bad else B, f"web request {nm(e['id.orig_h'])} to {nm(e['id.resp_h'])}: {u[:58]}"))
print(f"{D} Real logs of FW-CORE, CORE-SW and Zeek. Our own test, pings and management are left out or summed up.{N}", flush=True)
threading.Thread(target=follow, args=("syslog.log", sysl, 120000), daemon=True).start(); threading.Thread(target=follow, args=("http.log", http, 60000), daemon=True).start()
seen = {}; start = time.time(); buf = []
def show(t, w, c, x):
    test = x == "allowed   WS-01 to APP-01, port 80, web"; k = (w, x); n, l = seen.get(k, (0, 0))
    if t - l < (60 if test else 3): seen[k] = (n + 1, l); return
    seen[k] = (0, t); print(f" {dt.datetime.fromtimestamp(t, C):%H:%M:%S}  {w:<8} {c}{x}{N}" + (f"{D}  ({n+1} times){N}" if n and test else ""), flush=True)
while time.time() - start < 2.5:
    try: buf.append(q.get(timeout=.5))
    except queue.Empty: pass
for i in sorted(buf, key=lambda i: i[0])[-300:]: show(*i)
while True: show(*q.get())
