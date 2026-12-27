# Runs once on EVE, prints one line per part: state|name|detail. Reads only. "ok" only when it was measured just now.
import json, re, subprocess, time, os, sqlite3, datetime as dt
from concurrent.futures import ThreadPoolExecutor
C = dt.timezone(dt.timedelta(hours=2)); now = time.time(); Z = "/opt/pandemonium/blue/var/zeek/"; S = "/opt/pandemonium/blue/var/suricata/eve.json"
def sh(c, t=12):
    try: return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=t).stdout
    except Exception: return ""
def ago(s):
    s = max(0, s); return f"{s:.0f} s ago" if s < 100 else f"{s/60:.0f} min ago"
def tail(p, n=400000):
    try:
        with open(p, "rb") as f: f.seek(max(0, os.path.getsize(p) - n)); return f.read().decode("utf8", "replace").splitlines()[1:]
    except OSError: return []
def iso(s): return dt.datetime.fromisoformat(s[:19] + "+00:00").timestamp()
CON = r'''
import os,urllib.request as u
g=os.environ.get("PANDEMONIUM_GRC_URL","").rstrip("/"); h=os.environ.get("OLLAMA_HOST",""); h=(h if "://" in h else "http://"+h).rstrip("/")
for n,a in (("grc",g+"/api/v1/health"),("ai",h+"/api/tags")):
    try: r=u.urlopen(a,timeout=6); b=r.read().decode(); print(n, 1 if r.status==200 and (n=="grc" or "qwen" in b) else 0)
    except Exception: print(n,0)
print("mode", next((l.split(":")[1].strip() for l in open("/app/configs/soar/soar.yaml") if l.startswith("default_mode")),"?"))
'''
J = {"ps": lambda: sh("ps -eo args | grep -E '^/opt/qemu[^ ]*qemu-system'"),
     "ag": lambda: sh("docker exec pandemonium-blue-wazuh.manager-1 /var/ossec/bin/agent_control -l"),
     "dk": lambda: sh("docker ps --format '{{.Names}} {{.Status}}'"),
     "con": lambda: subprocess.run(["docker","exec","-i","pandemonium-soc-blue-console-1","python","-"], input=CON, capture_output=True, text=True, timeout=15).stdout,
     "watch": lambda: sh("docker logs --since 11m pandemonium-soc-blue-watch-1 2>&1"),
     "udp": lambda: sh("nsenter -t $(docker inspect -f '{{.State.Pid}}' pandemonium-blue-wazuh.manager-1) -n ss -lun"),
     "vpn": lambda: sh("ls /sys/class/net/pnet3/brif"),
     "mem": lambda: sh("free -m; df -BM --output=avail / | tail -1")}
def run(k):
    try: return J[k]()
    except Exception: return ""
with ThreadPoolExecutor(8) as ex: R = dict(zip(J, ex.map(run, J)))
out = lambda ok, n, d="": print(f"{'ok' if ok else 'bad'}|{n}|{d}")
print("#MACHINES")
for m, d in (("FW-CORE","firewall"),("CORE-SW","switch"),("WS-01","employee computer"),("DC-01","Windows server"),("CTRL-BLUE","door to the team VPN")): out(f"-name {m}" in R["ps"], m, d if f"-name {m}" in R["ps"] else "is off")
need = "blue-wazuh.manager blue-wazuh.indexer blue-suricata blue-zeek app-app-01 app-app-01-api soc-grc soc-blue-console soc-blue-watch soc-ollama".split()
down = [n for n in need if not re.search(rf"^pandemonium-{re.escape(n)}-1 Up(?!.*unhealthy)", R["dk"], re.M)]
out(not down, "Containers", f"{10-len(down)} of 10 running" + (", down: " + ", ".join(down) if down else ""))
con = dict(l.split(None, 1) for l in R["con"].splitlines() if " " in l)
print("mode|" + con.get("mode", "?").strip() + "|")
print("#CONNECTIONS")
for m in ("WS-01", "DC-01"): out(re.search(rf"Name: {m},.*Active", R["ag"]), f"{m} to Wazuh", "agent is active" if re.search(rf"Name: {m},.*Active", R["ag"]) else "agent does not answer")
listen = ":514 " in R["udp"]
for n, h, lim in (("FW-CORE", "10.10.40.1", 300), ("CORE-SW", "10.10.99.4", 1500)):      # CORE-SW sends a sign of life every 20 minutes
    l = sh(f"grep -a '\"id.orig_h\":\"{h}\"' {Z}syslog.log | tail -n1"); t = iso(json.loads(l)["ts"]) if l.strip() else 0
    out(listen and now - t < lim, f"{n} to Wazuh", f"last log {ago(now-t)}" if t else "no log seen")
age = now - os.path.getmtime(S) if os.path.exists(S) else 9e9; out(age < 120, "Suricata", f"last record {ago(age)}")
c = os.path.getmtime(Z + "conn.log") if os.path.exists(Z + "conn.log") else 0; out(now - c < 180, "Zeek", f"last connection {ago(now-c)}")
w = re.findall(r"^(\S+Z)\s+(\d+) new events", R["watch"], re.M); last = now - iso(w[-1][0]) if w else 9e9; n = sum(int(x[1]) for x in w)
out(last < 60 and n, "Wazuh to SOAR", f"{n} events in 10 min" if w else "SOAR's watcher is silent")
try: g = sqlite3.connect("file:/opt/pandemonium-soc/data/blue/soar/soar.db?mode=ro", uri=True, timeout=3).execute("select ts from audit where event='grc_delivered' order by seq desc limit 1").fetchone()
except Exception: g = None
gt = dt.datetime.fromtimestamp(iso(g[0]), C) if g else None
out(con.get("grc", "0").strip() == "1", "SOAR to GRC", ("answers" + (f", last case {gt:%H:%M}" if gt and now - gt.timestamp() < 80000 else "")) if con.get("grc", "0").strip() == "1" else "does not answer")
out(con.get("ai", "0").strip() == "1", "SOAR to AI", "AI model answers" if con.get("ai", "0").strip() == "1" else "AI does not answer")
out(re.search(r"^zt", R["vpn"], re.M), "Team VPN", "connected" if re.search(r"^zt", R["vpn"], re.M) else "not connected")
m = R["mem"].split("\n"); print(f"free|{m[1].split()[6] if len(m)>2 else '?'}|{m[-2].strip().rstrip('M') if len(m)>2 else '?'}")
