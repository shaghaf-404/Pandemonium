# Runs on EVE. Follows Suricata alerts, Wazuh alerts (level 7 and up) and SOAR's watcher and audit trail. Reads only.
import json, subprocess, threading, time, queue, sqlite3, datetime as dt
q = queue.Queue(); C = dt.timezone(dt.timedelta(hours=2))
def out(kind, t, txt): q.put((kind, t, txt))
def follow(cmd, fn):
    while True:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        for l in p.stdout:
            try: fn(l)
            except Exception: pass
        time.sleep(5)
H = {"10.10.20.21":"WS-01","10.10.30.20":"APP-01","10.10.30.10":"DC-01","10.10.30.50":"test web server","10.10.40.10":"Wazuh","10.10.99.1":"FW-CORE","10.10.20.1":"FW-CORE","10.10.99.4":"CORE-SW"}
OWN = {("10.10.20.21","10.10.30.10"),("10.10.20.21","10.10.30.20")}
def sur(l):
    e = json.loads(l)
    if e.get("event_type") == "alert" and "curl User-Agent" not in e["alert"]["signature"] and not ("ICMP" in e["alert"]["signature"] and (e["src_ip"] == "10.10.40.10" or (e["src_ip"], e["dest_ip"]) in OWN)): out("SURICATA", e["timestamp"], f'{H.get(e["src_ip"], e["src_ip"])} to {H.get(e["dest_ip"], e["dest_ip"])}: {e["alert"]["signature"]}')
def waz(l):
    e = json.loads(l); r = e["rule"]
    if r["level"] >= 7 and "suricata" not in r.get("groups", []): out("WAZUH", e["timestamp"], f'{e["agent"]["name"]}  level {r["level"]}  {r["description"][:110]}')
def wat(l):
    l = l.strip()
    if l.startswith("case "): out("SOAR", None, l[:190])
SAY = {"case_opened": "new case", "proposed": "isolation proposed, waiting for a person", "autonomy_declined": None, "quorum_reached": None, "applying": None, "applied": "block applied on FW-CORE", "verified": "block confirmed on FW-CORE", "approved": "APPROVED",
       "rollback_approved": "ROLLBACK ordered", "rolling_back": None, "rolled_back": "block removed", "grc_delivered": "case stored in GRC", "triage_requested": "AI asked", "triage_attached": "AI answer", "expired": "proposal expired", "rendered": "dry-run: block only simulated"}
def audit():
    n = None
    while True:
        try:
            c = sqlite3.connect("file:/opt/pandemonium-soc/data/blue/soar/soar.db?mode=ro", uri=True)
            if n is None: n = (c.execute("select max(rowid) from audit").fetchone()[0] or 0) - 14
            for r in c.execute("select rowid,* from audit where rowid>? order by rowid", (n,)):
                n = r[0]; a, ev = r[3], r[4]; d = r[7] if len(r) > 7 else ""
                x = SAY.get(ev, ev.replace("_", " "))
                if ev in ("login", "logout", "evidence_added") or x is None: continue
                v = ""
                if ev == "triage_attached":
                    try: v = ": " + json.loads(next(y for y in r if isinstance(y, str) and '"verdict"' in y))["verdict"]
                    except Exception: pass
                out("SOAR", r[2], f"{x}{v}  {r[5] or ''}" + (f"  by {a}" if ":" not in a else ""))
            c.close()
        except Exception: pass
        time.sleep(3)
for a in ((["tail","-n0","-F","/opt/pandemonium/blue/var/suricata/eve.json"],sur),(["docker","exec","pandemonium-blue-wazuh.manager-1","tail","-n0","-F","/var/ossec/logs/alerts/alerts.json"],waz),(["docker","logs","-f","--tail","0","pandemonium-soc-blue-watch-1"],wat)):
    threading.Thread(target=follow, args=a, daemon=True).start()
threading.Thread(target=audit, daemon=True).start()
col = {"SURICATA":"\033[1;33m","WAZUH":"\033[1;35m","SOAR":"\033[1;36m"}; last = {}
print("\033[2m Newest at the bottom. First SOAR's last steps, then everything new. Our own pings and web test are left out.\033[0m", flush=True)
while True:
    k, t, x = q.get(); now = time.time()
    if now - last.get((k, x), 0) < 10: continue
    last[(k, x)] = now
    if len(last) > 500: last = {a: b for a, b in last.items() if now - b < 10}
    w = dt.datetime.fromisoformat(t[:19] + "+00:00").astimezone(C) if t and t[10] == "T" and ("Z" in t or "+0000" in t) else dt.datetime.now(C)
    print(f" {w:%H:%M:%S}  {col[k]}{k:<8}\033[0m {x[:100]}", flush=True)
