# Runs on EVE. DC-01's own Windows events from Wazuh, in plain words. Only the display hides routine events; Wazuh keeps and checks all. Reads only.
import json, os, signal, subprocess, threading, time, tty, datetime as dt
C = dt.timezone(dt.timedelta(hours=2)); DIM, CY, YE, RE, N = "\033[2m", "\033[1;36m", "\033[1;33m", "\033[1;91m", "\033[0m"
SEC = {"4624": "signed in", "4625": "SIGN-IN FAILED", "4634": "signed out", "4647": "signed out", "4648": "sign-in with another account's name",
       "4672": "signed in with admin rights", "4688": "program started", "4720": "ACCOUNT CREATED", "4722": "account enabled", "4723": "password change tried",
       "4724": "password reset", "4725": "account disabled", "4726": "ACCOUNT DELETED", "4728": "ADDED TO A GROUP", "4732": "ADDED TO A GROUP", "4756": "ADDED TO A GROUP",
       "4740": "ACCOUNT LOCKED OUT", "4768": "Kerberos sign-in ticket", "4769": "Kerberos service ticket", "4771": "KERBEROS SIGN-IN FAILED", "4776": "password check (NTLM)", "1102": "SECURITY LOG CLEARED"}
SYS = {"1": "program started", "3": "network connection", "8": "code put into another program", "10": "program opened another", "11": "file created", "13": "registry changed", "22": "DNS lookup"}
KIND = {"2": "at the screen", "3": "over the network", "4": "scheduled task", "5": "service", "7": "unlock", "10": "Remote Desktop", "11": "at the screen, saved password"}
RED = {"4625", "4720", "4726", "4728", "4732", "4740", "4756", "4771", "1102"}
def base(p): return (p or "").replace("\\\\", "\\").rsplit("\\", 1)[-1]
def show(l):
    if '"DC-01"' not in l: return
    e = json.loads(l)
    if e.get("agent", {}).get("name") != "DC-01": return
    w = e.get("data", {}).get("win")
    if not w: return
    s, d = w.get("system", {}), w.get("eventdata", {}); i = s.get("eventID", "?"); ch = s.get("channel", "")
    src = "Sysmon" if "Sysmon" in ch else ch.split("/")[0].replace("Microsoft-Windows-", "")[:10]
    user = (d.get("targetUserName") or "").split("@")[0] or d.get("subjectUserName") or base(d.get("user")) or "-"
    if i == "4688": user = d.get("subjectUserName") or user
    what = (SEC if src == "Security" else SYS if src == "Sysmon" else {}).get(i) or e["rule"]["description"][:60]
    more = ""
    if i in ("4624", "4625"): more = KIND.get(d.get("logonType"), "") + (f' from {d["ipAddress"]}' if d.get("ipAddress", "-") not in ("-", "::1", "127.0.0.1") else "")
    elif i == "4688": more = base(d.get("newProcessName"))
    elif i in ("4768", "4769"): more = d.get("serviceName", "")
    elif src == "Sysmon": more = {"1": base(d.get("image")), "11": f'{base(d.get("targetFilename"))} by {base(d.get("image"))}', "13": f'{base(d.get("targetObject"))} by {base(d.get("image"))}', "3": f'{base(d.get("image"))} to {d.get("destinationIp","")}:{d.get("destinationPort","")}'}.get(i, base(d.get("image")))
    try:
        t = dt.datetime.fromisoformat(s["systemTime"][:19] + "+00:00"); late = dt.datetime.fromisoformat(e["timestamp"][:19] + "+00:00").timestamp() - t.timestamp()
    except Exception: t, late = dt.datetime.fromisoformat(e["timestamp"][:19] + "+00:00"), 0
    prog = base(d.get("newProcessName") or d.get("image")); par = base(d.get("parentProcessName") or d.get("parentImage"))
    person = not user.endswith("$") and "$@" not in user and user.upper() not in ("SYSTEM", "-", "", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON") and not user.startswith(("DWM-", "UMFD-"))
    dull = prog.lower() in ("conhost.exe", "taskhostw.exe", "mpcmdrun.exe", "cleanmgr.exe", "auditpol.exe", "microsoftedgeupdate.exe", "dismhost.exe", "configure-smremoting.exe", "servermanager.exe", "rundll32.exe", "backgroundtaskhost.exe", "runtimebroker.exe", "searchapp.exe", "smartscreen.exe", "pcaui.exe", "sihost.exe", "servermanagerlauncher.exe", "ctfmon.exe", "explorer.exe", "userinit.exe", "slui.exe", "wlrmdr.exe", "securityhealthsystray.exe", "vboxtray.exe", "dwm.exe", "fontdrvhost.exe", "svchost.exe", "dllhost.exe", "startmenuexperiencehost.exe", "textinputhost.exe", "shellexperiencehost.exe", "consent.exe")   # what Windows itself starts around a sign-in or (src == "Sysmon" and i in ("11", "13", "10") )
    level = int(e["rule"].get("level", 0)); routine = not (i in RED or level >= 12 or (person and not dull))
    rows.append((t, late, c_of(i, person, level), i in ("4624", "4625", "4634", "4647"), what, user, more, routine, level))
    del rows[:-600]; put(rows[-1])
def c_of(i, person, level): return RE if i in RED or level >= 12 else YE if person else DIM
rows, lastseen, ALL, hid = [], {}, False, 0
BIG = {"signed in": "\033[1;30;42m", "signed out": "\033[1;30;47m", "SIGN-IN FAILED": "\033[1;97;41m"}
def put(r):
    global hid
    t, late, c, sign, what, user, more, routine, level = r
    if routine and not ALL:
        hid += 1; return
    files = what in ("file created", "registry changed"); k = (what, user, "" if files else more); ts = t.timestamp()
    if abs(ts - lastseen.get(k, 0)) < (60 if files else 5) and not (ALL and files): return                     # Windows writes most events twice (Security and Sysmon)
    lastseen[k] = ts
    if what == "signed in with admin rights" and ts - lastseen.get(("signed in", user), 0) < 5 and not ALL: return      # follows every administrator sign-in
    if what == "signed in": lastseen[("signed in", user)] = ts
    if sign and not routine: c = BIG.get(what, c)
    print(f" {t.astimezone(C):%H:%M:%S}  {c}{what.upper() if sign else what:<27.27}{N} {user[:18]:<18} {more[:max(8, os.get_terminal_size().columns - 66)]}" + (f" {DIM}+{late:.0f}s{N}" if 0 <= late < 600 and ALL else ""), flush=True)
def title():
    x = "all events shown, F6 hides the routine" if ALL else f"{hid} routine events hidden (Defender, updates, services), F6 shows all"
    print(f"\0337\033[1;1H\033[2K{CY} {'TIME':<9} {'WHAT HAPPENED':<27} {'WHO':<18} PROGRAM OR DETAILS{N}\033[2;1H\033[2K {DIM}{x}{N}\0338", end="", flush=True)
def redraw(*_):
    global hid
    h = os.get_terminal_size().lines; hid = 0; lastseen.clear()
    print(f"\033[r\033[2J\033[3;{h}r\033[{h};1H", end=""); title()
    for r in list(rows): put(r)
    title()
def keys():
    global ALL
    try: tty.setcbreak(0)
    except Exception: return
    while True:
        k = os.read(0, 1)
        if not k: return
        if k == b"a":
            with lock: ALL = not ALL; redraw()
def size(*_): resized.set()
cmd = ["docker", "exec", "pandemonium-blue-wazuh.manager-1", "tail", "-n9000", "-F", "/var/ossec/logs/alerts/alerts.json"]
if __name__ == "__main__":
    lock, resized = threading.RLock(), threading.Event(); signal.signal(signal.SIGWINCH, size); redraw(); threading.Thread(target=keys, daemon=True).start()
    def watch():
        while True:
            resized.wait(); time.sleep(.3); resized.clear()
            with lock: redraw()
    threading.Thread(target=watch, daemon=True).start()
    def count():
        while True:
            time.sleep(3)
            with lock: title()
    threading.Thread(target=count, daemon=True).start()
    while True:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, text=True, errors="replace")
        for l in p.stdout:
            try:
                with lock: show(l)
            except Exception: pass
        time.sleep(5)
