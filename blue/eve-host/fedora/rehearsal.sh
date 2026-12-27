#!/bin/bash
# Practice or demo run with a REAL block of WS-01 (10.10.20.21) on FW-CORE. "on" only after Kareem's own yes, for that one run.
#   check       what is ready (changes nothing)      window   connection test WS-01 to APP-01
#   on RUN-ID   switch the real block on             attack   the harmless attack from WS-01
#   grc RUN-ID  has GRC got the case?                off      switch it off again (always after the run)
cd ~/pandemonium; S=live/say; D=/opt/pandemonium-soc; e() { timeout 60 ./lab.sh ssh "$@"; }
fw() { { echo "OFF=$1; export OFF"; cat vm/soaruser.sh; } | timeout 40 ssh -F vm/lab_cfg fw-mgmt /bin/sh -s | grep -E 'soar-api|alias'; }
blocked() { echo 'pfctl -t PANDEMO_ISOLATE -T show | wc -l' | timeout 20 ssh -F vm/lab_cfg fw-mgmt sh -s | tr -d ' \r'; }
r() { [ "$2" = 1 ] && { echo "OK    $1"; $S "$1   OK"; } || { echo "FAIL  $1"; $S "$1   FAIL"; BAD=1; }; }
case "$1" in
check) BAD=0; $S "Rehearsal check (changes nothing)"
  r "FW-CORE's block list is empty" $([ "$(blocked)" = 0 ] && echo 1)
  r "FW-CORE's API answers" $(e 'nc -z -w3 10.10.99.3 443 2>/dev/null && echo 1')
  r "SOAR's key is in EVE" $(e "f=\$(ls -t $D/live/range.env /root/soar-key-used/range.env.* 2>/dev/null | head -1); [ -n \"\$f\" ] && [ \$(grep -cE '^OPNSENSE_(KEY|SECRET)=.' \$f) = 2 ] && echo 1")
  r "No open proposal for WS-01" $(e "[ \$(sqlite3 'file:$D/data/blue/soar/soar.db?mode=ro' \"select count(*) from actions where state='proposed' and expires_at > strftime('%Y-%m-%dT%H:%M:%fZ','now')\") = 0 ] && echo 1")
  r "No WS-01 case is still collecting alerts (if this fails: wait 8 minutes)" $(e "python3 - <<'P'
import json,time,sqlite3
d=json.load(open('$D/data/blue/soar/watch.json'))['open'].get('WS-01|10.10.20.21'); busy=False
if d and time.time()-d['last']<480:
    c=sqlite3.connect('file:$D/data/blue/soar/soar.db?mode=ro',uri=True).execute('select status from cases where case_id=?',(d['case_id'],)).fetchone(); busy=bool(c) and c[0] in ('open','dry_run')
print('' if busy else 1)
P")
  r "WS-01 reaches APP-01" $(timeout 15 ssh -F vm/lab_cfg ws-01 '[ "$(curl -s -o /dev/null -m 4 -w "%{http_code}" http://10.10.30.20/)" != 000 ] && echo 1')
  exit $BAD ;;
window) exec ptyxis --new-window -T "WS-01 to APP-01" -- bash ~/pandemonium/live/5-connection.sh ;;
on) [[ "$2" =~ ^run-19[0-9][0-9]$ ]] || { echo "usage: $0 on run-1906"; exit 2; }
  "$0" check </dev/null || { echo "Not switched on: something above is not ready."; exit 1; }
  read -rp "Kareem said yes to a REAL block for this one run? Type yes: " a; [ "$a" = yes ] || { echo "Not switched on."; exit 1; }
  e "[ -e $D/live/range.env ] || cp -p \$(ls -t /root/soar-key-used/range.env.* | head -1) $D/live/range.env"   # only after the yes above
  e "cd $D && cp -p run-id run-id.before-\$(date +%H%M%S) && echo $2 > run-id && echo $2 >> used-runs"; fw 0 && e "$D/live/live.sh on" || { echo "Failed, switching off"; "$0" off; exit 1; }
  $S "REAL BLOCK IS ON for $2, only for WS-01's address and only after Kareem approves" ;;
state) e "docker exec pandemonium-soc-blue-console-1 grep -m1 -oE '^default_mode: *[a-z-]+' /app/configs/soar/soar.yaml" | sed 's/.*: *//' ;;
blocked) [ "$(blocked)" = 0 ] && echo no || echo yes ;;
next-id) u=$(e "for n in \$(seq 1907 1999); do sqlite3 'file:$D/data/blue/soar/soar.db?mode=ro' \"select count(*) from cases where incident like '%run-\$n%'\" | grep -qx 0 && { grep -qx run-\$n $D/used-runs 2>/dev/null || { echo \$n; break; }; }; done")
  for n in $(seq ${u:-0} 1999); do [ $n -gt 1900 ] && [ -z "$("$0" grc run-$n)" ] && { echo run-$n; break; }; done ;;
attack) ./lab.sh webtest >/dev/null; timeout 25 ssh -F vm/lab_cfg ws-01 'bash -s' < vm/detect_test_standin.sh | tail -1 | tee >($S -) ;;
grc) curl -s -m 5 "http://127.0.0.1:8767/api/v1/incidents?asset_id=WS-01&exercise_run_id=$2" | grep -oE '"(incident_id|containment_action)": *"[^"]*"' | sort -u ;;
off) n=$(blocked); [ "$n" = 0 ] || { echo "WS-01 is still blocked. First roll it back in the SOC console, then run: $0 off"; exit 1; }
  e "$D/live/live.sh off"; fw 1; e "mkdir -p -m 700 /root/soar-key-used && mv $D/live/range.env /root/soar-key-used/range.env.\$(date +%d%H%M) 2>/dev/null"; $S "Real block is OFF, SOAR is in dry-run again" ;;
*) sed -n 2,5p "$0" ;;
esac
