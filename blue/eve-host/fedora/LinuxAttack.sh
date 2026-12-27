#!/bin/bash
# The harmless Linux chain: nine recorded tests on WS-01 itself, with made-up files. It removes everything again.
cd ~/pandemonium; G=$'\e[1;32m'; R=$'\e[1;31m'; B=$'\e[1m'; N=$'\e[0m'; end() { echo; read -rp "Press Enter to close this window."; exit $1; }
Q() { timeout 12 ./lab.sh ssh "sqlite3 -cmd '.timeout 3000' 'file:/opt/pandemonium-soc/data/blue/soar/soar.db?mode=ro' \"$1\"" 2>/dev/null; }
echo "${B}HARMLESS LINUX CHAIN on WS-01 (10.10.20.21), made-up files only${N}"; echo; systemctl --user is-active -q pandemonium-eve || { echo "${R}ERROR: the lab is off.${N} Next step: press the Start icon."; end 1; }
[ "$(./rehearsal.sh blocked)" = yes ] && { echo "${R}ERROR: WS-01 is blocked, so it can't attack.${N} Next step: roll it back in the SOC console."; end 1; }
echo "SOAR mode: $(./rehearsal.sh state)"; n=$(Q "select max(seq) from audit"); live/say "Harmless Linux chain on WS-01"; a=$(date +%s)
./lab.sh webtest >/dev/null 2>&1
ssh -o ConnectTimeout=8 -F vm/lab_cfg ws-01 'bash -s' < vm/linux_chain.sh 2>&1 | tee /dev/shm/pand-linux | while IFS=$'\t' read -r t id s0 e0 w; do [ "$t" = TEST ] && { echo "  $(date +%T)  ${w% (exit*}"; live/say "WS-01: ${w% (exit*}"; }; done
grep -q '^LEFT 0 ' /dev/shm/pand-linux || { echo "${R}ERROR: the chain stopped or left something behind.${N} Next step: press the icon once more; it cleans up first and last."; grep -E '^(STOP|LEFT)' /dev/shm/pand-linux; end 1; }
echo "  Everything it made is removed again."
echo "Sent at $(date +%T). Waiting for SOAR..."
for i in $(seq 40); do c=$(Q "select a.event||' '||a.case_id from audit a join cases c on c.case_id=a.case_id where a.seq>${n:-999999} and a.event in ('case_opened','evidence_added') and c.facts like '%\\\"asset_id\\\":\\\"WS-01\\\"%' order by a.seq limit 1"); [ -n "$c" ] && break; sleep 1; done
[ -n "$c" ] || { echo "${R}ERROR: no case after $(( $(date +%s)-a )) seconds.${N} Next step: check that Suricata and Watcher are green on the live wall, wait a minute, then try again."; end 1; }
id=${c#* }; case "$c" in case_opened*) echo "${G}OK: new case $id, $(( $(date +%s)-a )) seconds after the start.${N}" ;; *) echo "${G}OK: detected.${N} SOAR added it to the open case $id, because that one is less than 8 minutes old." ;; esac
echo "Next: SOC console, Approval queue, open $id."; live/say "Case $id   OK"; xdg-open http://127.0.0.1:8772/case/$id >/dev/null 2>&1; end 0
