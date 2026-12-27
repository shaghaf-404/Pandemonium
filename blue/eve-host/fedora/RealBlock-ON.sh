#!/bin/bash
# Lets SOAR really block, for one run. Needs Kareem's typed yes. Switches itself off after 30 minutes.
cd ~/pandemonium; G=$'\e[1;32m'; R=$'\e[1;31m'; B=$'\e[1m'; N=$'\e[0m'; end() { echo; read -rp "Press Enter to close this window."; exit $1; }
echo "${B}REAL BLOCK ON${N}"; echo; systemctl --user is-active -q pandemonium-eve || { echo "${R}ERROR: the lab is off.${N} Next step: press the Start icon and wait until it says everything is on."; end 1; }
[ "$(./rehearsal.sh state)" = live ] && { echo "${G}OK: it is already on.${N}"; end 0; }
echo "Checking first (about 15 seconds)..."; ./rehearsal.sh check || { echo; echo "${R}ERROR: not switched on.${N} Next step: look at the FAIL line above. If WS-01 has an open proposal, reject it in the Approval queue. If a case is still collecting alerts, wait 8 minutes. Then press this icon again."; end 1; }
id=$(./rehearsal.sh next-id); [ -n "$id" ] || { echo "${R}ERROR: no free run number found.${N} Next step: check that the GRC page opens, then try again."; end 1; }
cat <<T

Run number: $id
What this allows: SOAR may use ONE playbook, isolate_host_core, on the lab networks.
Nothing is blocked until you click Approve in the SOC console.
Only approve if the address is 10.10.20.21 (WS-01).
You have to sign in to the SOC console again afterwards. It switches off by itself after 30 minutes.

T
read -rp "Kareem, switch the real block on for this one run? Type yes: " a
[ "$a" = yes ] || { echo "Nothing was switched on."; end 0; }
echo "Switching on (about 30 seconds)..."; echo yes | ./rehearsal.sh on $id > /dev/shm/pand-on 2>&1; grep -E 'FAIL|Not switched|Failed' /dev/shm/pand-on
[ "$(./rehearsal.sh state)" = live ] || { echo "${R}ERROR: the real block is not on.${N} Next step: press the Block OFF icon, then try once more."; end 1; }
systemctl --user stop pandemonium-auto-off.timer 2>/dev/null; systemd-run --user -q --collect --on-active=30min --unit=pandemonium-auto-off bash ~/pandemonium/vm/auto-off.sh
pgrep -f 'live/(wall|5-connection).sh' >/dev/null || setsid ./rehearsal.sh window >/dev/null 2>&1 </dev/null &
xdg-open http://127.0.0.1:8772/queue >/dev/null 2>&1
echo; echo "${G}OK: the real block is ON for $id until $(date -d '+30 min' +%H:%M).${N} Next: sign in to the SOC console, then press the Web attack icon."; end 0
