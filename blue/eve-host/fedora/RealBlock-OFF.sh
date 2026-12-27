#!/bin/bash
# Back to dry-run: SOAR can't block, its FW-CORE account is disabled, its key is put away.
cd ~/pandemonium; G=$'\e[1;32m'; R=$'\e[1;31m'; B=$'\e[1m'; N=$'\e[0m'; end() { echo; [ -t 0 ] && read -rp "Press Enter to close this window."; exit $1; }
echo "${B}REAL BLOCK OFF${N}"; echo; systemctl --user is-active -q pandemonium-eve || { echo "${R}ERROR: the lab is off.${N} Next step: press Start. The lab always starts in dry-run."; end 1; }
[ "$(./rehearsal.sh blocked)" = yes ] && { echo "${R}ERROR: WS-01 is still blocked.${N} Next step: SOC console, open the case, type a reason, click Roll back. Then press this icon again."; end 1; }
echo "Switching off (about 40 seconds)..."; ./rehearsal.sh off >/dev/null 2>&1; s=$(./rehearsal.sh state)
[ "$s" = dry-run ] && { systemctl --user stop pandemonium-auto-off.timer 2>/dev/null; echo "${G}OK: the real block is OFF. SOAR is in dry-run, WS-01 is not blocked.${N}"; end 0; }
echo "${R}ERROR: SOAR says: ${s:-no answer}.${N} Next step: wait a minute and press this icon again."; end 1
