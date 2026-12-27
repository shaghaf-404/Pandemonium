#!/bin/bash
# 30 minutes after "Real block ON": switch it off. If WS-01 is still blocked, remind Kareem and try again every minute.
cd ~/pandemonium
for i in $(seq 240); do ./rehearsal.sh off >/dev/null 2>&1 && [ "$(./rehearsal.sh state)" = dry-run ] && { notify-send -u critical "Pandemonium" "30 minutes are over. The real block is OFF."; exit 0; }
 notify-send -u critical "Pandemonium" "30 minutes are over, but WS-01 is still blocked. Roll it back in the SOC console."; live/say "Automatic OFF waits: roll back WS-01 in the SOC console first"; sleep 60; done
