#!/bin/bash
# Part 1 of the demo screen: measured again every 10 seconds. Green only if it was checked just now.
cd ~/pandemonium; G=$'\e[1;32m'; R=$'\e[1;31m'; Y=$'\e[1;33m'; W=$'\e[1;97m'; D=$'\e[2m'; N=$'\e[0m'
dot() { local c=$G; [ "$1" = off ] && c=$D; printf ' %s●%s %-17s %s\n' "$c" "$N" "$2" "$3"; }
row() { [ "$1" = ok ] && printf ' %s●%s %-17s %s\n' "$G" "$N" "$2" "$3" || printf ' %s✖ %-17s %s%s\n' "$R" "$2" "$3" "$N"; }
printf '\n  Checking every part...\n'; P=/dev/shm/pandemonium-ping; rm -f $P; round=0
while true; do
  if [ $((round % 12)) = 0 ]; then { bash live/ping.sh > $P.new 2>/dev/null && mv $P.new $P; } & fi; round=$((round+1))      # every 2 minutes, beside the rest
  o=$(timeout 30 ./lab.sh ssh 'python3 -I -' < live/eve_status.py 2>/dev/null)
  { if [ -z "$o" ]; then row bad "EVE" "does not answer"; else
    while IFS='|' read -r s n d; do case "$s" in
      '#'*) echo " $W${s#?}$N" ;;
      mode) if [ "$n" = dry-run ]; then printf ' %s●%s %-17s %s\n' "$G" "$N" "SOAR mode" "dry-run, blocks nothing"; elif [ "$n" = live ]; then printf ' %s▲ %-17s %s%s\n' "$Y" "SOAR mode" "LIVE, needs approval" "$N"; else row bad "SOAR mode" "unknown"; fi; [ "$(tput lines)" -ge 39 ] && echo ;;
      free) EM=$n; ED=$d ;; *) row "$s" "$n" "$d" ;; esac; done <<<"$o"; fi
    [ "$(tput lines)" -ge 39 ] && echo; echo " ${W}PING$N ${D}(a grey dot is not a fault)$N"; [ -s $P ] && while IFS='|' read -r s m d; do case $s in bad) row bad "${m%% *}" "$d";; *) dot $s "$(sed 's/ *$//' <<<"$m")" "$d";; esac; done < $P || echo "   first ping round is running"
    [ "$(tput lines)" -ge 39 ] && echo; echo " ${W}PAGES ON THIS LAPTOP$N"
    for u in "SOC_console http://127.0.0.1:8772/healthz" "GRC http://127.0.0.1:8767/api/v1/health" "EVE_network_map https://127.0.0.1:8443/"; do set -- $u; c=$(curl -sk -o /dev/null -m 6 -w '%{http_code}' $2); [ "$c" = 200 ] && row ok "${1//_/ }" "opens" || row bad "${1//_/ }" "does not open"; done
    echo " ${D}Free: laptop $(free -m | awk 'NR==2{print $7}') MB, EVE ${EM:-?} MB$N"; printf '%s' " ${D}EVE disk ${ED:-?} MB. Checked at $(date +%T)$N"
  } > /dev/shm/pandemonium-status; clear; cat /dev/shm/pandemonium-status; sleep 8; done
