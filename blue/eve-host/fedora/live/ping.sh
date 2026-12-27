#!/bin/bash
# Pings every machine and writes the table for the demo screen. Changes nothing, opens no firewall rule.
cd ~/pandemonium; W=$(mktemp -d /dev/shm/pand.XXXX); trap 'rm -rf $W' EXIT; f() { printf '%s|%-10s|%s\n' "$1" "$2" "$3"; }
timeout 20 ./lab.sh ssh 'python3 -I -' < live/eve_ping.py > $W/eve 2>/dev/null &
# WS-01's own pings come from part 5 of the demo screen; without it, WS-01 is asked directly
A=/dev/shm/pandemonium-wsping; if [ -s $A ] && [ $(( $(date +%s) - $(stat -c %Y $A) )) -lt 150 ]; then cp $A $W/ws; else timeout 20 ssh -o ConnectTimeout=8 -F vm/lab_cfg ws-01 'for a in 10.10.30.10 10.10.30.20; do t=$(ping -c1 -W2 $a | sed -n "s/.*time=\([0-9]*\).*/\1/p"); echo "$a ${t:-x}"; done; echo "10.10.20.21 self"' > $W/ws 2>/dev/null; fi &
timeout 25 ssh -o ConnectTimeout=12 -F vm/lab_cfg ctrl-team 'echo up; for a in 192.168.100.40 192.168.100.10 192.168.100.20; do t=$(ping -c1 -W2 $a 2>/dev/null | sed -n "s/.*time=\([0-9]*\).*/\1/p"); echo "$a ${t:-x}"; done' > $W/vpn 2>/dev/null & wait
while IFS='|' read -r s n a t; do w=$(sed -n "s/^$a //p" $W/ws)
  if [ "$s" = ok ]; then f ok "$n" "answers, $t ms"
  elif [ "$s" = fw ] && [ "$w" = self ]; then f fw "$n" "ping blocked on purpose"
  elif [ "$s" = fw ] && [ -n "$w" ] && [ "$w" != x ]; then f fw "$n" "answers WS-01, $w ms"
  elif [ "$s" = fw ]; then f bad "$n" "blocked, and WS-01 gets no answer"; else f bad "$n" "no answer"; fi; done < $W/eve
grep -q up $W/vpn && f ok CTRL-BLUE "signed in through CORE-SW" || f bad CTRL-BLUE "no answer"
for x in "40 VPN_.40" "10 VPN_.10" "20 VPN_.20"; do set -- $x; t=$(sed -n "s/^192.168.100.$1 //p" $W/vpn); if [ -n "$t" ] && [ "$t" != x ]; then f ok "${2/_/ }" "answers, $t ms"; else f off "${2/_/ }" "teammate, may be off"; fi; done
