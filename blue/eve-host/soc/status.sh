#!/usr/bin/env bash
# One look at every part, measured now. Green = answered, red = didn't. Runs on the EVE host, changes nothing.
G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; N=$'\e[0m'; bad=0
row() { if [ "$2" = 1 ]; then printf "  ${G}OK  ${N} %-22s %s\n" "$1" "$3"; else printf "  ${R}DOWN${N} %-22s %s\n" "$1" "$3"; bad=$((bad+1)); fi; }
echo "Blue in EVE and Docker, $(TZ=Africa/Cairo date '+%d %b %H:%M:%S') Cairo"
echo "EVE machines (running)"
P=$(ps -eo args | grep -E "^/opt/qemu[^ ]*qemu-system")
for m in FW-CORE CORE-SW WS-01 DC-01 CTRL-BLUE; do grep -qE -- "-name $m" <<<"$P" && row $m 1 "" || row $m 0 "machine is off"; done
echo "Wazuh agents"
A=$(timeout 15 docker exec pandemonium-blue-wazuh.manager-1 /var/ossec/bin/agent_control -l 2>/dev/null)
for m in WS-01 DC-01; do s=$(grep "Name: $m," <<<"$A" | awk -F', ' '{print $NF}'); [ "$s" = Active ] && row "$m agent" 1 Active || row "$m agent" 0 "${s:-no answer}"; done
echo "Docker containers"
for c in blue-wazuh.manager blue-wazuh.indexer blue-suricata blue-zeek app-app-01 app-app-01-api soc-grc soc-blue-console soc-blue-watch soc-ollama; do
  s=$(docker inspect "pandemonium-$c-1" --format '{{.State.Status}}{{if .State.Health}} ({{.State.Health.Status}}){{end}}' 2>/dev/null)
  case "$s" in "running"|"running (healthy)"|"running (starting)") row $c 1 "$s";; *) row $c 0 "${s:-not created}";; esac; done
echo "Answers"
c=$(curl -s -o /dev/null -m 6 -w '%{http_code}' http://127.0.0.1:8772/healthz); [ "$c" = 200 ] && row "SOAR console" 1 "http $c" || row "SOAR console" 0 "http $c"
c=$(curl -s -o /dev/null -m 6 -w '%{http_code}' http://127.0.0.1:8767/api/v1/health); [ "$c" = 200 ] && row GRC 1 "http $c" || row GRC 0 "http $c"
c=$(timeout 8 docker exec pandemonium-soc-ollama-1 ollama list 2>/dev/null | grep -c "qwen2.5:3b"); [ "$c" = 1 ] && row "AI model" 1 "qwen2.5:3b" || row "AI model" 0 "no answer"
w=$(( $(date +%s) - $(stat -c %Y /opt/pandemonium-soc/data/blue/soar/watch.json 2>/dev/null || echo 0) )); [ $w -lt 400 ] && row Watcher 1 "last poll $w s ago" || row Watcher 0 "last poll $w s ago"
f=$(stat -c %Y /opt/pandemonium/blue/var/suricata/eve.json 2>/dev/null || echo 0); w=$(( $(date +%s) - f )); [ $w -lt 600 ] && row "Suricata output" 1 "written $w s ago" || row "Suricata output" 0 "written $w s ago"
read -r mem swap <<<"$(free -m | awk 'NR==2{a=$7} NR==3{print a,$4}')"; disk=$(df -BM --output=avail / | tail -1 | tr -dc 0-9)
c=$G; { [ $mem -lt 700 ] || [ $disk -lt 3000 ]; } && c=$Y
echo "  ${c}free: memory $mem MB, swap $swap MB, disk $disk MB${N}"
[ $bad = 0 ] && echo "${G}Everything is up.${N}" || echo "${R}$bad part(s) down.${N}"
exit $((bad>0))
