#!/usr/bin/env bash
# All of Blue's Docker parts on the EVE host, from the repo's compose files. Usage: soc.sh start [run-id] | stop | status
# start: Wazuh, Suricata, Zeek, APP-01, GRC, SOAR console and watcher. What already runs is left alone.
# stop:  only the parts added on 26 Dec 2026 (console, watcher, GRC, Zeek). Data stays.
# Dry-run only: no firewall key is stored here.
set -euo pipefail
cd /opt/pandemonium-soc
[ -n "${2:-}" ] && echo "$2" > run-id
export PANDEMONIUM_GRC_URL=http://grc:8765 PANDEMONIUM_RUN_ID="$(cat run-id 2>/dev/null || echo run-1905)"
DC=(docker compose -p pandemonium-soc --env-file /opt/pandemonium/blue/.env -f src/blue/docker-compose.yml -f src/grc/docker-compose.yml -f docker-compose.eve-soc.yml --profile soc)
siem() { (cd /opt/pandemonium/blue; . eve/env.sh; docker compose -p pandemonium-blue -f docker-compose.yml -f eve-host/docker-compose.eve.yml -f eve/docker-compose.eve.yml "$@"); }
S=(grc ollama blue-init blue-console blue-watch)
case "${1:-status}" in
  start)  ip -4 addr show pnet9 | grep -q 10.10.40.10 || { echo "STOP: 10.10.40.10 is missing on pnet9. Use 0-COLD-START.cmd."; exit 1; }
          # Wazuh gives up on a log file that is missing when it starts
          for f in notice weird; do [ -e /opt/pandemonium/blue/var/zeek/$f.log ] || : > /opt/pandemonium/blue/var/zeek/$f.log; done
          siem up -d --no-deps --no-recreate wazuh.indexer wazuh.manager suricata zeek
          # After an EVE restart the manager can come back without its network
          docker inspect pandemonium-blue-wazuh.manager-1 --format '{{json .NetworkSettings.Networks}}' | grep -q '"IPAddress":"[0-9]' || { docker network disconnect -f pandemonium-blue_default pandemonium-blue-wazuh.manager-1 2>/dev/null || true; docker network connect --alias wazuh.manager pandemonium-blue_default pandemonium-blue-wazuh.manager-1; docker restart pandemonium-blue-wazuh.manager-1; }
          docker compose -f /root/pandemonium-import/app01/compose.yml up -d --no-recreate
          "${DC[@]}" up -d --no-build "${S[@]}"; "${DC[@]}" ps ;;
  stop)   "${DC[@]}" stop blue-watch blue-console ollama grc; siem stop zeek ;;
  status) exec ./status.sh ;;
  config) "${DC[@]}" config "${S[@]}" ;;
  *) echo "usage: $0 start [run-id] | stop | status"; exit 2 ;;
esac
