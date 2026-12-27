#!/usr/bin/env bash
# live.sh on | off - lets SOAR really use isolate_host_core, or takes that away. Only after Kareem's own yes, for one run.
# Before "on": live/range.env with OPNSENSE_KEY and OPNSENSE_SECRET (owner 1000, mode 600), and soar-api switched on in FW-CORE.
# After the run: "off", soar-api switched off in FW-CORE, range.env moved away.
set -euo pipefail
cd /opt/pandemonium-soc
export PANDEMONIUM_GRC_URL=http://grc:8765 PANDEMONIUM_RUN_ID="$(cat run-id 2>/dev/null || echo run-1905)"
B=(docker compose -p pandemonium-soc --env-file /opt/pandemonium/blue/.env -f src/blue/docker-compose.yml -f src/grc/docker-compose.yml -f docker-compose.eve-soc.yml)
case "${1:-}" in
  on)  grep -q '^OPNSENSE_KEY=.' live/range.env && grep -q '^OPNSENSE_SECRET=.' live/range.env || { echo "STOP: live/range.env is missing"; exit 1; }
       "${B[@]}" -f live/docker-compose.live.yml --profile soc up -d --no-build --no-deps fw-relay blue-console blue-watch ;;
  off) "${B[@]}" -f live/docker-compose.live.yml --profile soc stop fw-relay 2>/dev/null || true
       "${B[@]}" --profile soc up -d --no-build --no-deps --force-recreate blue-console blue-watch
       docker exec pandemonium-soc-blue-console-1 grep -E '^default_mode|live_playbooks: \[\]' /app/configs/soar/soar.yaml ;;
  *)   echo "usage: live.sh on | off"; exit 2 ;;
esac
