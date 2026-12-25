#!/usr/bin/env bash
# Start / stop Blue on the EVE host. Always run compose through this script so eve.env applies.
# Usage: blue-up.sh [first-run|up|down|ollama-on|ollama-off|status]
# first-run creates one lead analyst. Set BLUE_LEAD to choose the name (default lead1).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BLUE="$(cd "$HERE/.." && pwd)"
set -a; . "$HERE/eve.env"; set +a
DC=(docker compose -f "$BLUE/docker-compose.yml" -f "$HERE/docker-compose.eve.yml")
cd "$BLUE"

prepare() {
  # .env and Wazuh certs are git-ignored, so they never arrive with git archive.
  [ -f .env ] || cp .env.example .env
  local c=configs/wazuh/certs
  for f in root-ca.pem root-ca-manager.pem wazuh.indexer.pem wazuh.manager.pem; do
    if [ ! -f "$c/$f" ]; then "${DC[@]}" --profile certs run --rm wazuh-certs; break; fi
  done
}

case "${1:-up}" in
  first-run)  prepare
              "${DC[@]}" --profile soc up -d --build
              "${DC[@]}" --profile soc run --rm blue-console soar analyst add "${BLUE_LEAD:-lead1}" --role lead --generate
              "${DC[@]}" --profile soc start ollama
              "${DC[@]}" --profile soc run --rm blue-console triage setup
              "${DC[@]}" --profile soc restart blue-watch
              "${DC[@]}" --profile soc stop ollama
              "${DC[@]}" --profile soc ps ;;
  up)         prepare
              "${DC[@]}" --profile soc up -d --build
              "${DC[@]}" --profile soc stop ollama   # start it only for triage demos: blue-up.sh ollama-on
              "${DC[@]}" --profile soc ps ;;
  down)       "${DC[@]}" --profile soc down ;;
  ollama-on)  "${DC[@]}" --profile soc start ollama ;;
  ollama-off) "${DC[@]}" --profile soc stop ollama ;;
  status)     "${DC[@]}" --profile soc ps; docker stats --no-stream ;;
  *) echo "usage: $0 [first-run|up|down|ollama-on|ollama-off|status]"; exit 2 ;;
esac
