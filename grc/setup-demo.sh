#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
if (( EUID == 0 )); then
  echo "Run as your regular user. The script uses sudo for Docker if needed." >&2
  exit 1
fi
engine=(docker)
if ! docker info >/dev/null 2>&1; then engine=(sudo docker); fi
llm=ollama
port=8765
private="$HOME/.grc-demo"
case "${1:-}" in
  "") ;;
  --platform|--check-platform|--stop-platform)
    llm=grc-ollama
    port=8877
    private="$HOME/.grc-platform"
    ;;
  *) echo "Usage: bash grc/setup-demo.sh [--check-platform|--platform|--stop-platform]" >&2; exit 2 ;;
esac
dc() {
  if [[ $llm == ollama ]]; then
    "${engine[@]}" compose -p grc -f grc/docker-compose.yml \
      -f grc/compose.rbac.yml -f grc/compose.ai.yml "$@"
  else
    # Pass interpolation variables through sudo without changing the user's .env.
    local prefix=()
    if [[ ${engine[0]} == sudo ]]; then prefix=(sudo); fi
    "${prefix[@]}" env PANDEMONIUM_GRC_FILE=compose.platform.yml \
      PANDEMONIUM_NETWORK_NAME=pandemonium-grc-test GRC_HOST_PORT="$port" \
      docker compose -p pandemonium-grc-test -f docker-compose.yml "$@"
  fi
}
if [[ ${1:-} == --stop-platform ]]; then
  dc stop grc-ollama grc
  exit 0
fi
if [[ $llm == grc-ollama ]]; then
  dc --profile blue --profile soc --profile integration config --format json | python3 -c '
import json, sys
cfg=json.load(sys.stdin)
services=cfg["services"]
g=services["grc"]
checks={
    "account file": g.get("command")==["--users","/data/users.json"],
    "local AI": g["environment"]["GRC_LLM_BASE_URL"]=="http://127.0.0.1:11434/v1",
    "loopback": len(g["ports"])==1 and g["ports"][0]["host_ip"]=="127.0.0.1" and str(g["ports"][0]["published"])=="8877",
    "separate AI services": "ollama" in services and services["grc-ollama"].get("network_mode")=="service:grc",
    "isolated network": cfg["networks"]["default"]["name"]=="pandemonium-grc-test",
    "separate storage": all(cfg["volumes"][v]["name"]=="pandemonium-grc-test_"+v for v in ("grc-data","grc-models")),
}
for key, ok in checks.items():
    print(key, "OK" if ok else "FAILED")
if not all(checks.values()):
    sys.exit("Platform validation failed. No services started.")
'
  if [[ $1 == --check-platform ]]; then exit 0; fi
fi
mkdir -p "$private"
chmod 700 "$private"
tokens="$private/tokens.txt"
dc config --quiet
dc build grc
# Leave an existing account store alone. Never print tokens to the console.
tmp=$(mktemp "$private/first-login.XXXXXXXX")
trap 'if [[ ! -s "$tmp" ]]; then rm -f "$tmp"; else echo "Check private output at $tmp" >&2; fi' EXIT
init=(run --rm --no-deps -T --entrypoint sh grc -ec)
if [[ -e "$tokens" ]]; then
  dc "${init[@]}" 'test -s /data/users.json' || {
    echo "Saved tokens exist but the users volume could not be verified. Check the Docker context and volume." >&2
    exit 1
  }
else
  dc "${init[@]}" '
    if [ -e /data/users.json ]; then test -s /data/users.json; exit; fi
    exec python grc/tools/make_users.py /data/users.json \
      compliance-01:compliance_officer owner-01:risk_owner:WEB-01,DB-01 \
      ciso-01:ciso admin-01:administrator auditor-01:auditor viewer-01:viewer
  ' > "$tmp"
  if [[ -s "$tmp" ]]; then
    ln "$tmp" "$tokens"
    rm "$tmp"
  else
    echo "Existing users preserved. Use the original credentials." >&2
  fi
fi
dc up -d --wait --wait-timeout 120 grc "$llm"
for i in {1..30}; do
  if dc exec -T "$llm" ollama list >/dev/null 2>&1; then break; fi
  sleep 2
done
model=$(dc exec -T grc printenv GRC_LLM_MODEL)
dc exec -T "$llm" ollama show "$model" >/dev/null 2>&1 || dc exec -T "$llm" ollama pull "$model"
dc exec -T grc python - <<'PY'
import json, urllib.request
def get(path):
    with urllib.request.urlopen("http://127.0.0.1:8765/api/v1/" + path, timeout=30) as r:
        return json.load(r)
health = get("health")
ai = get("ai/status?probe=1")
if health.get("auth_mode") != "enforced" or not ai.get("probe", {}).get("model_installed"):
    raise SystemExit("Check authentication and local model availability.")
print("RBAC enforced. Model available:", ai["active_model"])
PY
echo "Dashboard on the Docker host: http://127.0.0.1:$port/"
