#!/usr/bin/env bash
# Start GRC with sign-in and a local model. Safe to run again: accounts, tokens, records and models are kept.
#   bash grc/setup-demo.sh                        demo inventory (six assets)
#   GRC_INVENTORY=team bash grc/setup-demo.sh     proposed team inventory, in its own volume
#   GRC_AI=0 bash grc/setup-demo.sh               without a model, for a computer with little memory
#   bash grc/setup-demo.sh --check-platform       check GRC inside the root Compose file, starts nothing (Platform-check.md)
#   bash grc/setup-demo.sh --platform             start that isolated copy on port 8877; --stop-platform stops it
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
if (( EUID == 0 )); then
  echo "Run as your regular user. The script uses sudo for Docker if needed." >&2
  exit 1
fi
inventory="${GRC_INVENTORY:-demo}"
project="${GRC_PROJECT:-grc}"
port="${GRC_HOST_PORT:-8765}"
files=(-f grc/docker-compose.yml -f grc/compose.rbac.yml)
wanted=(grc)
llm=ollama
private="$HOME/.grc-demo"
owned="WEB-01,DB-01"
settings=()
case "${1:-}" in
  "") ;;
  --platform|--check-platform|--stop-platform)
    [[ "$inventory" == demo ]] || { echo "The platform check uses the demo inventory only." >&2; exit 2; }
    llm=grc-ollama
    port=8877
    project=pandemonium-grc-test
    files=(-f docker-compose.yml)
    settings=(PANDEMONIUM_GRC_FILE=compose.platform.yml PANDEMONIUM_NETWORK_NAME=pandemonium-grc-test)
    GRC_AI=1
    ;;
  *) echo "Usage: bash grc/setup-demo.sh [--check-platform|--platform|--stop-platform]" >&2; exit 2 ;;
esac
case "$inventory" in
  demo) ;;
  team) files+=(-f grc/compose.team.yml); private="$HOME/.grc-team"; owned="WEB-01,APP-01" ;;
  *) echo "GRC_INVENTORY must be demo or team" >&2; exit 1 ;;
esac
if [[ "${GRC_AI:-1}" != 0 ]]; then
  [[ "$llm" == grc-ollama ]] || files+=(-f grc/compose.ai.yml)
  wanted+=("$llm")
fi
if [[ "$llm" == grc-ollama ]]; then private="$HOME/.grc-platform"
elif [[ "$project" != grc ]]; then private="$private-$project"; fi
# "env" carries the settings through sudo. The user's .env files are not changed.
settings+=(GRC_HOST_PORT="$port")
for name in GRC_LLM_MODEL GRC_OLLAMA_IMAGE; do
  if [[ -n "${!name:-}" ]]; then settings+=("$name=${!name}"); fi
done
root=()
if ! docker info >/dev/null 2>&1; then root=(sudo); fi
dc() { "${root[@]}" env "${settings[@]}" docker compose -p "$project" "${files[@]}" "$@"; }
if [[ "${1:-}" == --stop-platform ]]; then
  dc stop grc-ollama grc
  exit 0
fi
if [[ "$llm" == grc-ollama ]]; then
  dc --profile blue --profile soc --profile integration config --format json | python3 -c '
import json, sys
cfg=json.load(sys.stdin)
services=cfg["services"]
g=services["grc"]
checks={
    "account file": g.get("command")==["--users","/data/users.json","--services","/data/services.json"],
    "evidence sign-in": g["environment"]["GRC_INGEST_AUTH"]=="required",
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
dc config --quiet
dc build grc
init=(run --rm --no-deps -T --entrypoint sh grc -ec)

# Create one account file the first time only. Raw tokens go to a private file, never to the console.
create() {   # create <file in /data> <private token file> <command that prints the tokens>
  local tmp
  if [[ -e "$2" ]]; then
    dc "${init[@]}" "test -s /data/$1" || {
      echo "$2 exists but /data/$1 could not be verified. Check the Docker context and volume." >&2
      exit 1
    }
    return
  fi
  tmp=$(mktemp "$private/first-login.XXXXXXXX")
  dc "${init[@]}" "if [ -e /data/$1 ]; then test -s /data/$1; exit; fi; umask 077; exec $3" > "$tmp" || {
    if [[ -s "$tmp" ]]; then echo "Check private output at $tmp" >&2; else rm -f "$tmp"; fi
    exit 1
  }
  if [[ -s "$tmp" ]]; then
    ln "$tmp" "$2"
    echo "New tokens saved in $2" >&2
  else
    echo "Existing /data/$1 preserved. Use the original tokens." >&2
  fi
  rm -f "$tmp"
}
create users.json "$private/tokens.txt" "python grc/tools/make_users.py /data/users.json \
  compliance-01:compliance_officer owner-01:risk_owner:$owned \
  ciso-01:ciso admin-01:administrator auditor-01:auditor viewer-01:viewer"
create services.json "$private/service-tokens.txt" "python grc/tools/make_services.py /data/services.json"

dc up -d --wait --wait-timeout 120 "${wanted[@]}"
if [[ "${GRC_AI:-1}" != 0 ]]; then
  for _ in {1..30}; do
    if dc exec -T "$llm" ollama list >/dev/null 2>&1; then break; fi
    sleep 2
  done
  model=$(dc exec -T grc printenv GRC_LLM_MODEL)
  dc exec -T "$llm" ollama show "$model" >/dev/null 2>&1 || dc exec -T "$llm" ollama pull "$model"
fi
dc exec -T -e EXPECT_AI="${GRC_AI:-1}" -e EXPECT_INVENTORY="$inventory" grc python - <<'PY'
import json, os, urllib.request
def get(path):
    with urllib.request.urlopen("http://127.0.0.1:8765/api/v1/" + path, timeout=30) as r:
        return json.load(r)
health = get("health")
if health["auth_mode"] != "enforced" or health["ingest_auth"] != "required":
    raise SystemExit("Sign-in is not enforced. Check compose.rbac.yml.")
if health["asset_inventory"]["name"] != os.environ["EXPECT_INVENTORY"]:
    raise SystemExit(f"Unexpected asset inventory: {health['asset_inventory']}")
print("Sign-in enforced. Service token required for evidence. Assets:", health["asset_inventory"]["assets"])
if os.environ["EXPECT_AI"] != "0":
    ai = get("ai/status?probe=1")
    if not ai.get("probe", {}).get("model_installed"):
        raise SystemExit("The local model is not available.")
    print("Model available:", ai["active_model"])
PY
echo "Dashboard on the Docker host: http://127.0.0.1:$port/"
