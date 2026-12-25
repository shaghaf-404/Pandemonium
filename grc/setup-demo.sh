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
dc() {
  "${engine[@]}" compose -p grc -f grc/docker-compose.yml \
    -f grc/compose.rbac.yml -f grc/compose.ai.yml "$@"
}
private="$HOME/.grc-demo"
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
dc up -d --wait --wait-timeout 120 grc ollama
for i in {1..30}; do
  if dc exec -T ollama ollama list >/dev/null 2>&1; then break; fi
  sleep 2
done
model=$(dc exec -T grc printenv GRC_LLM_MODEL)
dc exec -T ollama ollama show "$model" >/dev/null 2>&1 || dc exec -T ollama ollama pull "$model"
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
echo "Dashboard on the Docker host: http://127.0.0.1:8765/"
