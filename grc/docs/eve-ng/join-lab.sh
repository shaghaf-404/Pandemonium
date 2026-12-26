#!/usr/bin/env bash
# Connect the running GRC to the EVE-NG lab through the Docker machine's SECOND network card.
#
#   bash grc/docs/eve-ng/join-lab.sh               check only: shows the plan, changes nothing
#   bash grc/docs/eve-ng/join-lab.sh --apply       back up, give the card its lab address, publish GRC on it
#   bash grc/docs/eve-ng/join-lab.sh --rollback    restore the backup and publish GRC on this computer only
#
# Settings: GRC_LAB_IF (default ens34), GRC_LAB_IP (10.10.98.20), GRC_PROJECT (grc), GRC_HOST_PORT (8765).
# The card with the default route or with your SSH session is never changed. Only one netplan file is written.
set -euo pipefail
mode="${1:---check}"
nic="${GRC_LAB_IF:-ens34}"
ip="${GRC_LAB_IP:-10.10.98.20}"
project="${GRC_PROJECT:-grc}"
port="${GRC_HOST_PORT:-8765}"
netplan_dir="${GRC_NETPLAN_DIR:-/etc/netplan}"
target="$netplan_dir/90-grc-lab.yaml"
state="$HOME/.grc-lab"
extra="$state/compose.lab.yml"
box="$project-grc-1"
stop() { echo "STOP: $*" >&2; exit 1; }
case "$mode" in --check|--apply|--rollback) ;; *) stop "use --check, --apply or --rollback" ;; esac
[[ "$ip" =~ ^10\.[0-9]+\.[0-9]+\.[0-9]+$|^192\.168\.[0-9]+\.[0-9]+$ ]] || stop "$ip is not a private lab address"

docker_cmd=(docker)
docker info >/dev/null 2>&1 || docker_cmd=(sudo docker)
label() { "${docker_cmd[@]}" inspect "$box" --format "{{index .Config.Labels \"com.docker.compose.project.$1\"}}"; }
defaults() { ip -4 route show default; }
plan() { printf 'network:\n  version: 2\n  ethernets:\n    %s:\n      dhcp4: false\n      addresses: [%s/24]\n' "$nic" "$ip"; }
has_address() { ip -4 -o addr show dev "$nic" | grep -q " $ip/"; }

# Start GRC again from the same Compose files, with or without the lab address.
publish() {   # publish <with|without>
  local folder files args=() file
  folder=$(label working_dir)
  IFS=, read -ra files <<< "$(label config_files)"
  for file in "${files[@]}"; do [[ "$file" == "$extra" ]] || args+=(-f "$file"); done
  if [[ "$1" == with ]]; then args+=(-f "$extra"); fi
  GRC_HOST_PORT="$port" "${docker_cmd[@]}" compose -p "$project" --project-directory "$folder" "${args[@]}" \
    up -d --no-build --wait --wait-timeout 120
}

restore_network() {
  if [[ -f "$state/90-grc-lab.yaml.before" ]]; then
    sudo cp "$state/90-grc-lab.yaml.before" "$target"
  else
    sudo rm -f "$target"
  fi
  sudo netplan generate
  sudo netplan apply
}

if [[ "$mode" == --rollback ]]; then
  [[ -e "$state/applied" ]] || stop "nothing to roll back: $state/applied does not exist"
  publish without
  restore_network
  rm -f "$state/applied" "$extra"
  echo "DONE: the network file is as it was before, and GRC is published on this computer only"
  exit 0
fi

# Checks. Nothing is changed before all of them pass.
ip link show dev "$nic" >/dev/null 2>&1 || stop "network card $nic does not exist. Cards: $(ip -o link show | awk -F': ' '{print $2}' | tr '\n' ' ')"
if defaults | grep -qw "dev $nic"; then stop "$nic carries the default route. Choose the second card with GRC_LAB_IF"; fi
if [[ -n "${SSH_CONNECTION:-}" ]]; then
  session=$(awk '{print $3}' <<< "$SSH_CONNECTION")
  if ip -4 -o addr show dev "$nic" | grep -q " $session/"; then stop "your SSH session uses $nic"; fi
fi
other=$(ip -4 -o addr show | awk -v nic="$nic" -v net="${ip%.*}." '$2 != nic && index($4, net) == 1 {print $2}')
[[ -z "$other" ]] || stop "the network ${ip%.*}.0/24 is already on $other"
"${docker_cmd[@]}" inspect "$box" >/dev/null 2>&1 || stop "container $box is not there. Run grc/setup-demo.sh first"
"${docker_cmd[@]}" exec "$box" python -c 'import json, sys, urllib.request as u
health = json.load(u.urlopen("http://127.0.0.1:8765/api/v1/health"))
sys.exit(health.get("auth_mode") != "enforced" or health.get("ingest_auth") != "required")' \
  || stop "GRC does not require sign-in for people and services, so it is not published on the lab"

echo "Card $nic now: $(ip -4 -o addr show dev "$nic" | awk '{print $4}' | tr '\n' ' ')"
echo "Default route, not changed: $(defaults)"
mentioned=$(sudo grep -lw "$nic" "$netplan_dir"/*.yaml 2>/dev/null | grep -vxF "$target" || true)
[[ -z "$mentioned" ]] || echo "Note: $nic is also in $mentioned. That file stays; the new file overrides it for this card"
echo "Plan: write $target"
plan | sed 's/^/    /'
echo "Plan: publish GRC on http://$ip:$port as well as on this computer"
if [[ "$mode" == --check ]]; then
  echo "CHECK ONLY: nothing was changed. Run again with --apply"
  exit 0
fi

umask 077
mkdir -p "$state"
if [[ ! -e "$state/applied" ]]; then       # keep the first backup when --apply is repeated
  rm -f "$state/90-grc-lab.yaml.before"
  if sudo test -f "$target"; then sudo cat "$target" > "$state/90-grc-lab.yaml.before"; fi
  { ip -4 addr; ip -4 route; } > "$state/network-before.txt"
  touch "$state/applied"
fi
before=$(defaults)
if ! has_address || [[ "$(sudo cat "$target" 2>/dev/null)" != "$(plan)" ]]; then
  plan | sudo tee "$target" >/dev/null
  sudo chmod 600 "$target"
  sudo netplan generate || { restore_network; stop "netplan refused the file; it was restored"; }
  sudo netplan apply
  for _ in {1..10}; do if has_address; then break; fi; sleep 1; done
  if ! has_address || [[ "$(defaults)" != "$before" ]]; then
    restore_network
    stop "$nic did not get $ip or the default route changed; the network file was restored"
  fi
fi
printf 'services:\n  grc:\n    ports:\n      - "%s:%s:8765"\n' "$ip" "$port" > "$extra"
publish with
curl -fsS "http://$ip:$port/api/v1/health" >/dev/null || stop "GRC does not answer on $ip:$port. Undo with --rollback"
echo "DONE: GRC answers on http://$ip:$port. Undo with --rollback"
