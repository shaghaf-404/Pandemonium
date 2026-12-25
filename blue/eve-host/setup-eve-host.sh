#!/usr/bin/env bash
# One-time setup of the EVE-NG host so Blue's docker compose stack runs next to the lab.
# Run as root on the EVE-NG VM:  bash /opt/pandemonium/blue/eve-host/setup-eve-host.sh /opt/pandemonium
set -euo pipefail
REPO="${1:-/opt/pandemonium}"
HERE="$(cd "$(dirname "$0")" && pwd)"
set -a; . "$HERE/eve.env"; set +a

echo "== Host check"
free -h; df -h / /opt 2>/dev/null | sort -u
grep -Ec '(vmx|svm)' /proc/cpuinfo >/dev/null && echo "VT-x visible: yes" || echo "VT-x visible: NO (enable 'Virtualize Intel VT-x/EPT' and boot Windows without Hyper-V)"
[ -e /dev/kvm ] && echo "/dev/kvm: present" || echo "/dev/kvm: MISSING"

echo "== Docker Engine"
if ! command -v docker >/dev/null; then
  apt-get update
  apt-get install -y docker.io
fi
if ! docker compose version >/dev/null 2>&1; then
  apt-get install -y docker-compose-v2 || apt-get install -y docker-compose-plugin
fi
systemctl enable --now docker
docker version --format 'Docker {{.Server.Version}}'; docker compose version

echo "== Kernel settings for Wazuh indexer"
echo 'vm.max_map_count=262144' > /etc/sysctl.d/99-blue-wazuh.conf
sysctl -p /etc/sysctl.d/99-blue-wazuh.conf

echo "== Lab bridge $BLUE_LAB_BRIDGE = $BLUE_LAB_IP (EVE Cloud9 node)"
if ! ip link show "$BLUE_LAB_BRIDGE" >/dev/null 2>&1; then
  echo "Bridge $BLUE_LAB_BRIDGE missing. Check /etc/network/interfaces (EVE defines pnet0..pnet9)." >&2; exit 1
fi
cat > /etc/systemd/system/blue-lab-ip.service <<UNIT
[Unit]
Description=Blue SOC address on EVE bridge $BLUE_LAB_BRIDGE
Wants=network-online.target
After=network-online.target
# Docker cannot publish on the lab address until it exists.
Before=docker.service
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'ip link set $BLUE_LAB_BRIDGE up; ip addr replace $BLUE_LAB_IP dev $BLUE_LAB_BRIDGE'
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now blue-lab-ip.service
ip -br addr show "$BLUE_LAB_BRIDGE"

echo "== Repo at $REPO"
[ -f "$REPO/blue/docker-compose.yml" ] || { echo "Copy the repo to $REPO first (see README)." >&2; exit 1; }
echo "Done. Next: bash $REPO/blue/eve-host/blue-up.sh"
