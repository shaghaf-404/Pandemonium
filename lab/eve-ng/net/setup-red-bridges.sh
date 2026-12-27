#!/usr/bin/env bash
# Red host (Host B): create the two isolated libvirt networks that carry the
# simulated-internet (br-pdm-inet) and DMZ (br-pdm-dmz) segments to the EVE-NG
# VM. No IP / DHCP / NAT, so the lab never reaches the internet through them.
# Run as root:  sudo ./setup-red-bridges.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
for net in pdm-internet pdm-dmz; do
  if virsh net-info "$net" >/dev/null 2>&1; then
    echo "= network $net already defined"
  else
    virsh net-define "$here/$net.xml" && echo "= defined $net"
  fi
  virsh net-autostart "$net" >/dev/null
  virsh net-start "$net" 2>/dev/null && echo "= started $net" || echo "= $net already running"
done
echo; echo "bridges:"; ip -br link show br-pdm-inet; ip -br link show br-pdm-dmz
cat <<'NEXT'

NEXT STEP (manual) — attach both to the EVE VM. Find its domain name with
  virsh list --all
then (replace <EVE_VM>):
  virsh attach-interface <EVE_VM> --type network --source pdm-internet --model virtio --mac 52:54:00:70:64:05 --live --config
  virsh attach-interface <EVE_VM> --type network --source pdm-dmz      --model virtio --mac 52:54:00:70:64:06 --live --config
Inside EVE, map the :05 card to pnet5 and the :06 card to pnet6 BY MAC
(see red-host-setup.md, Part 2).
NEXT
