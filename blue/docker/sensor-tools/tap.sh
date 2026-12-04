#!/bin/bash
# Creates the replay tap inside this container's network namespace, which
# Suricata, Zeek and tcpreplay share (network_mode: service:sensor-tap).
#
#   tcpreplay -> rply0 ===veth=== rply1 <- Suricata and Zeek sniff here
#
# A veth pair delivers every frame, whatever its MAC addresses, so replayed
# traffic reaches the sensors in both directions. A Docker bridge would learn
# the pcap's MACs and drop half the conversation.
set -euo pipefail

TAP_OUT="${TAP_OUT:-rply0}"
TAP_IN="${TAP_IN:-rply1}"
# Jumbo MTU so dataset pcaps with large frames (offload artefacts) replay whole.
TAP_MTU="${TAP_MTU:-9000}"

if ! ip link show "$TAP_OUT" >/dev/null 2>&1; then
    ip link add "$TAP_OUT" type veth peer name "$TAP_IN"
fi
for dev in "$TAP_OUT" "$TAP_IN"; do
    ip link set "$dev" mtu "$TAP_MTU"
    ip link set "$dev" promisc on
    ip link set "$dev" up
    # No IPv6 chatter on the tap: sensors should only see replayed traffic.
    sysctl -qw "net.ipv6.conf.${dev}.disable_ipv6=1" 2>/dev/null || true
done
# Offloads would merge or split replayed segments before the sensors see them.
if command -v ethtool >/dev/null 2>&1; then
    ethtool -K "$TAP_IN" gro off gso off tso off 2>/dev/null || true
fi

echo "replay tap ready: write to ${TAP_OUT}, sensors read ${TAP_IN}"
exec sleep infinity
