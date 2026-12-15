#!/bin/sh
# The lab firewall. PANDEMO_EDGE stands in for the FortiGate edge policy and
# PANDEMO_CORE for the OPNsense core rules; SOAR only ever inserts and
# deletes its own tagged rules in those two chains. Both sit above the
# ESTABLISHED accept, so a block also cuts sessions already open.
set -eu
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
ipt() { iptables -w "$@"; }
ipt -N PANDEMO_EDGE 2>/dev/null || ipt -F PANDEMO_EDGE
ipt -N PANDEMO_CORE 2>/dev/null || ipt -F PANDEMO_CORE
ipt -F FORWARD
ipt -P FORWARD ACCEPT
ipt -A FORWARD -j PANDEMO_EDGE
ipt -A FORWARD -j PANDEMO_CORE
ipt -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# quarantine VLAN: only the SOC and the quarantined host talk to each other
ipt -A FORWARD -s 172.30.93.0/24 -d 172.30.95.0/24 -j ACCEPT
ipt -A FORWARD -s 172.30.95.0/24 -d 172.30.93.0/24 -j ACCEPT
ipt -A FORWARD -s 172.30.93.0/24 -j DROP
ipt -A FORWARD -d 172.30.93.0/24 -j DROP
ipt -A FORWARD -j ACCEPT
echo "fw ready"
exec sleep infinity
