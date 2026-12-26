ip addr show pnet9 | grep -q 10.10.40.10 || ip addr add 10.10.40.10/24 dev pnet9
sysctl -qw net.ipv4.conf.pnet9.forwarding=0 net.ipv6.conf.pnet9.disable_ipv6=0
for n in 99 30; do ip route replace 10.10.$n.0/24 via 10.10.40.1 dev pnet9; done
ip -4 addr show pnet9 | grep inet; ip route | grep 10.10
ip route replace 10.10.20.0/24 via 10.10.40.1 dev pnet9
