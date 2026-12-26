# CTRL-BLUE, typed in configure mode. "commit" only, never "save": a restart of the node removes it.
# Forwarding is already off on this node (set system ip disable-forwarding). These rules also close the node itself.
set firewall ipv4 input filter default-action accept
set firewall ipv4 input filter rule 10 action accept
set firewall ipv4 input filter rule 10 inbound-interface name eth1
set firewall ipv4 input filter rule 10 protocol icmp
set firewall ipv4 input filter rule 20 action drop
set firewall ipv4 input filter rule 20 inbound-interface name eth1
set firewall ipv4 forward filter default-action accept
set firewall ipv4 forward filter rule 10 action drop
set firewall ipv4 forward filter rule 10 inbound-interface name eth1
set firewall ipv6 input filter default-action accept
set firewall ipv6 input filter rule 10 action drop
set firewall ipv6 input filter rule 10 inbound-interface name eth1
set firewall ipv6 forward filter default-action accept
set firewall ipv6 forward filter rule 10 action drop
set firewall ipv6 forward filter rule 10 inbound-interface name eth1
