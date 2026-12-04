##! Lab address plan (lab/eve-ng/README.md). Marks which side of a
##! connection is local in conn.log (local_orig, local_resp).
##!
##! Dataset replays add their own networks on the command line, for example
##!   zeek -r x.pcap pandemonium.zeek 'Site::local_nets += { 192.168.10.0/24 }'
##! which the replay tool does from datasets/manifest.json.

redef Site::local_nets += {
	172.16.10.0/24,   # DMZ
	10.10.20.0/24,    # users VLAN
	10.10.30.0/24,    # servers VLAN
	10.10.40.0/24,    # SOC
	10.10.99.0/24,    # management
};
