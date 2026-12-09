##! ARP sweep detection.
##!
##! An attacker on the same layer-2 segment finds live hosts with ARP
##! (`nmap -sn` does this by default on a local subnet), which never shows
##! up in conn.log. This raises Scan::ARP_Sweep when one sender asks for
##! `arp_sweep_threshold` or more distinct addresses within
##! `arp_sweep_interval`.

module Scan;

export {
	redef enum Notice::Type += { ARP_Sweep };
	const arp_sweep_threshold = 20 &redef;
	const arp_sweep_interval = 1 min &redef;
}

global arp_targets: table[addr] of set[addr] &create_expire = arp_sweep_interval;
global arp_noticed: set[addr] &create_expire = 10 min;

event arp_request(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
	{
	if ( SPA == 0.0.0.0 || SPA == TPA )
		return;
	if ( SPA !in arp_targets )
		arp_targets[SPA] = set();
	add arp_targets[SPA][TPA];
	local n = |arp_targets[SPA]|;
	if ( n >= arp_sweep_threshold && SPA !in arp_noticed )
		{
		add arp_noticed[SPA];
		NOTICE([$note=ARP_Sweep, $src=SPA, $n=n,
		        $msg=fmt("%s sent ARP requests for %d addresses within %s", SPA, n, arp_sweep_interval),
		        $sub=SHA, $identifier=cat(SPA)]);
		}
	}
