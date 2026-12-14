##! ARP spoofing detection (SRS M06-01, ATT&CK T1557.002).
##!
##! arpspoof, ettercap and bettercap answer ARP for an address that belongs to
##! another host (usually the gateway) so its traffic flows through them. This
##! remembers which MAC last claimed each IP, from ARP replies and gratuitous
##! ARP, and raises ARPWatch::ARP_Spoof when a different MAC claims it within
##! `arp_spoof_memory`. Spoofers keep re-announcing, so one notice per address
##! per 10 minutes is enough.

module ARPWatch;

export {
	redef enum Notice::Type += { ARP_Spoof };
	const arp_spoof_memory = 30 min &redef;
}

global owner: table[addr] of string &create_expire = arp_spoof_memory;
global noticed: set[addr] &create_expire = 10 min;

function claim(ip: addr, mac: string)
	{
	if ( ip == 0.0.0.0 || mac == "" || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" )
		return;
	if ( ip in owner && owner[ip] != mac && ip !in noticed )
		{
		add noticed[ip];
		NOTICE([$note=ARP_Spoof, $src=ip,
		        $msg=fmt("%s moved from %s to %s", ip, owner[ip], mac),
		        $sub=mac, $identifier=cat(ip)]);
		}
	owner[ip] = mac;
	}

event arp_reply(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
	{
	claim(SPA, SHA);
	}

event arp_request(mac_src: string, mac_dst: string, SPA: addr, SHA: string, TPA: addr, THA: string)
	{
	# Gratuitous ARP announces the sender's own address.
	if ( SPA == TPA )
		claim(SPA, SHA);
	}
