##! Pandemonium Blue: Zeek site policy.
##!
##! Loaded the same way for live sniffing and for offline pcap reads, so
##! features extracted from lab traffic and from public datasets (CIC-IDS2017,
##! UNSW-NB15) come from one identical configuration.
##!
##!   live:    zeek -C -i <iface> /opt/pandemonium/zeek/pandemonium.zeek
##!   offline: zeek -C -r <pcap>  /opt/pandemonium/zeek/pandemonium.zeek

# JSON logs, one object per line, ISO8601 timestamps.
@load policy/tuning/json-logs
redef LogAscii::json_timestamps = JSON::TS_ISO8601;

# Community ID on conn.log: the same flow hash Suricata writes in eve.json,
# so a Zeek connection and a Suricata alert join on one key.
@load policy/protocols/conn/community-id-logging

# Stock site policy, minus anything that phones home (detect-MHR does DNS
# lookups to Team Cymru, geo-data needs a GeoIP database). The lab has no
# internet, and replays must not depend on it either.
@load misc/loaded-scripts
@load misc/capture-loss
@load misc/stats
@load frameworks/software/vulnerable
@load frameworks/software/version-changes
@load-sigs frameworks/signatures/detect-windows-shells
@load protocols/ftp/software
@load protocols/smtp/software
@load protocols/ssh/software
@load protocols/http/software
@load protocols/ftp/detect
@load protocols/conn/known-hosts
@load protocols/conn/known-services
@load protocols/ssl/known-certs
@load protocols/ssl/validate-certs
@load protocols/ssl/log-hostcerts-only
@load protocols/ssh/detect-bruteforcing
@load protocols/ssh/interesting-hostnames
@load protocols/http/detect-sql-injection
@load frameworks/files/hash-all-files
@load protocols/conn/mac-logging
@load protocols/conn/vlan-logging

@load ./pandemonium/json-ext
@load ./pandemonium/run-id
@load ./pandemonium/networks
@load ./pandemonium/arp-sweep
@load ./pandemonium/arp-spoof

redef digest_salt = "pandemonium-blue";
