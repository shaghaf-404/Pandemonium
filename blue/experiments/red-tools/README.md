# Red tools vs Blue

Generated 2026-12-07T21:49:18Z by `pandemonium-blue redcheck run`.

The tool classes Red drives through HexStrike, run from Kali's own packages against OWASP Juice Shop v20.5.0 + OpenSSH (Alpine 3.22), isolated Docker network 172.30.99.0/24. Every packet went through Blue's own path: Suricata and Zeek, the normalizer, the Sigma rules and the pooled XGBoost model (trained only on CIC-IDS2017 and UNSW-NB15, so this is also an out-of-distribution test).

**11 of 11 attacks detected** (11 by Blue's Sigma rules, 3 by ML, 10 by Suricata or Zeek signatures); 0 rule alerts on benign traffic.

| Scenario | Tool | ATT&CK | Attacker events | Detected | Rules | ML flagged | Sensors | Rules that fired |
|---|---|---|---:|---|---|---|---|---|
| benign-browsing | curl | - | 0 | n/a | - | 0/0 | - | none (good) |
| nmap-ping-sweep | nmap | T1018 | 1 | yes | yes | n/a | yes | ARP sweep of the local segment (1) |
| nmap-icmp-sweep | nmap | T1018 | 5 | yes | yes | 0/2 | yes | ARP sweep of the local segment (1) |
| nmap-syn-scan | nmap | T1046 | 5,783 | yes | yes | 2885/2890 | yes | Port scan - one source touches many ports on one host (1), Burst of unanswered connections from one source (1) |
| nmap-connect-scan | nmap | T1046 | 2,006 | yes | yes | 996/1000 | yes | Burst of unanswered connections from one source (1), Port scan - one source touches many ports on one host (1) |
| nmap-version-scripts | nmap | T1046 | 311 | yes | yes | 0/44 | yes | Nmap service-version or script probe (19), Service fingerprinting - many different protocol errors from one client (1) |
| nmap-udp-scan | nmap | T1046 | 1,252 | yes | yes | 380/552 | yes | Port scan - one source touches many ports on one host (1), Burst of unanswered connections from one source (1), UDP flood - one source sends hundreds of UDP flows to one host (1), TFTP transfer (1) |
| nikto | nikto | T1595.002 | 19,182 | yes | yes | 0/19 | yes | Probe for sensitive web files (10), Path traversal or local file inclusion in a request URI (10), Remote file inclusion attempt (6), OS command injection in a request URI (6) |
| gobuster-dirs | gobuster | T1595.003 | 179 | yes | yes | 0/10 | yes | Web scanner or attack tool user agent (20), Probe for sensitive web files (4) |
| sqlmap | sqlmap | T1190 | 589 | yes | yes | 0/4 | yes | Web scanner or attack tool user agent (2), SQL injection in a request URI (2), Path traversal or local file inclusion in a request URI (2), Cross-site scripting payload in a request URI (2) |
| hydra-ssh | hydra | T1110.001 | 48 | yes | yes | 0/11 | yes | SSH brute force - many SSH sessions from one source to one host (1) |
| hydra-web-login | hydra | T1110.001 | 368 | yes | yes | 0/53 | **no** | Web scanner or attack tool user agent (104), Web login brute force - many login POSTs from one client (1) |

Suricata (ET Open + local rules) alerts per scenario are in `summary.json`. Raw tool output: `var/redcheck/logs/`. Rerun the scoring after a rule change without re-attacking: `pandemonium-blue redcheck score`.
