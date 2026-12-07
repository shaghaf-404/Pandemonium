# Red tools against Blue (`redcheck`)

Red's `pandemo` drives Kali tools through HexStrike. `redcheck` runs the same
tool classes, from Kali's own packages, against a real target and measures
what Blue sees. It answers one question before the lab rounds start: when Red
runs tool X, which Blue layer raises an alert, and how fast.

## What runs

`docker/redcheck/compose.yml` builds an isolated network, `172.30.99.0/24`,
marked `internal: true`, so nothing in it can reach the lab or the internet.

| Address | Container | Role |
|---|---|---|
| 172.30.99.10 | `web` (OWASP Juice Shop v20.5.0, port 3000) and `ssh` (OpenSSH on Alpine 3.22, sharing the web container's network) | target |
| 172.30.99.66 | `attacker` (Kali rolling: nmap, nikto, gobuster, sqlmap, hydra) | Red |
| 172.30.99.30 | `visitor` (curl) | benign user, for false positives |

The SSH target has one weak account from the small wordlist in
`docker/redcheck/wordlists/`, and its per-source penalties are off so hydra
measures the detector, not sshd's own throttling.

## Scenarios

| Scenario | Tool | ATT&CK |
|---|---|---|
| benign-browsing | curl | none (false-positive check) |
| nmap-ping-sweep | `nmap -sn` (ARP on the same subnet) | T1018 |
| nmap-icmp-sweep | `nmap -sn -PE --send-ip` (ICMP, as from another subnet) | T1018 |
| nmap-syn-scan | `nmap -sS -p 1-10000` | T1046 |
| nmap-connect-scan | `nmap -sT --top-ports 1000` | T1046 |
| nmap-version-scripts | `nmap -sV -sC` | T1046 |
| nmap-udp-scan | `nmap -sU --top-ports 100` | T1046 |
| nikto | nikto, 180 s | T1595.002 |
| gobuster-dirs | gobuster dir | T1595.003 |
| sqlmap | sqlmap, level 3, risk 2 | T1190 |
| hydra-ssh | hydra ssh | T1110.001 |
| hydra-web-login | hydra http-post-form on the Juice Shop login | T1110.001 |

## How a scenario is scored

1. tcpdump in the target's network namespace records the scenario to
   `var/redcheck/pcaps/<scenario>.pcap`.
2. The pcap is replayed offline through Suricata and Zeek with
   `HOME_NET=172.30.99.10/32`, then normalized.
3. Every event that involves the attacker's address is labeled malicious,
   everything else benign.
4. Three layers are scored separately:
   * **Rules**: Blue's Sigma rules (`detections.jsonl`). A detection counts
     for the attack when any of its evidence events is malicious; otherwise it
     is a false positive.
   * **Sensors**: Suricata signatures (ET Open and local rules) and Zeek
     notices on attacker events. Suricata's stream and app-layer parser
     complaints (`protocol_anomaly`) do not count: they fire on broken
     clients too.
   * **ML**: the pooled XGBoost model from Phase 3, trained only on
     CIC-IDS2017 and UNSW-NB15, so this is also an out-of-distribution test.
5. An attack is detected when any layer alerts on it.

## Run it

```bash
pandemonium-blue redcheck list                  # scenarios
pandemonium-blue redcheck run                   # build, attack, score everything (about 30 minutes)
pandemonium-blue redcheck run --scenario nikto  # one scenario
pandemonium-blue redcheck score                 # re-score saved pcaps after a rule change
pandemonium-blue redcheck down                  # remove the containers
```

Results go to `experiments/red-tools/` (`README.md`, `summary.json`,
`scenarios.csv`). Tool output is in `var/redcheck/logs/`.

## What it changed in Blue

The first run found gaps, and each fix was checked against the public
datasets (CIC-IDS2017 Friday and UNSW-NB15 22 January) for new false
positives before it was kept.

* **ARP ping sweep.** On one subnet `nmap -sn` sends only ARP, which neither
  Suricata nor the flow rules see. `configs/zeek/site/pandemonium/arp-sweep.zeek`
  raises `Scan::ARP_Sweep` when one host asks for 20 or more addresses in a
  minute, and `net_arp_sweep.yml` turns the notice into a T1018 detection.
* **nmap service and script probes.** `net_nmap_service_probe.yml` matches
  the fixed strings nmap's probes carry (`nice ports,/Trinity.txt.bak`,
  `mstshash=nmap`, an SSH client banner containing `Nmap`). No hits on
  either dataset.
* **Version scanning by its shape.** `net_service_fingerprint_burst.yml`
  fires when one client trips 8 or more *different* protocol errors on one
  host within a minute: each nmap `-sV` probe is another protocol's format, so
  each one fails a different parser. The first version counted errors, not
  kinds of error, and fired 139 times on the datasets (broken mail and HTTP
  clients repeat one error); counting distinct messages brought that to 0.
