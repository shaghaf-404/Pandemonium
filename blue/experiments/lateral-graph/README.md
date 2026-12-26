# Lateral movement graph on public traffic

Measured on 25 and 26 December 2026 (Cairo time) with `pandemonium_blue/detect/lateral.py`. The thresholds were fixed
before the run and not changed after it: a chain inside 3,600 s, or 4 hosts reached in 600 s.

**No false alarm in 4,557 normal admin sessions over two working days. This is a weak test: the recorded network has no
host that is both reached and reaches others, so it could not raise a chain alarm at all.**

| Traffic | Admin sessions | Hosts | Most hosts reached by one | Hosts in the middle of a possible chain | Chain alarms | Fan-out alarms |
|---|---:|---:|---:|---:|---:|---:|
| CIC-IDS2017 Monday, a normal day | 2,339 | 12 | 2 | 0 | 0 | 0 |
| CIC-IDS2017 Friday, benign flows only | 2,218 | 11 | 2 | 0 | 0 | 0 |
| CIC-IDS2017 Friday, with the attacks | 2,237 | 12 | 2 | 0 | 0 | 0 |
| UNSW-NB15, 22 January 2015 | 0 | | | | does not fit | does not fit |

The same numbers are in `results.csv`. One SSH login usually counts twice, as a connection and as a logon.

## What this shows and what it does not

* Ordinary file sharing, remote procedure calls and SSH to one or two servers do not raise the fan-out alarm. The busiest
  host reached 2 servers in a whole day, and the alarm needs 4 in ten minutes.
* It says nothing about how often the **chain** alarm is wrong. That needs a network where people or tools sign in through
  other hosts. So the graph stays marked uncertain, and SOAR never acts on it alone.
* It is not a detection rate. Friday's attacks (botnet, port scan, DDoS) contain no lateral movement by logon.
* UNSW-NB15 cannot be used. The graph only follows sessions into private addresses, and that dataset's servers have public
  ones (149.171.126.0/24). Its clients and servers are also separate groups, so no chain could form.

## How it was made

Monday's capture (10,822,507,416 bytes, SHA-256 `f6eac599358f216b074338813a1cf7be3cc4e91d116e13efc0dc71f2cca11972`, the
value in `datasets/manifest.json`) went through Blue's own Zeek 8.0.12 and normalizer without Suricata, which the graph
does not read:

```bash
pandemonium-blue normalize --zeek var/offline/monday/zeek/conn.log var/offline/monday/zeek/ssh.log --no-assets --dataset cic-ids2017/monday --out var/normalized/cic-monday
pandemonium-blue lateral var/normalized/cic-monday/events.jsonl
```

Friday and UNSW-NB15 used the labeled events from Phase 2, limited to Zeek records on ports 22, 135, 445, 3389, 5985 and
5986. Friday's labels come from the corrected CIC-IDS2017 flows.
