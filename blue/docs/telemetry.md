# Telemetry stack (Phase 1)

One Docker Compose stack with the SIEM and both network sensors, plus a
replay tool that pushes packet captures through them. The same configs run in
the EVE-NG lab (`docs/eve-ng-telemetry.md`), so what works here works there.

```
                       live: tcpreplay                                  offline: read from disk
 pcap ──────────────▶ rply0 ═══veth═══ rply1 ◀── Suricata ──▶ var/suricata/eve.json ─┐
                                              ◀── Zeek     ──▶ var/zeek/*.log ───────┤ read-only mount
 pcap ──▶ suricata-offline / zeek-offline ──▶ var/offline/<name>/  (ML features)     │
                                         └──▶ alerts + notices ──▶ var/ingest/ ──────┤ (with --ingest)
                                                                                     ▼
 lab agents ── 1514/1515 ──▶ Wazuh manager ◀── 514/udp ── firewalls        logcollector (json)
                                  │
                                  ▼ filebeat (TLS)
                           Wazuh indexer ◀── Wazuh dashboard  https://127.0.0.1:8443
```

| Service | Image (pinned) | Role |
|---------|----------------|------|
| `wazuh.manager` | `wazuh/wazuh-manager:4.14.11` | agents, syslog, rules; reads sensor JSON from `var/` |
| `wazuh.indexer` | `wazuh/wazuh-indexer:4.14.11` | alert storage (OpenSearch), port 9200 |
| `wazuh.dashboard` | `wazuh/wazuh-dashboard:4.14.11` | UI, port 8443 |
| `sensor-tap` | built from `docker/sensor-tools` | owns the network namespace with the `rply0`/`rply1` veth pair |
| `suricata` | `jasonish/suricata:8.0.8` | live IDS on `rply1` (or the SPAN NIC in the lab) |
| `zeek` | `zeek/zeek:8.0.12` (LTS) | live network metadata on the same interface |
| `rules-update` | `jasonish/suricata:8.0.8` | profile `tools`: ET Open into the `suricata-rules` volume |
| `tcpreplay` | `docker/sensor-tools` | profile `replay`: writes a pcap onto `rply0` |
| `suricata-offline`, `zeek-offline` | as above | profile `replay`: read a pcap from disk |
| `wazuh-certs` | `wazuh/wazuh-certs-generator:0.0.5` | profile `certs`: TLS certs, once |

Suricata is 8.0, the current stable line. The master plan says Suricata 7;
7.0 has had no release since July 2026 while 8.0 is still maintained, and eve
output is the same for everything Blue reads. Set `SURICATA_VERSION=7.0.17`
in `.env` to go back.

## Quick start

Needs Docker Desktop (Windows, macOS) or Docker Engine with the compose
plugin (Linux), Python 3.10+, and about 6 GB of free RAM for the stack.
On Linux also set `sudo sysctl -w vm.max_map_count=262144` (Docker Desktop
already does).

```powershell
cd blue
python -m pip install -e ".[dev]"
copy .env.example .env          # optional; the defaults work for the dev stack
pandemonium-blue stack up       # first run generates TLS certs, then starts everything
pandemonium-blue stack rules    # once: fetch ET Open (needs internet)
pandemonium-blue stack check    # Phase 1 gate, see below
```

Open https://127.0.0.1:8443 and sign in as `admin` / `SecretPassword` (the
dev defaults; change them for the lab). The browser warns about the
self-signed certificate; that is expected.

`make up`, `make rules`, `make check` and friends do the same on Linux and
macOS.

## `stack check`: the end-to-end proof

`pandemonium-blue stack check` builds a small capture of an S1 step (RED-01
sends a SQL injection to WEB-01, tagged with a fresh `exercise_run_id`),
replays it live onto the tap and follows it hop by hop:

```
PASS  tcpreplay onto tap           smoke-run-12345.pcap
PASS  Suricata alert (eve.json)    sid 9000001 at 2026-12-04T15:10:02.123+0000
PASS  Zeek http.log with run id    198.51.100.10 -> 172.16.10.10 /rest/products/search?q=apple' OR 1=1--
PASS  Wazuh alert in indexer       rule 100100 level 8 (wazuh-alerts-4.x-2026.12.04/_doc/...)
```

It exits non-zero if any hop fails, so it can run in a script before each
batch of lab runs.

## Replaying captures

### Offline (datasets, CI, saved lab captures)

```powershell
pandemonium-blue replay offline path\to\capture.pcap
pandemonium-blue replay offline path\to\capture.pcap --ingest          # also into Wazuh
pandemonium-blue replay offline x.pcap --home-net 192.168.10.0/24      # dataset networks
pandemonium-blue replay offline x.pcap --expect-sid 9000001            # rule test: must alert
pandemonium-blue replay offline y.pcap --expect-no-alerts              # rule test: must not
```

Suricata and Zeek read the file in throwaway containers with the live
configs. Packet timestamps are kept, Suricata runs single-threaded so the
output order is the same every time, and nothing else has to be running.
Output goes to `var/offline/<name>/`. With `--ingest`, the run's Suricata
alerts and Zeek notices are also appended to `var/ingest/`, which the Wazuh
manager tails, each tagged with `pandemonium_replay: <name>`. (Fixed files,
because Wazuh opens a file it finds later through a wildcard at its end and
would skip a replay that is already complete.)

```
var/offline/<name>/
  suricata/eve.json      alerts, flows, http, dns, tls, ... (community_id on every record)
  zeek/conn.log ...      JSON, with _path, _sensor and community_id
  replay.json            pcap SHA-256, image versions, SHA-256 of every sensor config, counts
```

`replay.json` is what makes a result reproducible: it names the exact pcap,
images and configs that produced it.

### Live (demo the full path)

```powershell
pandemonium-blue replay live capture.pcap                 # original timing
pandemonium-blue replay live capture.pcap --multiplier 10 # 10x faster
pandemonium-blue replay live capture.pcap --topspeed
```

tcpreplay writes onto `rply0`; the running Suricata and Zeek sniff `rply1`.
A veth pair hands every frame to the other end whatever its MAC address,
which a Docker bridge would not, so both directions of every conversation
reach the sensors. Records get the current time, as if the traffic came off
the SPAN port.

### Public datasets

See `datasets/README.md`. In short:

```powershell
pandemonium-blue datasets list
pandemonium-blue datasets check cic-ids2017
pandemonium-blue datasets replay cic-ids2017 --day tuesday
```

## How each sensor reaches Wazuh

| Source | Wazuh input | Rules |
|--------|-------------|-------|
| Suricata `eve.json` (live) and `ingest/suricata-eve.json` (replays) | manager `localfile`, `json` | stock 86600 to 86604; Blue 100100 (own sids 9000000+), 100101 / 100102 (ET severity 1 / 2) |
| Zeek `notice.log`, `weird.log` (live) and `ingest/zeek-notice.json` | manager `localfile`, `json` | Blue 100200 to 100205 (no stock Zeek rules exist) |
| Lab hosts | agents in groups `configs/wazuh/shared/<group>/agent.conf` | stock Windows, Sysmon, auditd, FIM, web rules |
| Firewalls, switch | syslog 514/udp | stock FortiGate and filterlog decoders |

Wazuh reads the full live eve.json but only alerts become Wazuh alerts.
Suricata's `stats` records are kept out of eve.json (they go to `stats.log`)
because they have more fields than the Wazuh JSON decoder accepts. Flow, DNS,
HTTP and TLS records, and every Zeek log, stay on disk for the ML feature
extractor; indexing every flow would cost more than it tells an analyst.

Both sensors write the [Community ID](https://github.com/corelight/community-id-spec)
flow hash, so a Suricata alert and the Zeek `conn.log` entry for the same
connection join on one field. Both also log Red's `X-Exercise-Run-Id` header:
Suricata in `http.request_headers`, Zeek as `exercise_run_id` in `http.log`
(also taken from a `run-NNNN` token in the User-Agent). That is the first
choice for the run-id join in the Phase 2 normalizer.

## Config as code

Everything the stack runs with is in `configs/` and mounted read-only:

```
configs/
  wazuh/manager/ossec.conf        manager config (stock 4.14.11 plus PANDEMONIUM blocks)
  wazuh/rules/local_rules.xml     Blue rule ids 100100-100999
  wazuh/shared/<group>/agent.conf one per lab host role, pushed to agents
  wazuh/indexer/, dashboard/      stock single-node files
  wazuh/certs.yml                 node names for the cert generator (certs/ is gitignored)
  suricata/pandemonium.yaml       overrides on the stock suricata.yaml (--include)
  suricata/rules/local.rules      Blue sids 9000000-9099999
  suricata/update.yaml            suricata-update: ET Open
  zeek/site/pandemonium.zeek      site policy, plus pandemonium/*.zeek
  auditd/pandemonium.rules        Linux hosts
  sysmon/README.md                pinned SwiftOnSecurity config
```

The Wazuh image copies `/wazuh-config-mount` over its config on every start,
so the repo always wins over changes made in the UI. After changing a file,
recreate the service: `docker compose up -d --force-recreate wazuh.manager`
(or `suricata`, `zeek`). A plain `restart` is not enough on Docker Desktop:
most editors save by replacing the file, and a container keeps seeing the
old copy of a single-file mount until it is recreated.

## Changing the Wazuh passwords

The defaults are the public wazuh-docker demo credentials. Before the lab
holds anything real:

1. Hash the new indexer password:
   `docker run --rm -ti wazuh/wazuh-indexer:4.14.11 bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh`
2. Put the hash for `admin` (and `kibanaserver`) in
   `configs/wazuh/indexer/internal_users.yml`.
3. Put the plain passwords in `.env` (`WAZUH_INDEXER_PASSWORD`,
   `WAZUH_DASHBOARD_PASSWORD`), and the API password in `.env` and
   `configs/wazuh/dashboard/wazuh.yml`.
4. `pandemonium-blue stack down` then `up`, and apply the security config
   inside the indexer as described in the wazuh-docker guide
   "Changing the default password of Wazuh users".

Do not commit real passwords: the repo keeps the demo values, real ones live
in `.env` and in the lab copy of `internal_users.yml`.

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| indexer exits with `max virtual memory areas vm.max_map_count [65530] is too low` | `sudo sysctl -w vm.max_map_count=262144` (Linux host or the Docker Desktop VM) |
| dashboard says "Wazuh API not reachable" for the first minutes | normal on first start; the manager needs 1 to 2 minutes |
| `stack check` fails only at the Suricata hop | `docker compose logs suricata`; check `rply1` exists: `docker compose exec sensor-tap ip link` |
| Suricata warns `No rule files match ... suricata.rules` | ET Open not fetched yet: `pandemonium-blue stack rules`. Blue's local rules still load |
| `stack check` fails only at the Wazuh hop | `docker compose exec wazuh.manager tail /var/ossec/logs/ossec.log`; the manager must see `/var/log/pandemonium/suricata/eve.json` |
| a config change has no effect | recreate the service (`docker compose up -d --force-recreate <service>`), see "Config as code" |
| port 514, 1514 or 8443 already in use | change `WAZUH_DASHBOARD_PORT` or `BLUE_BIND_ADDR` in `.env` |
| `replay offline` says the output folder is not empty | pick another `--name`, or delete that folder under `var/` |
