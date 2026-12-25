# Telemetry in the EVE-NG lab

The Docker stack in `blue/` is the same SIEM and sensors that run in the lab;
only where they run and what they sniff changes. This runbook takes the lab
from "nodes boot" to the Phase 1 gate: a test attack on each of S1 to S5
shows up in Wazuh with the right host and time.

Addresses follow `lab/eve-ng/README.md`. The SIEM and IDS sit in the SOC VLAN
(10.10.40.0/24); every lab host and firewall must reach the SIEM on 1514/tcp,
1515/tcp and 514/udp, and nothing else in the SOC.

## 0. Before you start

| Check | How |
|-------|-----|
| NTP from JUMP-01 on every node | `chronyc tracking` (Linux), `w32tm /query /status` (Windows): offset under 100 ms |
| SIEM node has 8 GB RAM, 4 vCPU, 60 GB disk | Wazuh single node minimum from the master plan |
| IDS node has two NICs besides management | one on the CORE-SW SPAN port, one on the DMZ link |
| Images reachable | the SIEM and IDS have no internet: `docker save` the pinned images on a PC, copy them in, `docker load` |

Pre-load images (on a PC with internet, from `blue/`):

```powershell
docker compose --profile certs --profile tools --profile replay pull
docker compose build sensor-tools
docker save -o pandemonium-blue-images.tar wazuh/wazuh-manager:4.14.11 wazuh/wazuh-indexer:4.14.11 wazuh/wazuh-dashboard:4.14.11 wazuh/wazuh-certs-generator:0.0.5 jasonish/suricata:8.0.8 zeek/zeek:8.0.12 pandemonium-blue/sensor-tools:1
pandemonium-blue stack rules   # fetch ET Open once, then export the volume
docker run --rm -v pandemonium-blue_suricata-rules:/r -v ${PWD}:/out alpine tar czf /out/suricata-rules.tgz -C /r .
```

## 1. SIEM node (Wazuh manager, indexer, dashboard)

On the SIEM VM (Ubuntu 24.04 with Docker Engine), clone the repo and:

```bash
cd Pandemonium/blue
cp .env.example .env
#   BLUE_BIND_ADDR=10.10.40.10
#   change every Wazuh password (docs/telemetry.md, "Changing the Wazuh passwords")
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-wazuh.conf
docker load -i pandemonium-blue-images.tar
python3 -m pip install -e .
pandemonium-blue stack up
```

On the SIEM node the sensors are not needed; stop them with
`docker compose stop sensor-tap suricata zeek`, or run the IDS role on the same
VM if RAM allows (it then needs the SPAN NIC too).

Open `https://10.10.40.10:8443` from JUMP-01 only.

## 2. IDS node (Suricata and Zeek on the SPAN port)

CORE-SW (vIOS L2) mirrors every internal VLAN to the IDS:

```
monitor session 1 source vlan 20 , 30 both
monitor session 1 destination interface Gi0/3
```

The DMZ link gets its own mirror (or a second sensor) the same way on the
switch in front of WEB-01 and AI-01.

On the IDS VM, bring the SPAN NIC up with no address and promiscuous mode:

```bash
sudo ip link set ens4 up promisc on
sudo ethtool -K ens4 gro off lro off gso off tso off
```

Then in `blue/.env`:

```
SENSOR_NETWORK_MODE=host
SENSOR_IFACE=ens4
SENSOR_NAME=ids-01
SURICATA_EXTERNAL_NET=any
BLUE_BIND_ADDR=10.10.40.11
```

and start only the sensors:

```bash
docker load -i pandemonium-blue-images.tar
docker volume create pandemonium-blue_suricata-rules
docker run --rm -v pandemonium-blue_suricata-rules:/r -v $PWD:/in alpine tar xzf /in/suricata-rules.tgz -C /r
docker compose up -d sensor-tap suricata zeek
```

A second Suricata on the DMZ NIC uses a second clone with
`SENSOR_IFACE=ens5`, `SENSOR_NAME=ids-dmz` and its own `BLUE_DATA_DIR`.

Clone the repo to `/opt/Pandemonium` on the IDS. Its output reaches the
SIEM through a Wazuh agent in group `lab-ids` (step 3), whose `agent.conf`
reads `blue/var/suricata/eve.json` and `blue/var/zeek/{notice,weird}.log`,
the same files the dev-stack manager reads through a mount.

## 3. Wazuh agents on the lab hosts

Each host enrolls into one agent group. The group's `agent.conf` lives in
`blue/configs/wazuh/shared/<group>/` and is pushed by the manager, so log
sources and FIM are config as code; nothing is edited by hand on the hosts.

| Host | OS | Group | What the group adds |
|------|----|-------|---------------------|
| WEB-01 | Linux | `lab-linux-web` | nginx access and error logs, app JSON logs, FIM on the config with the fake API key |
| AI-01 | Linux | `lab-linux-ai` | prompt and response JSON log, nginx |
| APP-01 | Linux | `lab-linux-app` | auditd, realtime who-data FIM on `/srv/pii` |
| JUMP-01 | Linux | `lab-linux-jump` | auth.log, auditd, chrony tracking every 5 min |
| IDS | Linux | `lab-ids` | Suricata eve.json, Zeek notice and weird logs |
| DC-01 | Windows Server | `lab-windows-dc` | Security, Sysmon, Directory Service, PowerShell |
| WS-01, WS-02 | Windows | `lab-windows-ws` | Sysmon, Security, PowerShell, Defender |

Agent version must match the manager: **4.14.11**. Packages come from
`packages.wazuh.com`; download them on a PC and copy them in through JUMP-01.

### Linux (Debian/Ubuntu)

```bash
sudo WAZUH_MANAGER="10.10.40.10" WAZUH_AGENT_GROUP="lab-linux-app" \
     WAZUH_AGENT_NAME="APP-01" dpkg -i wazuh-agent_4.14.11-1_amd64.deb
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
```

APP-01 and JUMP-01 also need auditd with Blue's rules:

```bash
sudo apt-get install -y auditd
sudo cp blue/configs/auditd/pandemonium.rules /etc/audit/rules.d/
sudo augenrules --load && sudo auditctl -l | head
```

A host without `/srv/pii` skips the canary file rule and loads the rest. After creating the folder, run
`augenrules --load` again.

### Windows (PowerShell as administrator)

```powershell
msiexec.exe /i wazuh-agent-4.14.11-1.msi /q WAZUH_MANAGER="10.10.40.10" WAZUH_AGENT_GROUP="lab-windows-ws" WAZUH_AGENT_NAME="WS-01"
NET START WazuhSvc
```

Sysmon with the SwiftOnSecurity config (see `blue/configs/sysmon/README.md`):

```powershell
.\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
```

DC-01 needs the advanced audit policy for the S4 event ids (4625, 4769,
4728, 4732, 4662, 4768):

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
auditpol /set /subcategory:"Directory Service Access" /success:enable /failure:enable
```

### Check enrollment

On the SIEM:

```bash
docker compose exec wazuh.manager /var/ossec/bin/agent_control -l
docker compose exec wazuh.manager /var/ossec/bin/agent_groups -l
```

Every host should be `Active` and in its group. A config pushed to a group
reaches the agent within a minute (`agent_groups -S -i <id>` shows "synced").

## 4. Firewall and switch syslog

The manager accepts syslog on 514/udp from 10.10.0.0/16, 172.16.0.0/12 and
192.168.100.0/24 (`configs/wazuh/manager/ossec.conf`).

FortiGate (FW-EDGE):

```
config log syslogd setting
    set status enable
    set server "10.10.40.10"
    set port 514
    set format default
end
config log syslogd filter
    set severity information
    set forward-traffic enable
    set local-traffic enable
end
```

OPNsense (FW-CORE): System, Settings, Logging, Remote: add a UDP target
10.10.40.10:514, applications `filter` and `system`, level `info`.

The stock Wazuh FortiGate decoders (and the pfSense/OPNsense filterlog
decoders) parse these with no extra work.

## 5. The Phase 1 gate

1. In the dev stack: `pandemonium-blue stack check` passes all four hops.
2. In the lab, for each scenario S1 to S5, Red runs one tagged step
   (`X-Exercise-Run-Id`) and Blue confirms in the dashboard:

| Scenario | Look for | Where |
|----------|----------|-------|
| S1 | Suricata alert or nginx 4xx burst from RED-01 to WEB-01 | `rule.groups: suricata` or `web` with `agent.name: WEB-01` |
| S2 | prompt log entry from AI-01 | `data.pandemonium.source: llm-prompt-log` |
| S3 | Zeek conn and Sysmon network events WS-01 to WS-02 | `agent.name: WS-02`, Sysmon event 3 |
| S4 | 4625 burst and 4769 on DC-01 | `data.win.system.eventID` |
| S5 | auditd read on `/srv/pii`, FIM change | `rule.groups: audit` / `syscheck` with `agent.name: APP-01` |

3. For each, write down the attack time from Red's step log and the Wazuh
   alert time. They must agree within the NTP tolerance (under 1 s); a bigger
   gap means NTP is broken and MTTD numbers would be wrong.
4. Record the result in `lab/eve-ng/` with screenshots, then the gate is met.
