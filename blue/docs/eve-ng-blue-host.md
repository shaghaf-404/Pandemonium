# Blue machine: EVE-NG nodes, images and the Docker side

Course rule (Dr. Hataba, Dec 2026): EVE-NG is only the network and the victim
endpoints. Every Blue AI/SOAR service runs from `blue/docker-compose.yml`.
So Kareem's share of the lab (`lab/eve-ng/image-downloads.md`) splits in two.

Status: FW-CORE, CORE-SW, CTRL-BLUE and DC-01 ran in EVE-NG on 25 Dec 2026,
with a Debian WS-01. See `eve-lab-evidence.md` for the results,
`../../lab/eve-ng/blue-lab-notes.md` for the exact setup, and `../eve-host/`
to run the Docker side on the EVE host. DC-01 became a domain controller that evening.

| Node in the team list | Where it runs | Image to download |
|---|---|---|
| `CORE-SW` | EVE-NG | **VyOS Stream 2026.11** (bridge, port mirror, syslog, SSH) |
| `CTRL-BLUE` | EVE-NG | **VyOS Stream 2026.11**, the same image |
| `FW-CORE` | EVE-NG | **OPNsense 26.7** (Blue's SOAR adapter speaks the OPNsense API; pfSense would need a new adapter) |
| `DC-01` | EVE-NG | **Windows Server 2022** evaluation |
| `IDS` | Docker | none: the Suricata and Zeek containers, listening on the lab bridge that gets CORE-SW's mirror |
| `SIEM` | Docker on kim | none: `docker compose up -d` (Wazuh) |
| `SOAR` | Docker on kim | none: `docker compose --profile soc up -d` (console, watcher, Ollama) |
| `BLUE-SOC-01` | Docker on kim | none: the Blue console at http://127.0.0.1:8766 |

VyOS replaces the Cisco images: Cisco licenses its free CML images for use
inside CML only, and VyOS is free. Blue's `quarantine_switchport` playbook
speaks Cisco IOS only, so against a VyOS CORE-SW it stays dry-run. Isolate
hosts at `FW-CORE` (OPNsense) instead.

## EVE-NG image folders

Copy each image to the EVE VM, name the disk as below, then run
`/opt/unetlab/wrappers/unl_wrapper -a fixpermissions`.

| Image | Folder |
|---|---|
| VyOS | `/opt/unetlab/addons/qemu/vyos-<version>/virtioa.qcow2` |
| OPNsense | `/opt/unetlab/addons/qemu/linux-opnsense-<version>/virtioa.qcow2` |
| Windows Server | `/opt/unetlab/addons/qemu/winserver-<version>/sataa.qcow2` (SATA, so Windows boots without virtio drivers) |

## FortiGate (not on the Blue machine)

`FW-EDGE_FortiGate` belongs to Shaghaf's machine. If the team uses one of
Kareem's downloaded images:

- **Use FortiOS 7.0.12 (or 7.2.0).** Builds up to 7.2.0 boot with a built-in
  15-day evaluation and need no Fortinet account. Limits: 1 vCPU, 1 GB RAM,
  low encryption, HTTP-only GUI. `exe factoryreset2` restarts the 15 days and
  keeps the interface addresses.
- 7.2.1 and later (7.2.12, 7.4.12, 7.6.7, 7.6.8, 8.0.0) use the "permanent
  trial": the VM must log in to FortiCloud over the internet, and it allows
  only 3 interfaces, 3 firewall policies and 3 routes. `FW-EDGE` uses 4 ports
  (`port1` to `port4`), so this would break the topology.
- Folder: `/opt/unetlab/addons/qemu/fortinet-FGT-v7.0.12/virtioa.qcow2`.
  Some downloads name the disk `fortios.qcow2`: rename it.
- The eval GUI is HTTP only, so set Blue's FortiGate adapter to
  `base_url: "http://<FortiGate address>"` in `configs/soar/soar.yaml`.

## Joining the lab to Docker on kim

1. In VMware, add a host-only network (for example VMnet2, no DHCP) to the
   EVE-NG VM. In EVE it appears as a Cloud network (`pnet1`/Cloud1).
2. Give the Windows adapter for VMnet2 the SIEM address `10.10.40.10/24`.
3. In `blue/.env` set `BLUE_BIND_ADDR=10.10.40.10`, so Wazuh (1514, 1515,
   514/udp, 55000) listens where the lab expects the SIEM.
4. Link `CORE-SW Gi0/2` (the SIEM port) to Cloud1. Lab hosts' Wazuh agents
   and firewall syslog now reach the Docker SIEM.
5. Mirror CORE-SW's internal ports to a second Cloud network. The sensors need
   an interface on that network: set `SENSOR_NETWORK_MODE=host` and
   `SENSOR_IFACE` to it. This works where Docker runs on Linux next to the lab
   (Docker Engine on the EVE host). Docker Desktop cannot sniff a Windows
   adapter, so there use pcap replay (`telemetry.md`).

## RAM on a 16 GB PC

| What | RAM |
|---|---|
| Windows host | ~3 GB |
| Docker Desktop: Wazuh (indexer heap 1 GB) + console + watcher | ~4 GB |
| Ollama qwen2.5:3b (only while triaging) | ~2.5 GB |
| EVE VM: CORE-SW 0.5 + CTRL-BLUE 0.5 + FW-CORE 1 + DC-01 2.5 | about 4.5 GB, plus EVE itself |

That is over 16 GB with everything on. Cap WSL in `%UserProfile%\.wslconfig`
(`[wsl2]` then `memory=6GB`), and power on only the
nodes the current scenario needs. Docker Desktop needs Hyper-V and EVE's
nested KVM needs it off, so on one PC they are two different boots. Without Ollama the watcher still opens cases
and SOAR still proposes playbooks; only the LLM triage note is missing.
