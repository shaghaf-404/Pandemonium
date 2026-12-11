# Node Images / EVE-NG Templates

Images to prepare for each node, with the EVE-NG template type and a rough RAM
estimate. Nodes marked **(heavy)** drive the host-assignment split.

| Node | Recommended image | EVE template | ~RAM |
|------|-------------------|--------------|------|
| `FW-EDGE_FortiGate` | FortiGate-VM64-KVM | `fortinet` | 1–2 GB |
| `FW-CORE` | pfSense or OPNsense (free) | linux qemu / `pfsense` | 1 GB |
| `FW-CTRL` | pfSense or OPNsense (free) | linux qemu / `pfsense` | 1 GB |
| `INET-RTR` | Cisco vIOS (IOSv) or CSR1000v | `vios` | 0.5–1 GB |
| `CORE-SW` | **Cisco vIOS-L2** (needed for SPAN) | `viosl2` | ~1 GB |
| `CTRL-GRC` / `CTRL-RED` / `CTRL-BLUE` | Cisco vIOS | `vios` | 0.5 GB each |
| `DC-01` | Windows Server 2019/2022 (AD DC) **(heavy)** | `winserver` | 4 GB |
| `AI-01` | Ubuntu + LLM/RAG app (Ollama/LocalAI + vector DB) **(heavy)** | linux qemu | 4–8 GB+ |
| `WEB-01` | Ubuntu + vulnerable web app (DVWA / Juice Shop) | linux qemu | 1–2 GB |
| `APP-01` | Ubuntu + API / business-logic app (IDOR / GraphQL / JWT) | linux qemu | 1–2 GB |
| `JUMP-01` | Ubuntu (pivot host) | linux qemu | 1 GB |
| `WS-01` / `WS-02` | Windows 10/11 | `win` | 2–4 GB each |
| `SIEM` | Ubuntu + Wazuh or Elastic **(heavy)** | linux qemu | 4–8 GB |
| `IDS` | Ubuntu + Suricata / Zeek | linux qemu | 2 GB |
| `SOAR` | Ubuntu + Shuffle or TheHive+Cortex | linux qemu | 2–4 GB |
| `GRC-01` | Ubuntu (GRC / reporting console) | linux qemu | 2 GB |
| `ORCH-01` | Ubuntu (orchestrator = coach) | linux qemu | 2 GB |
| `RED-OPS-01` / `RED-EXT-01` / `SIM-EXT` | Kali Linux | linux qemu (kali) | 2–4 GB each |
| `BLUE-SOC-01` | Ubuntu / Kali Purple (SOC console) | linux qemu | 2 GB |

## RAM tip

If RAM is tight, run the Ubuntu-based services (`WEB-01`, `APP-01`, `SIEM`,
`SOAR`, `IDS`) as **Docker nodes** in EVE instead of full VMs — much lighter
than full qemu guests.

## Heavy-node placement

- **Host A** carries the Windows guests (DC + WS) and `AI-01`.
- **Host C** carries `SIEM` / `SOAR` / `IDS`.
- **Host B** is the lightest (3× Kali).
