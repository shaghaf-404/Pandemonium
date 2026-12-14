# Image downloads — who downloads what

Each person downloads only the images for the nodes on **their own machine** —
not the whole set. You download an image once and reuse it for every node of that
type (one Ubuntu image serves several Linux nodes).

Most images are in the community repo
[hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG)
— the image **passwords** are in its two "EVE-NG … Passwords" PDF files. Kali and
pfSense come from their official sites.

## The split (balanced, ~17–20 GB each)

The target enterprise is heavy, so it is spread across the three machines instead
of piled on one. Detection is agent-based (Wazuh agents → SIEM over the control
plane), so target VMs work wherever they run; the IDS keeps a local SPAN on
`CORE-SW`, which sits with it on the Blue machine. See `host-assignment.md`.

---

## Shaghaf — RED machine
Nodes: `RED-EXT-01`, `SIM-EXT`, `RED-OPS-01`, `CTRL-RED`, `FW-EDGE_FortiGate`, `INET-RTR`, `WEB-01`, `APP-01`

| Image | Used by | Download |
|-------|---------|----------|
| Kali Linux | RED-EXT-01, SIM-EXT, RED-OPS-01 | [kali.org](https://www.kali.org/get-kali/#kali-virtual-machines) |
| Cisco vIOS (router) | CTRL-RED, INET-RTR | [repo › Cisco vIOS](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG#cisco-vios) |
| FortiGate VM | FW-EDGE_FortiGate | [repo › Fortinet](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG#fortinet) |
| Ubuntu (+ DVWA / Juice Shop, API app) | WEB-01, APP-01 | [repo › Eve-NG-Linux](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG#eve-ng-linux) |

## Kareem — BLUE machine
Nodes: `SIEM`, `IDS`, `SOAR`, `BLUE-SOC-01`, `CTRL-BLUE`, `CORE-SW`, `FW-CORE`, `DC-01`

| Image | Used by | Download |
|-------|---------|----------|
| Ubuntu (+ Wazuh, Suricata, Shuffle) | SIEM, IDS, SOAR, BLUE-SOC-01 | [repo › Eve-NG-Linux](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG#eve-ng-linux) · SIEM alt: [AlienVault OSSIM](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG#alienvault-cybersecurity-ossim) |
| Cisco vIOS (router) | CTRL-BLUE | [repo › Cisco vIOS](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG#cisco-vios) |
| Cisco L2 switch (IOL-L2 / vIOS-L2) | CORE-SW | [repo › Cisco Switches](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG#cisco-switches) |
| pfSense / OPNsense | FW-CORE | [pfsense.org](https://www.pfsense.org/download/) |
| Windows Server 2019/2022 | DC-01 | [repo › Windows](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG#windows) |

## ALsafy — GRC machine
Nodes: `CTRL-GRC`, `GRC-01`, `ORCH-01`, `FW-CTRL`, `AI-01`, `JUMP-01`, `WS-01`, `WS-02`

| Image | Used by | Download |
|-------|---------|----------|
| Cisco vIOS (router) | CTRL-GRC | [repo › Cisco vIOS](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG#cisco-vios) |
| Ubuntu (+ LLM / RAG app) | GRC-01, ORCH-01, AI-01, JUMP-01 | [repo › Eve-NG-Linux](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG#eve-ng-linux) |
| pfSense / OPNsense | FW-CTRL | [pfsense.org](https://www.pfsense.org/download/) |
| Windows 10 / 11 | WS-01, WS-02 | [repo › Windows](https://github.com/hegdepavankumar/Cisco-Images-for-GNS3-and-EVE-NG#windows) |

---

## Shared images

All three download **Cisco vIOS** (each has a `CTRL-*` or `INET-RTR` router) and
**Ubuntu** (each has Linux nodes). Windows is only on Karim (`DC-01`) and Safi
(`WS-01/02`). Each machine downloads its own copy.

## If a machine is still too heavy

Cut RAM instead of adding machines:
- Run the Linux services (WEB, APP, AI, SIEM, SOAR, IDS) as **Docker nodes** in EVE — far lighter than full VMs.
- Use a **small LLM** (1–3B) or a mock RAG app for `AI-01`.
- Power on only the nodes you need for the current test, not all at once.
