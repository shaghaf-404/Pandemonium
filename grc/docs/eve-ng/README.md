# GRC in the EVE-NG lab

EVE-NG holds network devices and victim endpoints only. GRC and its local model server run from Docker Compose, outside
EVE-NG, as the course requires. This page records how the GRC side was connected on 2026-12-25 and what was tested.
The team's full design is in [`lab/eve-ng/`](../../../lab/eve-ng/topology.md); nothing there was changed.

```text
JUMP-01 (VLAN 99) --+
                    +-- CORE-SW --- FW-CTRL --- CTRL-GRC --- Docker machine: GRC, tcp/8765
WS-02   (VLAN 20) --+                  |
                                       +-- VPN to the teammates' hosts (not tested)
```

## Devices and addresses

| Device | Runs in | Interface | Address |
|---|---|---|---|
| GRC (Docker Compose) | Docker machine | ens34 | 10.10.98.20/24, port 8765 |
| CTRL-GRC (VyOS) | EVE-NG | eth0, towards Docker | 10.10.98.1/24 |
| CTRL-GRC (VyOS) | EVE-NG | eth2, towards FW-CTRL | 192.168.100.40/24 |
| FW-CTRL (VyOS, in place of OPNsense) | EVE-NG | br0 | 192.168.100.41/24 |
| CORE-SW (VyOS, local copy of the team switch) | EVE-NG | eth9 / br0.99 | 192.168.100.44/24 / 10.10.99.4/24 |
| JUMP-01 (Ubuntu) | EVE-NG | first card | 10.10.99.10/24 |
| WS-02 (Ubuntu) | EVE-NG | first card | 10.10.20.22/24 |

CTRL-GRC forwards only tcp/8765 from 192.168.100.40 to GRC. FW-CTRL passes only that port, ICMP and ARP, and drops and
logs the rest. Clients inside the lab open `http://192.168.100.40:8765`.

## Test results, 2026-12-25

The tests marked with a picture were repeated and captured on 2026-12-26, after another restart of the nodes.

| Test | Result | SRS | Picture |
|---|---|---|---|
| CTRL-GRC pings the Docker machine and requests GRC | HTTP 200 | M01 | [CTRL-GRC](screenshots/eve_ctrl_grc_to_docker.png) |
| CORE-SW requests `192.168.100.40:8765` through FW-CTRL | HTTP 200 | M01 | [CORE-SW](screenshots/eve_core_sw_grc_200_and_8080_blocked.png) |
| CORE-SW requests port 8080 on the same address | Timed out: blocked | M01 | Same picture; [rules and counters](screenshots/eve_fw_ctrl_rules.png) |
| FW-CTRL and CTRL-GRC restarted, both requests repeated | GRC answers, 8080 still blocked | M01 | Same picture, taken after a restart |
| JUMP-01 pings CORE-SW on VLAN 99 | Reply | Lab | [JUMP-01](screenshots/eve_jump_01_ping.png) |
| WS-02 learned on VLAN 20, JUMP-01 on VLAN 99 | As designed | Lab | [Port VLANs](screenshots/eve_core_sw_vlans.png) |
| WS-02 to JUMP-01 | No connection. The gateway FW-CORE is absent, so nothing routes between the VLANs. This is not proof of a firewall rule | Lab | [WS-02](screenshots/eve_ws_02_isolated.png) |
| Frames sent on the trunk are copied to the IDS port | Copied | Lab | None |

Pictures are cropped, not edited. The running configurations are also shown: [FW-CTRL](screenshots/eve_fw_ctrl_config.png) and
[CTRL-GRC](screenshots/eve_ctrl_grc_nat_config.png).

![The lab. A triangle marks a running node: FW-CTRL, CTRL-GRC, CORE-SW, JUMP-01 and WS-02](screenshots/eve_topology_running.png)

Five of the twelve nodes run on this host. The others belong to the Red and Blue hosts and are off here.

## Not tested

- The VPN to Blue's host: 192.168.100.30 did not answer on 2026-12-25 or 2026-12-26. No Red or Blue record crossed this network.
- OPNsense as FW-CTRL, FW-CORE, DC-01, WS-01 and a Windows WS-02: no images on this host.
- The IDS containers receiving the mirrored traffic, and a restart of the whole EVE host.
- `join-lab.sh` in its present form on the real Docker machine. Its checks, backup and rollback were tested with stand-ins for the
  network commands (`grc/tests/test_join_lab.py`).

## Security notes

- The lab link is plain HTTP. Use it only inside the lab and its VPN, never on another network.
- `join-lab.sh` publishes GRC on the lab address only when people and services must sign in. Findings and incidents then need
  the Red or Blue service token ([setup](../GRC_Service_Authentication.md)). FW-CTRL and CTRL-GRC limit the port, not the sender.
- A token sent over plain HTTP can be read by anyone who can capture lab traffic, including on the IDS mirror port. Replace the
  tokens after a shared exercise.
- The version tested on 2026-12-25 and 2026-12-26 still accepted findings and incidents without a token. The service tokens and
  the new `join-lab.sh` were tested outside EVE-NG only.

## Repeat it

1. On the Docker machine run `bash grc/setup-demo.sh`, then `bash grc/docs/eve-ng/join-lab.sh`. The second command only checks
   and prints the plan. Read it, then run the same command with `--apply`. It uses `sudo`, writes one netplan file for the second
   card and refuses the card that carries the default route or your SSH session. Repeat it after each `setup-demo.sh`.
   `--rollback` restores the saved network file and publishes GRC on the Docker machine only. The state before the change is
   in `~/.grc-lab/network-before.txt`. Keep a console window of the virtual machine open the first time.
2. Connect the Docker machine's second card and EVE's `pnet1` to the same host-only network.
3. Start CTRL-GRC, FW-CTRL and CORE-SW in EVE-NG and enter the lines in [`configs/`](configs/) in configuration mode, then
   `commit` and `save`.
4. From CORE-SW run `curl -m 5 -o /dev/null -w "%{http_code}\n" http://192.168.100.40:8765/api/v1/health` (expect 200) and the
   same with port 8080 (expect a timeout).
