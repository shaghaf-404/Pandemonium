# Red host (Host B) — EVE-NG setup runbook

Your part of the 3-host lab (see `host-assignment.md`): the Kali nodes
`RED-EXT-01`, `SIM-EXT`, `CTRL-RED`, `RED-OPS-01`, plus the Pandemonium Red
Docker stack (`red`, `sim-ext`, `web-01`, `ai-01`). Host A runs the target
environment; Host C runs Blue + GRC. Only two segments cross machines, over the
ZeroTier VPN.

Legend:  🖐️ manual (EVE GUI / browser / coordinate with team)   ⌨️ run on your Linux host

## 0. Prerequisites 🖐️
- Linux host with **KVM/libvirt** and **Docker** (you have both).
- **EVE-NG** running as a KVM guest on this host.
- A **Kali** qemu image installed in EVE (template: linux qemu) — see `node-images.md`.
- The shared **`topology/Pandemonium.unl`** imported into EVE (same file across all 3 hosts).
- From the team: the **two ZeroTier network IDs** (`ZT-INET`, `ZT-CTRL`) — one person creates them once (VPN doc, Step 1).

## 1. Create the two Docker↔EVE bridges ⌨️
These are the libvirt networks that carry the sim-internet and DMZ segments. No IP/DHCP/NAT.
```bash
sudo /home/shagh404/Pandemonium/lab/eve-ng/net/setup-red-bridges.sh
```
Creates `br-pdm-inet` (203.0.113.0/24) and `br-pdm-dmz` (172.16.10.0/24).

## 2. Attach the bridges to the EVE VM, map to pnets 🖐️
```bash
virsh list --all                       # find the EVE VM's domain name
virsh attach-interface <EVE_VM> --type network --source pdm-internet --model virtio --mac 52:54:00:70:64:05 --live --config
virsh attach-interface <EVE_VM> --type network --source pdm-dmz      --model virtio --mac 52:54:00:70:64:06 --live --config
```
Then **inside EVE** (console): map the `:05` card → **pnet5**, the `:06` card → **pnet6**,
matching **by MAC, not by name**. Set `bridge_ports none` for pnet3–pnet6 in
`/etc/network/interfaces` and attach the cards from a boot script, or after a
reboot the sim-internet card drifts into the VPN (pnet3). (Details: `docker-eve-bridge.md`.)

## 3. Topology in EVE 🖐️
- Import `topology/Pandemonium.unl` (if not already).
- Your nodes `RED-EXT-01`, `SIM-EXT`, `CTRL-RED`, `RED-OPS-01` → Kali image.
- Connect Cloud **DOCKER-INTERNET → pnet5**, Cloud **DOCKER-DMZ → pnet6**.
- Connect the sim-internet link → **Cloud1 (pnet1)**, the control-plane link → **Cloud2 (pnet2)** (these are the VPN clouds).

## 4. Start the Red Docker stack ⌨️
If the standalone lab is up, stop it first (networks differ; volumes are kept):
```bash
cd /home/shagh404/Pandemonium && docker compose down
docker compose -f docker-compose.yml -f lab/eve-ng/compose.eve.yaml up -d
```
Brings up `red` (203.0.113.10), `sim-ext` (203.0.113.20), `web-01` (172.16.10.10),
`ai-01` (172.16.10.20). (`app-01`/`book-01` run on the servers host — Host A/Blue.)

## 5. ZeroTier VPN — Host B joins BOTH networks 🖐️⌨️
```bash
curl -s https://install.zerotier.com | sudo bash
sudo zerotier-cli join <ZT-INET_ID>
sudo zerotier-cli join <ZT-CTRL_ID>
```
🖐️ In my.zerotier.com: tick **Auth** + **Allow Ethernet Bridging** for this host in both networks.
```bash
sudo ip link set $(zerotier-cli get <ZT-INET_ID> portDeviceName) master pnet1
sudo ip link set $(zerotier-cli get <ZT-CTRL_ID> portDeviceName) master pnet2
```
Persist across reboot: see `pandemonium_vpn_setup.md`, Step 6.

## 6. Verify ⌨️
```bash
brctl show pnet1        # ZT-INET iface present
brctl show pnet2        # ZT-CTRL iface present
docker compose -f docker-compose.yml -f lab/eve-ng/compose.eve.yaml ps
```
🖐️ From `RED-EXT-01` in EVE, ping the FortiGate outside IP on `203.0.113.x` (Host A).

## 7. Run the tool
From a Red Kali node: `pip install pandemonium-red` → `pandemo`, then attack the
EVE victims. Commands: `red-eve-demo.md`.

---
## Fast alternative — run the WHOLE project on one machine (no EVE) ⌨️
To confirm everything works end-to-end together before the multi-host EVE setup:
```bash
cd /home/shagh404/Pandemonium
cp .env.example .env            # first time only
docker compose up -d --build                        # Red + GRC + lab targets
docker compose --profile blue --profile soc up -d   # add Blue
```
Self-contained on `127.0.0.1`. Good for a team rehearsal / verifying the pieces
fit before wiring EVE.
