# VPN — join the 3 EVE hosts into one lab (ZeroTier)

The VPN only bridges Layer 2; it carries the lab's **existing** subnets from the
`README.md` IP plan. No invented addressing — so nothing conflicts with the zone
model. Only the two segments that actually cross machines are bridged.

## Plan

| ZeroTier network | Carries (existing subnet) | Bridged on | EVE Cloud = pnet |
|------------------|---------------------------|------------|------------------|
| `ZT-INET` | Simulated internet `203.0.113.0/24` | Host A + Host B | Cloud1 = pnet1 |
| `ZT-CTRL` | Control plane (OOB) `192.168.100.0/24` | Host A + B + C | Cloud2 = pnet2 |

Everything else stays inside one host. SOC telemetry (syslog / WEF / NetFlow and
IDS alerts) rides `ZT-CTRL` to `SIEM`/`SOAR` on Host C — L3, reliable, no
cross-host packet mirror.

## Step 1 — Create the 2 ZeroTier networks  (browser, once)
At https://my.zerotier.com create `ZT-INET` and `ZT-CTRL`.
For each: Access Control = PRIVATE, IPv4 Auto-Assign = OFF (lab uses its own IPs).
Copy each NETWORK ID.

## Step 2 — Install ZeroTier  (ALL 3 EVE hosts, root)
```bash
curl -s https://install.zerotier.com | sudo bash
```

## Step 3 — Join  (per host, root)
```bash
# Host A  — joins BOTH
sudo zerotier-cli join <ZT-INET_ID>
sudo zerotier-cli join <ZT-CTRL_ID>

# Host B  — joins BOTH
sudo zerotier-cli join <ZT-INET_ID>
sudo zerotier-cli join <ZT-CTRL_ID>

# Host C  — joins CTRL only
sudo zerotier-cli join <ZT-CTRL_ID>
```

## Step 4 — Authorize + enable bridging  (browser, once)
In each network: tick **Auth** for its members, and **Allow Ethernet Bridging
(Active Bridge)** for each member.

## Step 5 — Bridge each ZT iface into its pnet  (per host, root)
```bash
# find each network's interface name
zerotier-cli get <ZT-INET_ID> portDeviceName     # e.g. ztabc1234
zerotier-cli get <ZT-CTRL_ID> portDeviceName

# Host A + Host B:
sudo ip link set $(zerotier-cli get <ZT-INET_ID> portDeviceName) master pnet1
# Host A + Host B + Host C:
sudo ip link set $(zerotier-cli get <ZT-CTRL_ID> portDeviceName) master pnet2
```

## Step 6 — Persist across reboot  (per host, root)
Keep only the line(s) for the networks that host joined.
```bash
sudo tee /usr/local/bin/zt-bridge.sh >/dev/null <<'EOF'
#!/bin/bash
sleep 25
IF=$(zerotier-cli get <ZT-INET_ID> portDeviceName 2>/dev/null); [ -n "$IF" ] && brctl addif pnet1 "$IF" 2>/dev/null
IF=$(zerotier-cli get <ZT-CTRL_ID> portDeviceName 2>/dev/null); [ -n "$IF" ] && brctl addif pnet2 "$IF" 2>/dev/null
EOF
sudo chmod +x /usr/local/bin/zt-bridge.sh
( sudo crontab -l 2>/dev/null; echo "@reboot /usr/local/bin/zt-bridge.sh" ) | sudo crontab -
```

## Step 7 — In EVE  (each host's lab)
- Connect the simulated-internet link to **Cloud1** (pnet1).
- Connect the control-plane link to **Cloud2** (pnet2).
- Keep node IPs from the `README.md` plan: `203.0.113.x` on the edge,
  `192.168.100.x` on the control plane.

## Step 8 — Verify
```bash
brctl show pnet1    # ZT-INET iface present (Host A / B)
brctl show pnet2    # ZT-CTRL iface present (all hosts)
# from RED-EXT-01 (Host B) ping FortiGate's outside IP on 203.0.113.x (Host A)
# from ORCH-01   (Host C) ping FW-CTRL on 192.168.100.x (Host A)
```
