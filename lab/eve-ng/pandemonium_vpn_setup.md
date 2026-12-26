# VPN — join the 3 EVE hosts into one lab (ZeroTier)

The VPN only bridges Layer 2; it carries the lab's **existing** subnets from the
`README.md` IP plan. No invented addressing — so nothing conflicts with the zone
model. Only the two segments that actually cross machines are bridged.

> **Corrected pnet mapping (2026-12-26).** An earlier version of this page bridged
> the ZeroTier interfaces into `pnet1` / `pnet2`. That was wrong: per
> `topology.md`, `docker-eve-bridge.md` and `blue-lab-notes.md`, **`pnet1` is
> `DOCKER-GRC` and `pnet2` is `DOCKER-RED`** (container clouds, not the VPN). The
> VPN segments are **`pnet3` (VPN-FABRIC = control plane)** and **`pnet5`
> (DOCKER-INTERNET = simulated internet)**. `blue-lab-notes.md` confirms ZeroTier
> on the running host is **bridged into `pnet3`**, and the current working setup
> carries **only the control plane** over the VPN.

## Plan

| ZeroTier network | Carries (existing subnet) | Bridged on | EVE Cloud = pnet |
|------------------|---------------------------|------------|------------------|
| `ZT-CTRL` | Control plane (OOB) `192.168.100.0/24` | Host A + B + C | VPN-FABRIC = **pnet3** |
| `ZT-INET` *(optional)* | Simulated internet `203.0.113.0/24` | Host A + Host B | DOCKER-INTERNET = **pnet5** |

Everything else stays inside one host. SOC telemetry (syslog / WEF / NetFlow and
IDS alerts) rides `ZT-CTRL` to `SIEM`/`SOAR` on Host C — L3, reliable, no
cross-host packet mirror.

> **Two gotchas that make a working VPN look broken:**
> 1. **No ZeroTier IP is expected.** Because *IPv4 Auto-Assign is OFF*, ZeroTier
>    assigns **no** address — the ZT interface is a pure L2 bridge and the real
>    IP (`192.168.100.x` / `203.0.113.x`) lives on the EVE node, not on ZeroTier.
>    `zerotier-cli listnetworks` showing status `OK` with an empty IP is correct.
>    A status of `ACCESS_DENIED` means the member is not authorized yet (fix it in
>    Step 4); `REQUESTING_CONFIGURATION` / `NOT_FOUND` means a wrong network ID.
> 2. **Only ping is answered across the VPN.** `FW-CTRL` blocks non-ICMP, so test
>    cross-host reachability with **ping** to `192.168.100.x`, not SSH/HTTP.

## Step 1 — Create the ZeroTier network(s)  (browser, once)
At https://my.zerotier.com create `ZT-CTRL` (and `ZT-INET` only if you still
bridge the simulated internet across hosts).
For each: Access Control = PRIVATE, IPv4 Auto-Assign = OFF (lab uses its own IPs).
Copy each NETWORK ID.

## Step 2 — Install ZeroTier  (ALL 3 EVE hosts, root)
```bash
curl -s https://install.zerotier.com | sudo bash
```

## Step 3 — Join  (per host, root)
```bash
# Host A  — joins BOTH (CTRL always; INET only if used)
sudo zerotier-cli join <ZT-CTRL_ID>
sudo zerotier-cli join <ZT-INET_ID>

# Host B  — joins BOTH (CTRL always; INET only if used)
sudo zerotier-cli join <ZT-CTRL_ID>
sudo zerotier-cli join <ZT-INET_ID>

# Host C  — joins CTRL only
sudo zerotier-cli join <ZT-CTRL_ID>
```

## Step 4 — Authorize + enable bridging  (browser, once)
In each network, **the network owner** must, for every member:
tick **Auth**, and tick **Allow Ethernet Bridging (Active Bridge)**.
Without *Allow Ethernet Bridging* the lab's own-subnet frames never cross — the
single most common reason the VPN "doesn't work".

## Step 5 — Bridge each ZT iface into its pnet  (per host, root)
```bash
# find each network's interface name
zerotier-cli get <ZT-CTRL_ID> portDeviceName     # e.g. ztabc1234
zerotier-cli get <ZT-INET_ID> portDeviceName

# control plane — Host A + Host B + Host C:
sudo ip link set $(zerotier-cli get <ZT-CTRL_ID> portDeviceName) master pnet3
# simulated internet (only if used) — Host A + Host B:
sudo ip link set $(zerotier-cli get <ZT-INET_ID> portDeviceName) master pnet5
```

## Step 6 — Persist across reboot  (per host, root)
Keep only the line(s) for the networks that host joined.
```bash
sudo tee /usr/local/bin/zt-bridge.sh >/dev/null <<'EOF'
#!/bin/bash
sleep 25
IF=$(zerotier-cli get <ZT-CTRL_ID> portDeviceName 2>/dev/null); [ -n "$IF" ] && brctl addif pnet3 "$IF" 2>/dev/null
IF=$(zerotier-cli get <ZT-INET_ID> portDeviceName 2>/dev/null); [ -n "$IF" ] && brctl addif pnet5 "$IF" 2>/dev/null
EOF
sudo chmod +x /usr/local/bin/zt-bridge.sh
( sudo crontab -l 2>/dev/null; echo "@reboot /usr/local/bin/zt-bridge.sh" ) | sudo crontab -
```

## Step 7 — In EVE  (each host's lab)
- Connect the control-plane link to the **VPN-FABRIC** Cloud (**pnet3**).
- Connect the simulated-internet link (if used) to the **DOCKER-INTERNET** Cloud (**pnet5**).
- Keep node IPs from the `README.md` plan: `203.0.113.x` on the edge,
  `192.168.100.x` on the control plane.

## Step 8 — Verify
```bash
sudo zerotier-cli listnetworks   # status OK (empty IP is fine; see gotcha #1)
brctl show pnet3    # ZT-CTRL iface present (all hosts)
brctl show pnet5    # ZT-INET iface present (Host A / B, only if used)
# ping only (see gotcha #2):
# from ORCH-01 / CTRL-* (Host C) ping FW-CTRL / CTRL-* on 192.168.100.x (Host A/B)
# from RED-EXT-01 (Host B) ping the edge on 203.0.113.x (Host A), only if ZT-INET is used
```
