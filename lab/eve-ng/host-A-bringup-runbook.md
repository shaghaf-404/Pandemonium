# Host A bring-up runbook — edge + victims

**For:** Host A owner (person 1) — the target environment.
**Why:** From Host B (Red), the attacker `SIM-EXT` (`203.0.113.20`) **reaches the edge
`INET-RTR` (`203.0.113.1`) but nothing behind it.** Every victim is dark. The break is
*inside Host A*: forwarding, firewall, bridging, or the victims themselves.

## Symptom (measured from Host B / SIM-EXT)

```
traceroute 172.16.10.10
 1  203.0.113.1      <- INET-RTR replies (edge ingress OK)
 2  * * *            <- dies here: no forwarding inward
```

| Victim | Address | From SIM-EXT |
|---|---|---|
| WEB-01  | `172.16.10.10:3000` | ❌ 000 |
| AI-01   | `172.16.10.20:80`   | ❌ 000 |
| APP-01  | `10.10.30.20:80`    | ❌ 000 |
| APP-01-API | `10.10.30.20:8090` | ❌ 000 |
| BOOK-01 | `10.10.30.21:80`    | ❌ 000 |
| DC-01   | `10.10.30.10`       | ❌ ping fail |

Zones: DMZ `172.16.10.0/24` · Servers `10.10.30.0/24` · Users `10.10.20.0/24` ·
sim-internet `203.0.113.0/24`. Attacker source = `203.0.113.20`.

Work top-down. After **each** step, re-run the one-liner in "Re-test" below.

---

## Step 1 — Are the victims actually up? (test locally on Host A first)

This isolates "container/guest down" from "routing broken". Run **on Host A**:

```bash
# Docker victims (from your repo root on Host A)
docker compose ps
docker compose up -d web-01 ai-01 app-01 app-01-api book-01
docker compose ps        # all should be "running"/"healthy"
```

```bash
# Hit each victim from Host A itself — bypasses the edge entirely
curl -s -m5 -o /dev/null -w "web-01  %{http_code}\n" http://172.16.10.10:3000/
curl -s -m5 -o /dev/null -w "ai-01   %{http_code}\n" http://172.16.10.20/
curl -s -m5 -o /dev/null -w "app-01  %{http_code}\n" http://10.10.30.20/
curl -s -m5 -o /dev/null -w "book-01 %{http_code}\n" http://10.10.30.21/
```

- **Local curl fails too** → the victims (or their Docker↔EVE bridging) are the problem; stay in Step 1 / go to Step 4.
- **Local curl works, but SIM-EXT still can't** → victims are fine; the break is routing/firewall → Steps 2–3.

EVE guests (`DC-01`, `WS-01`, `WS-02`, `JUMP-01`, `IDS`): confirm they're **powered on** in EVE.

---

## Step 2 — Is INET-RTR forwarding inward (and back)?

On `INET-RTR` (adapt to its OS — Linux/VyOS shown):

```bash
# 1) IP forwarding ON
sysctl net.ipv4.ip_forward          # must be 1
sysctl -w net.ipv4.ip_forward=1     # if not

# 2) Routes toward the internal zones (via FW-CORE / next hop)
ip route | grep -E '172.16.10|10.10.30|10.10.20'

# 3) RETURN route to the attacker subnet  (most common miss)
ip route get 203.0.113.20           # must resolve out the sim-internet side
```

The reply path matters as much as the forward path: if INET-RTR (or FW-CORE) has no
route back to `203.0.113.0/24`, requests arrive but answers never return → exactly the
`* * *` you see.

---

## Step 3 — Do FW-EDGE (FortiGate) and FW-CORE permit the traffic?

Need policies allowing **sim-internet → DMZ** and **sim-internet → Servers**:

- `src 203.0.113.0/24` → `dst 172.16.10.0/24` (WEB-01, AI-01) — allow
- `src 203.0.113.0/24` → `dst 10.10.30.0/24` (APP-01, BOOK-01, DC-01) — allow

FortiGate quick checks:

```
get router info routing-table all          # routes present?
diagnose sniffer packet any 'host 203.0.113.20' 4   # do packets even arrive / leave?
execute log filter ... / show firewall policy        # is a policy dropping them?
```

A **silent drop** (no reject) looks identical to "no route" from the attacker side — the
sniffer tells you whether packets reach FW-EDGE and where they stop.

---

## Step 4 — Docker ↔ EVE bridging (if Step 1 local curl failed)

The compose target networks are `internal: true`, so by default Docker isolates them.
For EVE's `DOCKER-DMZ` / `DOCKER-APP` cloud nodes to reach the containers, the DMZ/servers
segments must be bridged to Host A's EVE `pnetX` the same way Host B bridges its segments
(see [`net/setup-red-bridges.sh`](net/setup-red-bridges.sh) and
[`red-host-setup.md`](red-host-setup.md) for the pattern: define a libvirt bridge, attach
it to the EVE VM, map the NIC to `pnetX` **by MAC**, and point the compose network at that
bridge instead of `internal`).

Confirm:
- Each victim container is attached to the bridge that the matching `DOCKER-*` cloud node uses.
- `CORE-SW` / `FW-CORE` have an interface on each zone bridge.

---

## Re-test (hand back to Red)

After any fix, have Red re-run this from Host B (or ping the Red lead):

```bash
# from SIM-EXT (203.0.113.20) on Host B
for u in http://172.16.10.10:3000 http://172.16.10.20 http://10.10.30.20 http://10.10.30.21; do
  curl -s -m5 -o /dev/null -w "$u  %{http_code}\n" "$u"
done
traceroute -n -m8 172.16.10.10
```

**Done when** the victims return real HTTP codes (200/40x/50x — anything but `000`) and the
traceroute passes hop 1. Then Red can run a real `pandemo` engagement against them and
publish verified findings to GRC (`192.168.100.40:8877`).
