#!/bin/bash
# Team VPN for the lab: ./vpn.sh on | off | check
# "on" plugs EVE's VPN card in only after CTRL-BLUE's guard is active AND was tested from the VPN side with the card still out.
H=$(cd "$(dirname "$0")" && pwd); cd "$H" || exit 1
[ -f lab.env ] && . ./lab.env; TOOLS=${VPN_TOOLS:?folder with vpn_try.sh, which is not in the repo}
eve() { ./lab.sh ssh "$@"; }
ctrl() { timeout 40 ssh -F vm/lab_cfg ctrl-team "$@"; }
stop() { printf 'VPN STAYS OFF: %s\n' "$1"; ./lab.sh vpn-off | tail -1; exit 1; }
# eth1 (VPN): ping in, everything else dropped, nothing forwarded; the same for IPv6
guard_ok() {
  ctrl 'sudo nft -s list ruleset' 2>/dev/null | python3 -I -c '
import re,sys
fam=chain=None; seen={}
for l in sys.stdin:
    l=l.strip()
    m=re.match(r"table (\S+) (\S+)",l)
    if m: fam=m.group(1)
    m=re.match(r"chain (\S+) \{",l)
    if m: chain=m.group(1)
    if "eth1" in l: seen.setdefault((fam,"fwd" if "FORWARD" in chain.upper() else "in" if "INPUT" in chain.upper() else chain),[]).append(l)
def last_drop(k): return any("drop" in x and "accept" not in x for x in seen.get(k,[]))
def accepts(k): return [x for x in seen.get(k,[]) if "accept" in x]
ok=all(last_drop(k) for k in [("ip","in"),("ip","fwd"),("ip6","in"),("ip6","fwd")])
ok=ok and all("icmp" in x for x in accepts(("ip","in"))) and not any(accepts(k) for k in [("ip","fwd"),("ip6","in"),("ip6","fwd")])
print("guard rules on eth1:", sum(map(len,seen.values()))); sys.exit(0 if ok else 1)'
}
# EVE itself: no address on the VPN card or its bridge, and its own drop rules are there
host_ok() { eve 'bash -s' <<'E'
b=0; for i in pnet3 $(ls /sys/class/net | grep ^zt); do [ -z "$(ip -br addr show $i | awk '{$1=$2="";print}' | tr -d ' ')" ] || { echo "EVE has an address on $i"; b=1; }; done
iptables -C INPUT -i pnet3 -j DROP && iptables -C FORWARD -i pnet3 ! -o pnet3 -j DROP && iptables -C FORWARD -o pnet3 ! -i pnet3 -j DROP || { echo "EVE's own drop rules are missing"; b=1; }
[ $b = 0 ] && echo "EVE itself has no address on the VPN"; exit $b
E
}
# A temporary test computer on the VPN side of CTRL-BLUE. Only used while the real card is unplugged.
side_test() { eve 'bash -s' <<'E'
ls /sys/class/net/pnet3/brif | grep -q ^zt && { echo "the card is plugged in, test skipped"; exit 1; }
c() { ip netns del vpntest 2>/dev/null; ip link del vpnt0 2>/dev/null; }; trap c EXIT; c
ip netns add vpntest; ip link add vpnt0 type veth peer name vpnt1; ip link set vpnt1 netns vpntest; ip link set vpnt0 master pnet3 up
N="ip netns exec vpntest"; $N ip addr add 192.168.100.250/24 dev vpnt1; $N ip link set vpnt1 up; $N ip link set lo up; $N ip route add 10.10.0.0/16 via 192.168.100.30; sleep 3; b=0
$N ping -c2 -W2 192.168.100.30 >/dev/null && echo "ping to CTRL-BLUE: answers" || { echo "ping to CTRL-BLUE: no answer"; b=1; }
for p in 22 23 53 80 161 179 443 830 8080 8443; do $N timeout 2 nc -z -w1 192.168.100.30 $p 2>/dev/null && { echo "port $p is OPEN"; b=1; }; done
L6=fe80::5200:ff:fe15:1; for p in 22 443; do $N timeout 2 nc -6 -z -w1 "$L6%vpnt1" $p 2>/dev/null && { echo "IPv6 port $p is OPEN"; b=1; }; done
for h in 10.10.40.10 10.10.40.1 10.10.99.1 10.10.30.10 10.10.20.21; do $N ping -c1 -W1 $h >/dev/null 2>&1 && { echo "lab address $h is REACHABLE"; b=1; }; done
$N timeout 2 nc -z -w1 10.10.40.30 22 2>/dev/null && { echo "CTRL-BLUE's SOC address accepts SSH"; b=1; }
[ $b = 0 ] && echo "from the VPN side only ping answers, and the lab can't be reached"; exit $b
E
}
case "$1" in
on)
  eve 'ls /sys/class/net/pnet3/brif | grep -q ^zt' && { echo "The VPN card is already plugged in"; exec "$0" check; }
  for i in $(seq 30); do ctrl true 2>/dev/null && break; sleep 4; [ $i = 30 ] && stop "CTRL-BLUE does not answer"; done
  guard_ok >/dev/null || for i in 1 2 3 4; do
    { echo 'source /opt/vyatta/etc/functions/script-template'; echo configure; grep -v '^#' vm/ctrl_blue_guard.vy; echo 'commit && echo GUARD ON'; echo 'exit discard'; echo exit; } |
      ctrl 'cat > /tmp/g.sh; sg vyattacfg -c "vbash /tmp/g.sh"; rm -f /tmp/g.sh' 2>&1 | grep -E 'GUARD ON|rror|ailed'
    guard_ok >/dev/null && break; sleep 4; done
  guard_ok || stop "CTRL-BLUE's guard is not active"
  host_ok || stop "EVE itself is not separate from the VPN"
  side_test || stop "the test from the VPN side failed"
  eve 'bash -s up' < "$TOOLS/vpn_try.sh" 2>&1 | grep -E 'STOP' && stop "ZeroTier is not ready"
  eve 'ls /sys/class/net/pnet3/brif | grep -q ^zt' || stop "the card could not be plugged in"
  { guard_ok >/dev/null && host_ok; } || stop "a check failed after plugging in"
  echo "VPN card plugged in"; exec "$0" check ;;
off) ./lab.sh vpn-off ;;
check)
  eve 'zerotier-cli listnetworks | tail -n +2 | awk "{print \"ZeroTier:\",\$4,\$(NF-3)}"; ls /sys/class/net/pnet3/brif | grep -q ^zt && echo "VPN card: plugged into the lab" || echo "VPN card: unplugged"'
  guard_ok && echo "guard: active" || echo "guard: NOT active"; host_ok
  ctrl 'ip -br addr show eth1; for h in 192.168.100.10 192.168.100.20 192.168.100.40; do ping -c2 -W2 $h >/dev/null 2>&1 && echo "$h answers" || echo "$h no answer"; done' ;;
*) sed -n 2,3p "$0" ;;
esac
