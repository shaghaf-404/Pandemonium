#!/bin/bash
# Runs the EVE VM on Fedora as a normal user (no sudo, no libvirt). Windows' disk D: is only read.
# Usage: ./lab.sh start-all | watch | stop-all | new-password
# Single steps: webtest vm-start vpn-off machines containers tunnel-on status ssh shot stop vm-off
# NEVER commit the overlay into the VMDKs. Never delete the overlay without Kareem's yes.
H=$(cd "$(dirname "$0")" && pwd); VMD=$H/vm
# Private values of this one laptop: copy lab.env.example to lab.env and fill it in. git ignores lab.env.
[ -f "$H/lab.env" ] || { echo "STOPPED: $H/lab.env is missing, see lab.env.example"; exit 1; }
. "$H/lab.env"; : "${MNT:?}" "${WIN_PART:?}" "${WIN_UUID:?}" "${WIN_SYS_PART:?}" "${VMDIR:?}" "${TOP:?}" "${F:?}" "${MAC:?}" "${UUID:?}" "${SERIAL:?}" "${KEY:?}"
OVL=$VMD/eve-overlay.qcow2
R=$XDG_RUNTIME_DIR/pandemonium; NETS=$R/net.sock; MON=$R/mon.sock
IP=192.168.84.128
SSHO=(-i "$KEY" -p 2222 -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=yes
      -o HostKeyAlias=$IP -o UserKnownHostsFile="$F/eve_kh" -o ServerAliveInterval=15)
die() { printf 'STOPPED: %s\n' "$1"; exit 1; }
eve() { ssh "${SSHO[@]}" root@127.0.0.1 "$@"; }
hmp() { printf '%s\n' "$1" | socat -t2 - UNIX-CONNECT:"$MON"; }
running() { systemctl --user is-active -q pandemonium-eve; }
step() { printf '\n\e[1m[%s, after %d min %02d s] %s\e[0m\n' "$(date +%T)" $((SECONDS/60)) $((SECONDS%60)) "$1"; }
# After a Fedora restart D: must be opened again. Only then this asks for the Fedora password.
open_d() {
  mountpoint -q $MNT && return
  echo "Opening the Windows drive read-only. Type your Fedora password:"
  sudo sh -c 'P=/dev/$1; S=/dev/$2; [ "$(blkid -s UUID -o value $P)" = "$3" ] || { echo "$1 is not D:"; exit 1; }
    h=$(ntfscat $S hiberfil.sys 2>/dev/null | head -c 4 | tr a-z A-Z); [ "$h" = HIBR ] && { echo "Windows is hibernated. Start Windows and choose Restart."; exit 1; }
    ntfsinfo -m $P 2>&1 | grep -q "Volume Flags: 0x0000" || { echo "D: was not closed cleanly. Start Windows and choose Restart."; exit 1; }
    blockdev --setro $P && mkdir -p "$4" && mount -t ntfs3 -o ro,uid=1000,gid=1000 $P "$4"' sh "$WIN_PART" "$WIN_SYS_PART" "$WIN_UUID" "$MNT" || die "D: was not opened"
}
# At boot EVE's own job (zt-bridge.sh) plugs the VPN card in. Wait until it is done, then unplug it.
vpn_off() { eve 'bash -s' <<'VPN'
for i in $(seq 65); do journalctl -b -t CRON --no-pager 2>/dev/null | grep -q zt-bridge.sh && ! pgrep -f /usr/local/bin/zt-bridge.sh >/dev/null && break; sleep 2; done
for c in $(ls /sys/class/net/pnet3/brif | grep ^zt); do ip link set $c nomaster && echo "VPN card $c unplugged"; done
sleep 1; ls /sys/class/net/pnet3/brif | grep -q ^zt && { echo "VPN card is STILL plugged in"; exit 1; }
echo "VPN card is not in the lab"
VPN
}
need_ro() {
  findmnt -no OPTIONS $MNT | tr ',' '\n' | grep -qx ro || die "D: is not mounted read-only at $MNT"
  [ "$(cat /sys/class/block/$WIN_PART/ro)" = 1 ] || die "/dev/$WIN_PART is not locked against writing"
}
case "$1" in
vm-start)
  running && { echo "EVE is already on"; exit 0; }
  need_ro
  MEM=${MEM:-10084}   # 11,500 was tried on 26 Dec: it left Fedora too little room
  ls "$VMDIR" | grep -qE '\.(lck|vmem|vmss)$' && die "the VM was not shut down cleanly in Windows"
  # The overlay only fits the VMDK it was made on
  now=$(stat -c '%s %Y' "$TOP")
  if [ -f "$OVL" ]; then [ "$now" = "$(cat "$VMD/base.stat")" ] || die "the VMDK changed since the overlay was made. Don't start this overlay."
  else qemu-img create -q -f qcow2 -F vmdk -b "$TOP" "$OVL" && echo "$now" > "$VMD/base.stat" || die "overlay not created"; fi
  [ "$(df -BG --output=avail "$VMD" | tail -1 | tr -dc 0-9)" -ge 6 ] || die "less than 6 GB free on Fedora"
  mkdir -p -m 700 "$R"; systemctl --user is-active -q pandemonium-net && die "an old network helper is still running"; rm -f "$NETS" "$MON"
  systemctl --user reset-failed pandemonium-net pandemonium-eve 2>/dev/null
  # NAT like VMware's: same address, gateway and DNS. Ports only on this laptop's 127.0.0.1; the guest can't reach Fedora's own loopback
  systemd-run --user -q --collect --unit=pandemonium-net passt -f -1 -4 -m 1500 -s "$NETS" -a $IP -n 24 -g 192.168.84.2 \
    -D 192.168.84.2 --dns-forward 192.168.84.2 --no-map-gw -t 127.0.0.1/2222:22,8443:443 -u none || die "network not started"
  for i in $(seq 20); do [ -S "$NETS" ] && break; sleep 0.3; done; [ -S "$NETS" ] || die "network socket missing"
  systemd-run --user -q --collect --unit=pandemonium-eve systemd-inhibit --what=idle:sleep --who=Pandemonium --why="EVE lab is running" \
    qemu-system-x86_64 -name eve-ng -nodefaults -no-user-config -machine pc,accel=kvm -cpu host -smp 4,sockets=1,cores=4,threads=1 -m "$MEM" \
    -uuid $UUID -smbios "type=1,uuid=$UUID,serial=$SERIAL" -rtc base=utc \
    -drive "if=none,id=d0,file=$OVL,format=qcow2,cache=writeback,discard=unmap" -device ich9-ahci,id=sata -device ide-hd,bus=sata.0,drive=d0,bootindex=1 \
    -netdev stream,id=n0,server=off,addr.type=unix,addr.path="$NETS" -device e1000,netdev=n0,mac=$MAC \
    -vga std -display none -monitor unix:"$MON",server=on,wait=off || die "EVE not started"
  sleep 3; running || { journalctl --user -u pandemonium-eve -n 20 --no-pager; die "EVE stopped at once"; }
  echo "EVE is starting with $MEM MB" ;;
machines)
  # No machine starts with the VPN card in. vpn.sh plugs it in later, after CTRL-BLUE's guard passes
  vpn_off || die "no machine was started"
  eve 'for i in $(seq 60); do nc -z 127.0.0.1 445 && exit 0; sleep 1; done; exit 1' || die "EVE's own service (port 445) is not ready. No machine was started."
  eve 'bash -s' < "$F/up.sh"
  for x in ${2:-4:FW-CORE 9:CORE-SW 10:WS-01 15:DC-01 21:CTRL-BLUE}; do
    eve "ps -eo args | grep -q '^/opt/qemu.*[-]name ${x#*:}' && echo '${x#*:} was on' || { timeout 60 /opt/unetlab/wrappers/unl_wrapper -a start -T 0 -U admin -R admin -D ${x%%:*} -F /opt/unetlab/labs/Pandemonium.unl 2>&1 | tail -3; sleep 3; ps -eo args | grep -q '^/opt/qemu.*[-]name ${x#*:}' && echo '${x#*:} started' || echo '${x#*:} DID NOT START'; }"
  done
  eve 'bash -s' < "$F/up.sh" >/dev/null
  n=$(eve 'ps -eo args | grep -c "^/opt/qemu.*[-]name "'); [ "$n" = 5 ] || die "only $n of 5 machines are on. Run ./lab.sh start-all again: what is on stays on" ;;
vpn-off) vpn_off ;;
db-check) eve 'bash -s' <<'DB'
for d in blue/soar/soar.db grc/grc.sqlite3; do r=$(sqlite3 "file:/opt/pandemonium-soc/data/$d?mode=ro" "pragma integrity_check" 2>&1 | head -1); echo "database $d: $r"; [ "$r" = ok ] || b=1; done; exit ${b:-0}
DB
  ;;
containers) "$0" db-check || die "a database is damaged. No container was started."; eve '/opt/pandemonium-soc/soc.sh start' ;;
status) running && echo "EVE VM: on" || echo "EVE VM: off"; free -m | sed -n 1,3p; ls -lh "$OVL" | awk '{print "changes on Fedora:",$5}'; df -h "$VMD" | tail -1; running && eve /opt/pandemonium-soc/status.sh ;;
ssh) shift; eve "$@" ;;
tunnel) exec ssh "${SSHO[@]}" -o ExitOnForwardFailure=yes -N -L 127.0.0.1:8772:127.0.0.1:8772 -L 127.0.0.1:8767:127.0.0.1:8767 root@127.0.0.1 ;;
tunnel-on) systemctl --user is-active -q pandemonium-tunnel || systemd-run --user -q --collect --unit=pandemonium-tunnel -p Restart=on-failure -p RestartSec=5 "$H/lab.sh" tunnel ;;
start-all)
  step "1 of 6: Windows drive (read-only) and EVE"; open_d; "$0" vm-start || exit 1
  for i in $(seq 80); do eve true 2>/dev/null && break; sleep 2; [ $i = 80 ] && die "EVE does not answer"; done
  [ "$(eve 'head -c 300000 /dev/zero' | wc -c)" = 300000 ] || die "EVE's network is not right"
  step "2 of 6: VPN card out, then the 5 machines"; "$0" machines || exit 1
  step "3 of 6: waiting for FW-CORE"
  for i in $(seq 100); do eve 'nc -z -w2 10.10.99.1 22' 2>/dev/null && break; sleep 2; [ $i = 100 ] && die "FW-CORE does not answer"; done; echo "FW-CORE answers"
  step "4 of 6: containers"; "$0" containers 2>&1 | grep -iE '^database|error|STOP|unhealthy'; "$0" tunnel-on
  step "5 of 6: team VPN, only after CTRL-BLUE's guard passes its test"; "$H/vpn.sh" on
  step "6 of 6: checking every part"
  # Suricata only writes when something happens, so an old file alone doesn't hold this up
  for i in $(seq 24); do o=$(eve /opt/pandemonium-soc/status.sh 2>&1); grep -aq 'EVE machines' <<<"$o" && ! grep -a DOWN <<<"$o" | grep -avqE 'Suricata output|Watcher' && break; sleep 8; done; echo "$o"
  eve 'ls /sys/class/net/pnet3/brif | grep -q ^zt' && echo "VPN card: plugged into the lab" || echo "VPN card: not in the lab"
  step "Done. SOAR http://127.0.0.1:8772/  GRC http://127.0.0.1:8767/  EVE https://127.0.0.1:8443/" ;;
watch) while true; do o=$("$0" status 2>&1); clear; echo "$o"; echo; echo "Measured again every 20 seconds. Closing this window stops nothing."; sleep 20; done ;;
webtest)
  # Temporary web server 10.10.30.50 for the harmless test, as in Windows. It is gone after an EVE restart.
  eve 'cat > /root/pandemonium-import/standin2.sh; systemctl is-active -q pandweb || systemd-run -q --collect --unit=pandweb bash /root/pandemonium-import/standin2.sh; sleep 6; ping -c1 -W2 10.10.30.1 >/dev/null; ip netns exec pandweb curl -s -m 3 http://10.10.30.50/index.html' < "$VMD/standin2.sh" ;;
new-password)
  # Sets a new SOAR console password for kareem. What you type stays hidden and is never stored in plain text.
  running || die "EVE is off"
  ssh -t "${SSHO[@]}" root@127.0.0.1 "docker exec -it -e AF=${AF:-/app/var/soar/analysts.json} pandemonium-soc-blue-console-1 python -c '
import getpass, os, sys
from pathlib import Path
from pandemonium_blue.soar.auth import Accounts
a = Accounts(Path(os.environ[\"AF\"])); p = getpass.getpass(\"New password for kareem (10 or more characters, hidden): \")
if p != getpass.getpass(\"Again: \"): sys.exit(\"The two passwords differ. Nothing was changed.\")
try: a.set_password(\"kareem\", p)
except ValueError as e: sys.exit(f\"Nothing was changed: {e}\")
print(\"New password set for kareem.\")'" ;;
stop-all)
  running || { echo "EVE is already off"; exit 0; }
  "$0" stop; "$0" vm-off || exit 1; systemctl --user stop pandemonium-tunnel 2>/dev/null; tmux -L pandemonium kill-session -t wall 2>/dev/null; echo "Everything is off. The laptop can be shut down now." ;;
shot) hmp "screendump $VMD/screen.png -f png" >/dev/null; ls -l "$VMD/screen.png" ;;
stop)
  running || { echo "EVE is off"; exit 0; }
  eve '/opt/pandemonium-soc/soc.sh stop' || echo "containers were not stopped by soc.sh"
  eve 'bash -s' <<'E'
L=$(ls -d /opt/unetlab/tmp/0/ed71ec88*)
on() { ps -eo args | grep -qE "^/opt/qemu.*[-]name $1( |$)"; }
off() { local n=${1#*:} d=$L/${1%%:*} k i
  on $n || { echo "$n was off"; return; }
  for k in 1 2; do on $n && python3 /root/pandemonium-import/mon.py $d/mon2-sock system_powerdown </dev/null >/dev/null 2>&1; for i in $(seq 1 30); do on $n || break; sleep 2; done; done
  [ $n = DC-01 ] || for i in $(seq 1 30); do on $n || break; sleep 2; done
  # Never forced off. A locked Windows ignores the power button, so this waits for a person.
  [ $n = DC-01 ] && on $n && { printf '%s\n' "" "DC-01 does not react. It is most likely locked: sign in and shut it down." "  1. Open https://127.0.0.1:8443/ and sign in to EVE." "  2. Open the lab and click DC-01." "  3. Send Ctrl+Alt+Delete from the console menu and type the DC-01 password." "  4. Choose Start, the power icon, Shut down." "Waiting for DC-01. Leave this window open, the stop goes on by itself." ""
    k=0; while on $n; do sleep 5; k=$((k+1)); [ $((k % 24)) = 0 ] && echo "Still waiting for DC-01 ($((k/12)) minutes)"; done; }
  on $n && echo "$n is STILL ON" || echo "$n is off"; }
for x in 10:WS-01 15:DC-01 21:CTRL-BLUE; do off $x & done; wait
for x in 4:FW-CORE 9:CORE-SW_Collector; do off $x & done; wait
E
  echo "If no machine is still on: ./lab.sh vm-off" ;;
vm-off)
  running || { echo "EVE is off"; exit 0; }
  n=$(eve 'ps -eo args | grep -c "^/opt/qemu.*[-]name "') || [ "$n" = 0 ] || die "EVE does not answer, nothing was done"
  [ "$n" = 0 ] || die "$n lab machine(s) still on. Run ./lab.sh stop first"
  hmp system_powerdown >/dev/null
  for i in $(seq 60); do running || { echo "EVE is off"; exit 0; }; sleep 3; done; die "EVE is still shutting down. Wait, don't force it." ;;
*) sed -n 2,4p "$0" ;;
esac
