#!/bin/bash
# An ADMINISTRATOR's path to test the device links in the lateral graph. Not an attack. PC -> CTRL-BLUE -> CORE-SW -> WS-01.
# Uses the existing lab key on the PC only, through jump hosts. Changes no setting. If a jump is refused: stop and drop the item.
N=${LAB_DIR:?set LAB_DIR to the folder with eve.sh, fw.sh and lab_cfg}; S=C:/WINDOWS/System32/OpenSSH/ssh.exe; K=$(grep -m1 -A6 '^Host ws-01' $N/lab_cfg | grep IdentityFile | awk '{print $2}'); T=$(mktemp -d); C=$(cygpath -m $T)/cfg
trap 'rm -f -- "$T/cfg"; rmdir "$T"' EXIT
o="  IdentityFile $K
  IdentitiesOnly yes
  BatchMode yes
  StrictHostKeyChecking accept-new
  UserKnownHostsFile $N/lab_kh
  ConnectTimeout 10"
printf 'Host hop-core\n  HostName 10.10.99.4\n  User vyos\n%s\n  ProxyCommand %s -F %s/lab_cfg -W 10.10.99.4:22 ctrl-team\nHost hop-ws\n  HostName 10.10.20.21\n  User labuser\n%s\n  ProxyCommand %s -F %s -W 10.10.20.21:22 hop-core\n' "$o" "$S" "$N" "$o" "$S" "$C" > $T/cfg
[ "$1" = show ] && { sed 's/IdentityFile.*/IdentityFile .../' $T/cfg; "$S" -F $C -G hop-ws | grep -E '^(hostname|user|proxycommand) '; exit; }
echo "start $(date -u +%T)"; timeout 40 "$S" -F $C hop-ws 'hostname; echo "signed in from: $SSH_CONNECTION"'; r=$?; echo "exit $r end $(date -u +%T)"
[ $r = 0 ] && echo "want 'signed in from: 10.10.99.4'" || echo "REFUSED: change nothing, drop this item"
