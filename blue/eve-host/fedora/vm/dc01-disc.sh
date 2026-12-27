#!/bin/bash
# Puts the read-only disc with the harmless Windows chain into the running DC-01 (in), takes it out (out), or says whether it is in (check).
# Changes no Windows setting. Kareem starts the chain at DC-01. The disc is gone after every switch-off, so START DEMO runs "in" again.
cd ~/pandemonium; mon() { local a=; for c in "$@"; do a+=" '$c'"; done; timeout 25 ./lab.sh ssh 'd=$(ls -d /opt/unetlab/tmp/0/*/15 | head -1); python3 /root/pandemonium-import/mon.py $d/mon2-sock'"$a"; }
has() { mon "info usb" | grep -q 'ID: demousb'; }
case "$1" in
check) has && echo "the disc is in" || { echo "the disc is not in"; exit 1; } ;;
in) has && { echo "the disc is in"; exit 0; }
  timeout 25 ./lab.sh ssh 'd=$(ls -d /opt/unetlab/tmp/0/*/15 | head -1); cat > $d/dc01-demo.iso && chmod 644 $d/dc01-demo.iso && sha256sum < $d/dc01-demo.iso' < vm/dc01-demo.iso | grep -q "$(sha256sum < vm/dc01-demo.iso | cut -c1-64)" || { echo "the disc could not be copied"; exit 1; }
  mon "drive_add 0 if=none,id=demo,file=/dc01-demo.iso,format=raw,media=cdrom,readonly=on" "device_add usb-storage,id=demousb,drive=demo" > /dev/shm/pand-disc
  has && echo "the disc is in" || { echo "the disc is not in"; cat /dev/shm/pand-disc; exit 1; } ;;
out) mon "device_del demousb" >/dev/null; sleep 1; has && { echo "the disc is still in"; exit 1; } || echo "the disc is out" ;;
*) echo "in, out or check" ;; esac
