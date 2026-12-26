#!/bin/bash
# NEEDS KAREEM'S YES. Moves files the team lab doesn't use from EVE to this PC: copy, compare checksums, only then remove from EVE.
[ "$1" = yes ] || { echo "run with 'yes' after Kareem agreed"; exit 1; }
N=${LAB_DIR:?set LAB_DIR to the folder with eve.sh, fw.sh and lab_cfg}; O=${PRIV_DIR:?set PRIV_DIR to a private folder outside the repo}/moved-from-eve; mkdir -p $O
U=/opt/unetlab/addons/qemu; T=$(bash $N/eve.sh 'ls -d /opt/unetlab/tmp/0/f762b25d*'); [ -n "$T" ] || exit 1
for f in $U/opnsense-26.7/virtioa.qcow2 $U/opnsense-26.7/cdrom.iso $U/vyos-2026.11/cdrom.iso $T/4/sataa.qcow2; do
  bash $N/eve.sh "[ -f '$f' ]" || { echo "not there: $f"; continue; }
  # refuse if a program has it open, or if another disk is built on top of it
  bash $N/eve.sh "fuser -s '$f' && exit 1; for q in \$(find /opt/unetlab/tmp $U -name '*.qcow2'); do /opt/qemu-9.2.2/bin/qemu-img info -U \$q | grep -q 'backing file: $f' && { echo \"used by \$q\"; exit 1; }; done; exit 0" || { echo "KEPT, in use: $f"; continue; }
  t="$O$f"; mkdir -p "$(dirname "$t")"; bash $N/eve.sh "cat '$f'" > "$t"
  a=$(sha256sum "$t" | cut -c1-64); b=$(bash $N/eve.sh "sha256sum '$f'" | cut -c1-64)
  if [ -n "$b" ] && [ "$a" = "$b" ]; then echo "$a  $f" >> $O/SHA256.txt; bash $N/eve.sh "rm -- '${f:?}'"; echo "moved $f"; else echo "DIFFERENT, kept on EVE: $f"; fi
done; bash $N/eve.sh 'df -BM / | tail -1'
