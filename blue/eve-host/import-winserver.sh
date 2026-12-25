#!/usr/bin/env bash
# Convert the VirtualBox Windows Server 2022 disk into an EVE-NG image.
# Run as root on the EVE host:  bash import-winserver.sh /path/to/Win-server.vdi
# The VirtualBox VM uses a SATA (AHCI) controller, so the EVE disk is named sataa.qcow2
# and Windows boots without adding virtio drivers.
set -euo pipefail
SRC="${1:?path to Win-server.vdi}"
DST=/opt/unetlab/addons/qemu/winserver-2022-blue
mkdir -p "$DST"
need=$(( $(stat -c %s "$SRC") / 1024 / 1024 / 1024 + 2 ))
free=$(df --output=avail -BG "$DST" | tail -1 | tr -dc 0-9)
echo "Need about ${need} GB, free ${free} GB"
[ "$free" -ge "$need" ] || { echo "Not enough space in EVE disk." >&2; exit 1; }
qemu-img convert -p -f vdi -O qcow2 "$SRC" "$DST/sataa.qcow2"
qemu-img info "$DST/sataa.qcow2"
/opt/unetlab/wrappers/unl_wrapper -a fixpermissions
echo "Image ready: pick 'Windows Server' template, image winserver-2022-blue, RAM 2560 MB, 2 CPU."
