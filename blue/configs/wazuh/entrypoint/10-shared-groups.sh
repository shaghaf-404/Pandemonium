#!/bin/bash
# Run by the image's /entrypoint-scripts hook on every start, before Wazuh itself.
#
# The image copies /wazuh-config-mount as root, so the lab-* agent groups end up
# as root:root folders and the manager cannot write merged.mg into them. Give
# them the owner and mode of the stock `default` group.
set -eu

SHARED="${1:-/var/ossec/etc/shared}"

for group in "$SHARED"/lab-*/; do
  [ -d "$group" ] || continue
  chown -R wazuh:wazuh "$group"
  chmod 770 "$group"
  find "$group" -type f -exec chmod 660 {} +
done
