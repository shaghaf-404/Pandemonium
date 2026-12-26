#!/bin/bash
KEY=${EVE_KEY:?set EVE_KEY to the SSH key file for EVE}; KNOWN=${EVE_KNOWN_HOSTS:?set EVE_KNOWN_HOSTS to the known_hosts file for EVE}; HOST=${EVE_HOST:?set EVE_HOST to the address of EVE}
exec /c/WINDOWS/System32/OpenSSH/ssh.exe -i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN" root@$HOST "$@"
