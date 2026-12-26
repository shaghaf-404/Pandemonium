#!/bin/bash
# New review code (60d0dc9) for the containers in EVE. Runs on the PC: eve_kit.sh compare | put | up | undo
# "compare" changes nothing. "put" saves every old file first. "undo" puts the old files back.
N=${LAB_DIR:?set LAB_DIR to the folder with eve.sh, fw.sh and lab_cfg}; S=${BLUE_DIR:?set BLUE_DIR to the blue folder of the code to install}
FILES="docker-compose.yml configs/auditd/pandemonium.rules configs/wazuh/entrypoint/10-shared-groups.sh $(cd $S && ls eve-host/*)"
NEWENV='cd /opt/pandemonium/blue && set -a && . eve/env.sh && . eve-host/eve.env && set +a && export COMPOSE_FILE=docker-compose.yml:eve-host/docker-compose.eve.yml'
case $1 in
compare) bash $N/eve.sh 'mkdir -p /root/pandemonium-import/kit-new'; (cd $S && tar cf - docker-compose.yml configs eve-host) | bash $N/eve.sh 'tar xf - -C /root/pandemonium-import/kit-new'
  bash $N/eve.sh 'cd /opt/pandemonium/blue; for d in configs docker-compose.yml eve-host; do diff -rq $d /root/pandemonium-import/kit-new/$d | grep -v certs; done; echo "--- override in use against the kit"; diff eve/docker-compose.eve.yml /root/pandemonium-import/kit-new/eve-host/docker-compose.eve.yml; echo "--- settings in use"; cat eve/env.sh; grep -vE "^#|^$" /root/pandemonium-import/kit-new/eve-host/eve.env';;
put) bash $N/eve.sh "cd /opt/pandemonium/blue && O=/root/pandemonium-import/kit-old && [ ! -e \$O ] && mkdir -p \$O && for f in $(echo $FILES) eve/env.sh eve/docker-compose.eve.yml; do [ -f \$f ] && { mkdir -p \$O/\$(dirname \$f); cp -p \$f \$O/\$f; }; done; ls -R \$O | head -30; for f in $(echo $FILES); do mkdir -p \$(dirname \$f); cp /root/pandemonium-import/kit-new/\$f \$f; done; chmod 755 configs/wazuh/entrypoint configs/wazuh/entrypoint/*.sh
  $NEWENV; docker compose config | grep -E 'host_ip|published' | paste - - | tr -s ' '; docker compose config | grep -E 'EXTERNAL_NET|pnet|entrypoint-scripts'";;
up) # only the three containers that ran before. Named volumes keep the agents and alerts. The ports check must be right first
  bash $N/eve.sh "$NEWENV; docker compose config | grep host_ip | grep -vE '127.0.0.1|10.10.40.10' && { echo 'STOP: another address is published'; exit 1; }
  docker compose up -d --no-build --no-deps wazuh.indexer wazuh.manager suricata 2>&1 | tail -4; sleep 45
  docker inspect pandemonium-blue-wazuh.manager-1 --format '{{json .NetworkSettings.Networks}}' | cut -c1-200
  docker exec pandemonium-blue-wazuh.manager-1 sh -c 'ls -l /var/ossec/etc/shared/lab-*/merged.mg | wc -l; grep -c \"Permission denied\" /var/ossec/logs/ossec.log; /var/ossec/bin/agent_control -l | grep -c Active'
  docker exec pandemonium-blue-suricata-1 sh -c 'tr \"\\\\0\" \" \" < /proc/1/cmdline' | grep -oE 'EXTERNAL_NET=[^ ]*'; docker logs --tail 5 pandemonium-blue-suricata-1 2>&1 | cut -c1-160";;
undo) bash $N/eve.sh "cp -rp /root/pandemonium-import/kit-old/. /opt/pandemonium/blue/ && cd /opt/pandemonium/blue && . eve/env.sh && docker compose up -d --no-build --no-deps wazuh.indexer wazuh.manager suricata 2>&1 | tail -4";;
*) echo "compare | put | up | undo"; exit 2;;
esac
