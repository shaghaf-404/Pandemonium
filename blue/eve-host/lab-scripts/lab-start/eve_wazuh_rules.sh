#!/bin/bash
# Blue's new local_rules.xml (final code, 60d0dc9) in Wazuh in EVE, before the DC-01 tests. Arguments: put | undo | watch
# "put" keeps the old file, and takes the new one back out if Wazuh refuses it. "undo" is the quick way back.
N=${LAB_DIR:?set LAB_DIR to the folder with eve.sh, fw.sh and lab_cfg}; F=${RULES:?set RULES to the new local_rules.xml}
M=pandemonium-blue-wazuh.manager-1; R=/var/ossec/etc/rules/local_rules.xml; O=/var/ossec/etc/local_rules.before
case $1 in
put) bash $N/eve.sh "docker exec -i $M sh -c '[ -f $O ] || cp -p $R $O; cat > $R; /var/ossec/bin/wazuh-analysisd -t && echo RULES OK || { cat $O > $R; echo REFUSED, old rules back; }; /var/ossec/bin/wazuh-control restart | tail -1'" < $F;;
undo) bash $N/eve.sh "docker exec $M sh -c 'cat $O > $R; /var/ossec/bin/wazuh-control restart | tail -1'";;
watch) bash $N/eve.sh "df -BM / | tail -1; free -m | sed -n 2p; docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'; docker exec $M sh -c 'ls -l /var/ossec/logs/alerts/alerts.json'";;
*) echo "put | undo | watch"; exit 2;;
esac
