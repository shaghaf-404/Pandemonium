# bash run.sh old|new   (rules-old.xml is e20e7b3, rules-new.xml is e5ef6c7)
O=/var/ossec; for d in permanent exclusion; do cp -an $O/data_tmp/$d/. / 2>/dev/null; done
cp /t/rules-$1.xml $O/etc/rules/local_rules.xml; chown wazuh:wazuh $O/etc/rules/*.xml; chmod 660 $O/etc/rules/*.xml
sed -i "s|<logall_json>no|<logall_json>yes|" $O/etc/ossec.conf; grep -c "logall_json>yes" $O/etc/ossec.conf; chown -R wazuh:wazuh $O/etc/lists; $O/bin/wazuh-analysisd -t; echo "$1: config and rules test: exit $?"
$O/bin/wazuh-db; $O/bin/wazuh-analysisd; sleep 12; $O/framework/python/bin/python3 /t/send.py; sleep 8
cat $O/logs/alerts/alerts.json > /out/alerts-$1.json; cat $O/logs/archives/archives.json > /out/archives-$1.json; grep -c "Could not read XML" $O/logs/ossec.log; grep "Could not read XML" $O/logs/ossec.log > /out/unread-$1.txt
