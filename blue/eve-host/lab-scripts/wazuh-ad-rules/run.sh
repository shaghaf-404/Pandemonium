# bash run.sh new|stock   In the throwaway wazuh-manager:4.14.11 container, instead of its normal start.
O=/var/ossec; for d in permanent exclusion; do cp -an $O/data_tmp/$d/. / 2>/dev/null; done
cp /t/local_rules.xml $O/etc/rules/local_rules.xml; [ "$1" = new ] && cp /t/ad_rules.xml $O/etc/rules/pandemonium_ad_rules.xml; chown wazuh:wazuh $O/etc/rules/*.xml; chmod 660 $O/etc/rules/*.xml
chown -R wazuh:wazuh $O/etc/lists; $O/bin/wazuh-analysisd -t; echo "$1: config and rules test: exit $?"
$O/bin/wazuh-db; $O/bin/wazuh-analysisd; sleep 12; $O/framework/python/bin/python3 /t/send.py; sleep 8
cat $O/logs/alerts/alerts.json > /out/alerts-$1.json; grep -iE "error|warn|critical" $O/logs/ossec.log | cut -c1-260 | tail -12
