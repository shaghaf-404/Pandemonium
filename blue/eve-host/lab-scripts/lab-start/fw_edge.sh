#!/bin/bash
# Sheghaf's FW-CORE changes for the FortiGate link. Runs on the PC. Arguments: backup | put | check | undo
# "put" needs "backup" first. Passwords and keys are inside config.xml, so its copy stays in a private folder.
export MSYS_NO_PATHCONV=1; FW="bash ${LAB_DIR:?set LAB_DIR to the folder with eve.sh, fw.sh and lab_cfg}/fw.sh"; O=${PRIV_DIR:?set PRIV_DIR to a private folder outside the repo}/fw-core-backup; export T=100
case $1 in
backup) mkdir -p $O; f=$O/config-$(date +%Y%m%d-%H%M%S).xml
  echo '[ -e /conf/config.xml.before-edge ] || cp -p /conf/config.xml /conf/config.xml.before-edge; cat /conf/config.xml.before-edge' | $FW > "$f"
  a=$(sha256sum "$f" | cut -c1-64); b=$(echo 'sha256 -q /conf/config.xml.before-edge' | $FW | tr -d '\r\n')
  [ -s "$f" ] && [ "$a" = "$b" ] && echo "BACKUP OK $a $f" || { echo "BACKUP DIFFERS, don't go on"; exit 1; };;
put) $FW <<'E'
[ -e /conf/config.xml.before-edge ] || { echo "run backup first"; exit 1; }
cat > /tmp/edge1.php <<'P'
<?php
require_once("config.inc"); require_once("util.inc");
use OPNsense\Core\Config;
function ok($m){ $b=0; foreach($m->performValidation() as $x){ echo "INVALID ",$x->getField(),": ",$x->getMessage(),"\n"; $b=1; } if($b) exit(1); $m->serializeToConfig(); }
$o=Config::getInstance()->object();
if((string)$o->interfaces->wan->ipaddr!=="10.10.254.2"){ echo "wan is not 10.10.254.2, nothing changed\n"; exit(1); }
$g=new \OPNsense\Routing\Gateways();
foreach($g->gateway_item->iterateItems() as $x) if((string)$x->name==="EDGE_FORTI"){ echo "gateway already there\n"; exit(0); }
$n=$g->gateway_item->Add();
// force_down: OPNsense 26.7 makes ANY usable gateway the default route; this one must only serve the two static routes
foreach(["name"=>"EDGE_FORTI","descr"=>"FW-EDGE FortiGate","interface"=>"wan","ipprotocol"=>"inet","gateway"=>"10.10.254.1","defaultgw"=>"0","monitor_disable"=>"1","force_down"=>"1"] as $k=>$v) $n->$k=$v;
ok($g); unset($o->interfaces->wan->blockbogons); Config::getInstance()->save(); echo "gateway SAVED, bogons off\n";
P
cat > /tmp/edge2.php <<'P'
<?php
require_once("config.inc"); require_once("util.inc");
use OPNsense\Core\Config;
function ok($m){ $b=0; foreach($m->performValidation() as $x){ echo "INVALID ",$x->getField(),": ",$x->getMessage(),"\n"; $b=1; } if($b) exit(1); $m->serializeToConfig(); }
$r=new \OPNsense\Routes\Route(); $have=[]; foreach($r->route->iterateItems() as $x) $have[]=(string)$x->network;
foreach(["172.16.10.0/24"=>"DMZ behind FW-EDGE","203.0.113.0/24"=>"Simulated internet behind FW-EDGE"] as $net=>$d) if(!in_array($net,$have)){ $n=$r->route->Add(); foreach(["network"=>$net,"gateway"=>"EDGE_FORTI","descr"=>$d,"enabled"=>"1"] as $k=>$v) $n->$k=$v; }
ok($r);
$f=new \OPNsense\Firewall\Filter(); $there=0; foreach($f->rules->rule->iterateItems() as $x) if((string)$x->description==="FortiGate syslog to SIEM") $there=1;
if(!$there){ $n=$f->rules->rule->Add(); foreach(["enabled"=>"1","sequence"=>"120","action"=>"pass","quick"=>"1","interface"=>"wan","direction"=>"in","ipprotocol"=>"inet","protocol"=>"UDP","source_net"=>"10.10.254.1","destination_net"=>"10.10.40.10","destination_port"=>"514","log"=>"1","description"=>"FortiGate syslog to SIEM"] as $k=>$v) $n->$k=$v; }
ok($f); Config::getInstance()->save(); echo "routes and rule SAVED\n";
P
back() { cp -p /conf/config.xml.before-edge /conf/config.xml; rm -f /tmp/config.cache; echo "REFUSED, old config back"; exit 1; }
php -l /tmp/edge1.php && php -l /tmp/edge2.php || exit 1
php /tmp/edge1.php || back
sleep 22   # the list of gateways that the route is checked against is cached for 20 s
php /tmp/edge2.php || back
configctl interface routes configure; configctl template reload OPNsense/Filter; configctl filter reload; sleep 4
E
  bash "$0" check;;
check) $FW <<'E'
echo "== routes (want the two via 10.10.254.1, and no default)"; netstat -rn -f inet | grep -E 'default|172\.16\.10|203\.0\.113|10\.10\.254'
echo "== rules on EDGE, vtnet0 (want one pass in for UDP 514, no bogons)"; pfctl -sr | grep vtnet0 | cut -c1-200; pfctl -sr | grep -c bogons
echo "== NAT and reply-to (want none for the lab networks)"; pfctl -sn; pfctl -sr | grep -c reply-to
echo "== isolation still there"; pfctl -sr | grep PANDEMO_ISOLATE | cut -c1-160; pfctl -t PANDEMO_ISOLATE -T show
E
;;
undo) $FW <<'E'
[ -e /conf/config.xml.before-edge ] || { echo "no backup"; exit 1; }
cp -p /conf/config.xml /conf/config.xml.with-edge; cp -p /conf/config.xml.before-edge /conf/config.xml; rm -f /tmp/config.cache
for n in 172.16.10.0/24 203.0.113.0/24; do route delete -inet $n; done
configctl interface routes configure; configctl template reload OPNsense/Filter; configctl filter reload; echo UNDONE
E
;;
*) echo "backup | put | check | undo"; exit 2;;
esac
