cp -p /conf/config.xml /conf/config.xml.before-soar-toggle-$(date -u +%H%M%S)
cat > /tmp/tg.php <<'P'
<?php
require_once('legacy_bindings.inc');
use OPNsense\Core\Config; use OPNsense\Auth\User;
Config::getInstance()->lock(); $m=new User(); $u=null;
foreach($m->user->iterateItems() as $x){ if((string)$x->name==='soar-api') $u=$x; }
if(!$u){ Config::getInstance()->unlock(); echo "soar-api not found\n"; exit(1); }
$u->disabled=getenv('OFF')==='1'?'1':'0';
$m->serializeToConfig(false,true); Config::getInstance()->save();
echo "soar-api disabled=".$u->disabled." priv ".$u->priv."\n";
P
OFF=$OFF php /tmp/tg.php; rm -f /tmp/tg.php; pfctl -t PANDEMO_ISOLATE -T show | sed 's/^/alias: /'; echo "alias entries: $(pfctl -t PANDEMO_ISOLATE -T show | wc -l)"
