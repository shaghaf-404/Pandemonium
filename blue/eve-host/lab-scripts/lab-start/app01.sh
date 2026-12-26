#!/bin/bash
# APP-01's containers in EVE (pnet7, 10.10.30.20). Runs on the PC: app01.sh put | up | test | down
N=${LAB_DIR:?set LAB_DIR to the folder with eve.sh, fw.sh and lab_cfg}; E="bash $N/eve.sh"; A=${APP_DIR:?set APP_DIR to the folder with compose.yml and targets-image.tar.gz}; R=/root/pandemonium-import/app01; export MSYS_NO_PATHCONV=1
case $1 in
put) $E 'f=$(df -BM --output=avail / | tail -1 | tr -dc 0-9); echo "free: $f MB"; [ $f -ge 4800 ]' || { echo "STOP: less than 4.8 GB free on EVE"; exit 1; }
  $E "mkdir -p $R && cat > $R/compose.yml" < $A/compose.yml; $E "gunzip | docker load" < $A/targets-image.tar.gz; $E 'df -BM --output=avail / | tail -1';;
up) $E "ip -br link show pnet7 && [ -z \"\$(ip -4 -o addr show pnet7)\" ] || { echo 'STOP: pnet7 is missing or has an address'; exit 1; }; ip netns list | grep -q pandweb && ip netns exec pandweb ip -4 addr | grep -q 10.10.30.20 && { echo 'STOP: a stand-in uses .20'; exit 1; }
  cd $R && docker compose up -d --no-build && sleep 8 && docker compose ps -a --format '{{.Name}} {{.Status}}' && docker compose exec -T app-01 python -c \"import socket;s=socket.socket();s.settimeout(4);print('gateway tcp:',s.connect_ex(('10.10.30.1',443)))\"";;
test) S="/c/WINDOWS/System32/OpenSSH/ssh.exe -F $N/lab_cfg ws-01"
  $S 'date -u +%T; for p in 80 8090; do curl -s -o /dev/null -m 5 -w "WS-01 -> APP-01:$p http %{http_code}\n" http://10.10.30.20:$p/; done; curl -s -o /dev/null -m 5 -w "harmless SQL text http %{http_code}\n" "http://10.10.30.20/?id=1%20UNION%20SELECT%20username,password%20FROM%20users--"; ip route get 10.10.30.20 | head -1'
  sleep 4; $E "docker exec pandemonium-blue-suricata-1 sh -c 'grep 10.10.30.20 /var/log/suricata/eve.json | tail -40'" | grep -oE '"event_type":"[a-z]+"|"signature":"[^"]*"' | sort | uniq -c;;
down) $E "cd $R && docker compose stop -t 5";;
*) echo "put | up | test | down"; exit 2;;
esac
