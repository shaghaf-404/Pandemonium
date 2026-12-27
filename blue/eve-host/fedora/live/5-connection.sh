#!/bin/bash
# Real test: WS-01 opens APP-01's web page every 2 seconds. One quiet program on WS-01, so the test itself raises no alerts.
cd ~/pandemonium
while true; do timeout 86400 ssh -o ServerAliveInterval=2 -o ServerAliveCountMax=2 -o ConnectTimeout=8 -F vm/lab_cfg ws-01 'python3 -u -c "
import http.client,re,subprocess,time
n=0
while True:
    try:
        c=http.client.HTTPConnection(\"10.10.30.20\",80,timeout=2); c.request(\"GET\",\"/\",headers={\"User-Agent\":\"pandemonium-check\"}); r=c.getresponse().status; c.close()
    except Exception: r=0
    print(int(time.time()),r); n+=1
    if n%50==1:
        for a in (\"10.10.30.10\",\"10.10.30.20\"):
            o=subprocess.run([\"ping\",\"-c1\",\"-W1\",a],capture_output=True,text=True).stdout; m=re.search(r\"time=(\d+)\",o); print(\"P\",a,m[1] if m else \"x\")
    time.sleep(2)
"' 2>/dev/null | while read -r t c x; do if [ "$t" = P ]; then f=/dev/shm/pandemonium-wsping; [ "$c" = 10.10.30.10 ] && echo "10.10.20.21 self" > $f.new; echo "$c $x" >> $f.new; [ "$c" = 10.10.30.20 ] && mv $f.new $f; continue; fi; [ "$c" != 0 ] && printf '\e[1;32m %s  REACHED      WS-01 opens APP-01 (10.10.30.20), answer %s\e[0m\n' "$(date -d @$t +%T)" "$c" || printf '\e[1;97;41m %s  NOT REACHED  WS-01 is cut off from APP-01                 \e[0m\n' "$(date -d @$t +%T)"; done; echo " Waiting for WS-01"; sleep 2; done
