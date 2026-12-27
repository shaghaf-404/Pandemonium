c=$(curl -s -o /dev/null -m 3 -w '%{http_code}' http://10.10.30.50/); echo "BEFORE: WS-01 -> 10.10.30.50:80 http $c at $(date -u +%T.%3N)"; [ "$c" = 200 ] || exit 1
T1=$(date -u +%T.%3N); for p in 22 80 139 445 3389 8080; do nc -z -w 1 10.10.30.50 $p >/dev/null 2>&1 && echo "  port $p open"; done
T2=$(date -u +%T.%3N)
for u in "/" "/?id=1%27%20OR%20%271%27%3D%271" "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E" "/.git/config" "/admin" "/?id=1%20UNION%20SELECT%20username,password%20FROM%20users--"; do curl -s -o /dev/null --max-time 3 "http://10.10.30.50$u" -w "  %{http_code} $(date -u +%T.%3N) ${u//%/%%}\n"; done
echo "scan from $T1, web requests from $T2, end $(date -u +%T.%3N)"
