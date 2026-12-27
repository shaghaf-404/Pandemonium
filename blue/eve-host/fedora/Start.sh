#!/bin/bash
# START DEMO: starts what isn't running yet, checks it, then opens the big demo screen and one browser window with three tabs.
cd ~/pandemonium; G=$'\e[1;32m'; R=$'\e[1;31m'; B=$'\e[1m'; N=$'\e[0m'; T=$(date +%s)
exec 9>/dev/shm/pandemonium-start.lock; flock -n 9 || { echo "START DEMO is already running in another window."; sleep 4; exit; }
echo "${B}START DEMO${N}   It never switches the real block on."; echo; live/say "START DEMO"
up() { systemctl --user is-active -q pandemonium-eve && systemctl --user is-active -q pandemonium-tunnel && o=$(timeout 30 ./lab.sh ssh 'python3 -I -' < live/eve_status.py 2>/dev/null) && [ -n "$o" ] && [ "$(grep -c '^ok|' <<<"$o")" -ge 16 ] && ! grep -q '^bad|' <<<"$o"; }
if up; then echo "${G}OK: the lab is already running, nothing had to be started.${N}"; else
  echo "Starting the lab. This takes about 5 minutes (up to 8)."; ./lab.sh start-all 2>&1 | tee >(live/say -); r=${PIPESTATUS[0]}
  [ "$r" = 0 ] || { live/say "START stopped before the end   FAIL"; echo; echo "${R}ERROR: the start stopped. The reason is above.${N} Next step: press START DEMO once more. It continues with what is missing."; read -rp "Press Enter to close."; exit 1; }
  for i in $(seq 12); do up && break; sleep 5; done; fi
echo; while IFS='|' read -r s n d; do case "$s" in ok) printf "  ${G}OK${N}    %-18s %s\n" "$n" "$d";; bad) printf "  ${R}FAIL${N}  %-18s %s\n" "$n" "$d";; mode) printf "  ${G}OK${N}    %-18s %s\n" "SOAR mode" "$n";; esac; done <<<"$o"
[ "$(sed -n 's/^mode|\([a-z-]*\)|.*/\1/p' <<<"$o")" = live ] && echo "  Note: the real block is ON. It was switched on with its own icon."
./lab.sh webtest >/dev/null 2>&1 && printf "  ${G}OK${N}    %-18s %s\n" "Test web server" "ready for the harmless attack" || printf "  ${R}FAIL${N}  %-18s %s\n" "Test web server" "press START DEMO once more"
vm/dc01-disc.sh in >/dev/null 2>&1 && printf "  ${G}OK${N}    %-18s %s\n" "Disc in DC-01" "ready for the Windows attack" || printf "  ${R}FAIL${N}  %-18s %s\n" "Disc in DC-01" "only the Windows attack needs it. Press START DEMO once more"
if up; then echo; echo "${G}${B}EVERYTHING IS ON${N} after $(( $(date +%s)-T )) seconds."; live/say "START DEMO finished   OK"; else echo; echo "${R}Some parts are not ready. See FAIL above.${N} Wait a minute, then press START DEMO once more."; live/say "START DEMO finished with a FAIL"; fi
pgrep -f 'live/wall.sh' >/dev/null || { setsid bash live/open-wall.sh >/dev/null 2>&1 </dev/null 9>&- & sleep 3; }
b=$(xdg-settings get default-web-browser); x=$(sed -n 's/^Exec=\([^ ]*\).*/\1/p' /usr/share/applications/$b ~/.local/share/applications/$b 2>/dev/null | head -1); M=/dev/shm/pandemonium-pages; p=$(cat $M 2>/dev/null)
if [ -n "$p" ] && [ -d /proc/${p% *} ] && [ "$(stat -c %Y /proc/${p% *})" = "${p#* }" ]; then a=; echo; read -rt 6 -n1 -p "The pages were already opened. Press p now to open them again. " a; else a=p; fi
if [ "$a" = p ]; then setsid ${x:-xdg-open} --new-window http://127.0.0.1:8772/ http://127.0.0.1:8767/ https://127.0.0.1:8443/ >/dev/null 2>&1 </dev/null 9>&- & sleep 3; p=$(pgrep -o -x "$(basename ${x:-none})"); [ -n "$p" ] && echo "$p $(stat -c %Y /proc/$p)" > $M; fi
echo; echo "This window closes by itself."; sleep 6
