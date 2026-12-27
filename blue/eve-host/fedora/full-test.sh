#!/bin/bash
# One complete dry-run pass: checks every part, one harmless attack, the case, the AI. Every line also goes to the live log.
cd ~/pandemonium; S=live/say; P=0; Q=0
ok() { $S "$1   OK"; echo "OK    $1"; P=$((P+1)); }; no() { $S "$1   FAIL"; echo "FAIL  $1"; Q=$((Q+1)); }
t() { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else no "$n"; fi; }
e() { timeout 25 ./lab.sh ssh "$@"; }
$S "COMPLETE TEST starts"
o=$(e /opt/pandemonium-soc/status.sh | sed 's/\x1b\[[0-9;]*m//g')
[ "$(grep -A5 'EVE machines' <<<"$o" | grep -c ' OK ')" = 5 ] && ok "5 of 5 machines are on" || no "5 machines on"
[ "$(grep -cE 'agent .*Active' <<<"$o")" = 2 ] && ok "Both Wazuh agents are active (WS-01, DC-01)" || no "Wazuh agents"
[ "$(grep -A10 'Docker containers' <<<"$o" | grep -c ' OK ')" = 10 ] && ok "10 of 10 containers are running" || no "10 containers"
for u in "SOC console 127.0.0.1:8772/healthz http" "GRC 127.0.0.1:8767/api/v1/health http" "EVE page 127.0.0.1:8443/ https"; do n=${u% 127*}; r=${u#"$n "}; t "$n answers on this laptop" test "$(curl -sk -o /dev/null -m 8 -w '%{http_code}' "${r#* }://${r% *}")" = 200; done
[ "$(e 'docker exec pandemonium-soc-blue-console-1 grep -m1 default_mode /app/configs/soar/soar.yaml')" = "default_mode: dry-run" ] && ok "SOAR is in dry-run" || no "SOAR dry-run"
v=$(./vpn.sh check); grep -q 'guard: active' <<<"$v" && ok "CTRL-BLUE's protection is active" || no "CTRL-BLUE's protection"; grep -q 'plugged into the lab' <<<"$v" && ok "Team VPN is connected" || no "Team VPN"
[ "$1" = --no-attack ] && { $S "CHECK without an attack: $P passed, $Q failed"; echo "$P passed, $Q failed"; exit; }
t "Small test web server is ready" ./lab.sh webtest
$S "Harmless attack: port check and 6 web requests from WS-01"; a=$(date -u +%FT%T); s=$(date +%s)
timeout 25 ssh -F vm/lab_cfg ws-01 'bash -s' < vm/detect_test_standin.sh >/dev/null 2>&1
for i in $(seq 20); do c=$(e "docker logs --since ${a}Z pandemonium-soc-blue-watch-1 2>&1 | grep -oE 'case inc-[0-9a-f]+: [0-9]+ detections on WS-01' | tail -1"); [ -n "$c" ] && break; sleep 2; done
[ -n "$c" ] && ok "Suricata, Wazuh and SOAR: $c, after $(($(date +%s)-s)) s" || no "No SOAR case within 40 s"
d=$(e "docker exec pandemonium-blue-wazuh.manager-1 tail -n 3000 /var/ossec/logs/alerts/alerts.json | grep -c '\"name\":\"DC-01\"'"); [ "${d:-0}" -gt 0 ] && ok "DC-01's Windows events reach Wazuh ($d recent)" || no "DC-01's events"
free -m | awk 'NR==2{a=$7} NR==3{print "Fedora: " a " MB available, " $3 " MB swap used"}' | tee >($S -); e free -m | awk 'NR==2{a=$7} NR==3{print "EVE: " a " MB available, " $3 " MB swap used"}' | tee >($S -)
$S "COMPLETE TEST: $P passed, $Q failed. The AI is now writing its answer (4 to 6 minutes)"; echo "$P passed, $Q failed; attack at ${a}Z"
