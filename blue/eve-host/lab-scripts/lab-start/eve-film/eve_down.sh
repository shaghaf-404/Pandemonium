# Clean stop of the EVE lab: hosts, then network machines, then containers, then EVE itself. Nothing is forced.
export MSYS_NO_PATHCONV=1; SP="${LAB_DIR:?set LAB_DIR to the folder with eve.sh, fw.sh and lab_cfg}"; S=/c/WINDOWS/System32/OpenSSH/ssh.exe
left='ps -eo args | grep -oE "^/opt/qemu[^ ]*qemu-system.* -name [A-Za-z0-9_-]+" | grep -oE "[A-Za-z0-9_-]+$" | sort -u | tr "\n" " "'
timeout 15 $S -F "$SP/lab_cfg" ws-01 'sudo systemctl poweroff'
bash "$SP/eve.sh" 'D=$(ls -d /opt/unetlab/tmp/0/ed71ec88*/15); for k in 1 2; do ps -eo args | grep -q "[-]name DC-01" && python3 /root/pandemonium-import/mon.py $D/mon2-sock system_powerdown >/dev/null; sleep 12; done; for i in $(seq 1 20); do ps -eo args | grep -qE "[-]name (DC-01|WS-01)" || break; sleep 3; done'
timeout 15 $S -F "$SP/lab_cfg" ctrl-team 'sudo systemctl poweroff'
printf 'nohup sh -c "sleep 6; /sbin/shutdown -p now" >/dev/null 2>&1 &\n' | T=12 bash "$SP/fw.sh"
timeout 15 $S -F "$SP/lab_cfg" core-team 'sudo systemctl poweroff'
r=$(bash "$SP/eve.sh" "for i in \$(seq 1 20); do r=\$($left); [ -z \"\$r\" ] && break; sleep 3; done; echo \"\$r\"")
if [ -n "$(echo $r)" ]; then echo "STILL ON: $r - EVE left running, nothing forced"; exit 1; fi
bash "$SP/eve.sh" 'docker stop -t 40 pandemonium-blue-wazuh.manager-1 pandemonium-blue-suricata-1 pandemonium-blue-wazuh.indexer-1; sync; systemctl poweroff'
echo "EVE told to shut down $(date -u +%T)"
