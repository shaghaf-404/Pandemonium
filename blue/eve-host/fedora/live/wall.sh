#!/bin/bash
# The demo screen: one window, five parts. Closing it stops nothing in the lab.
unset XDG_CONFIG_HOME GSETTINGS_BACKEND; L=~/pandemonium/live; T="tmux -L pandemonium -f $L/wall.tmux.conf"
$T kill-session -t wall 2>/dev/null; c=0; for i in 1 2 3 4 5 6 7 8; do sleep .3; [ "$(tput cols)" = $c ] && [ $i -gt 4 ] && break; c=$(tput cols); done; c=$(tput cols); r=$(tput lines)
$T new-session -d -s wall -x "$c" -y "$r" "bash $L/2-status.sh"
$T split-window -h -t wall:0.0 -l $(( c - 46 )) "bash $L/3-alerts.sh"
$T split-window -v -t wall:0.1 -l 70% "bash $L/4-dc01.sh"
$T split-window -v -t wall:0.2 -l 58% "bash $L/6-network.sh"
$T split-window -v -t wall:0.3 -l 4 "bash $L/5-connection.sh"
i=0; for t in "1  LAB STATUS" "2  DETECTIONS AND CASES: Suricata, Wazuh, SOAR" "3  DC-01, THE WINDOWS SERVER" "4  FIREWALL AND NETWORK: FW-CORE, CORE-SW, Zeek" "5  CAN WS-01 REACH APP-01?"; do $T select-pane -t wall:0.$i -T "$t"; i=$((i+1)); done
$T set-hook -g client-resized "resize-pane -t wall:0.0 -x 46 ; resize-pane -t wall:0.4 -y 4"
$T attach -t wall; $T kill-session -t wall 2>/dev/null; exit 0
