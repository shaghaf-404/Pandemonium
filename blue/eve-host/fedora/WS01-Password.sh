#!/bin/bash
# Sets a new sign-in password for labuser on WS-01. What you type stays hidden and is stored nowhere on Fedora.
# Changes nothing else on WS-01: the agent, the network and the key sign-in stay as they are.
cd ~/pandemonium; G=$'\e[1;32m'; R=$'\e[1;31m'; B=$'\e[1m'; N=$'\e[0m'
echo "${B}NEW PASSWORD FOR WS-01${N}"; echo
timeout 30 ssh -F vm/lab_cfg ws-01 true 2>/dev/null || { echo "${R}ERROR: WS-01 does not answer.${N} Next step: press START DEMO, then run this again."; read -rp "Press Enter to close."; exit 1; }
echo "User name: ${B}labuser${N}"; echo "Type a new password twice. Nothing appears while you type. That is normal."; echo
ssh -t -F vm/lab_cfg ws-01 'sudo passwd labuser' 2>/dev/null
if [ "$(ssh -F vm/lab_cfg ws-01 'sudo -n passwd -S labuser' 2>/dev/null | awk '{print $2}')" = P ]; then
  echo; echo "${G}OK: the password is set.${N} In EVE, click WS-01 and sign in as labuser."
else echo; echo "${R}No password was set.${N} Run this again."; fi
read -rp "Press Enter to close."
