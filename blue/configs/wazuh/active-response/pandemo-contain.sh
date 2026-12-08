#!/bin/sh
# Endpoint containment for SOAR's kill_process_isolate_endpoint playbook.
#
#   pandemo-contain kill <process-name>   end every process with that exact name
#   pandemo-contain isolate <soc-ip>      drop all traffic except loopback and the SOC
#   pandemo-contain release               lift the isolation
#
# As a Wazuh active-response command (pandemo-contain in ossec.conf) it gets
# no arguments and reads Wazuh's JSON from stdin; the words above arrive in
# parameters.extra_args. Every argument is checked against a strict pattern
# before use, whoever sent it.
set -eu

if [ $# -eq 0 ]; then
    IFS= read -r line || true
    args=$(printf '%s' "$line" | sed -n 's/.*"extra_args"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' | tr -d '" ' | tr ',' ' ')
    # shellcheck disable=SC2086
    set -- $args
fi

cmd=${1:-}
arg=${2:-}
ipt() { iptables -w "$@"; }
log() { logger -t pandemo-contain "$*" 2>/dev/null || true; echo "$*"; }

case "$cmd" in
  kill)
    printf '%s' "$arg" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' || { log "refused: bad process name"; exit 2; }
    if pkill -KILL -x "$arg"; then log "killed $arg"; else log "no process named $arg"; fi
    ;;
  isolate)
    printf '%s' "$arg" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || { log "refused: bad SOC address"; exit 2; }
    for c in PANDEMO_ISO_IN PANDEMO_ISO_OUT; do ipt -N "$c" 2>/dev/null || ipt -F "$c"; done
    ipt -A PANDEMO_ISO_IN -i lo -j ACCEPT
    ipt -A PANDEMO_ISO_IN -s "$arg" -j ACCEPT
    ipt -A PANDEMO_ISO_IN -j DROP
    ipt -A PANDEMO_ISO_OUT -o lo -j ACCEPT
    ipt -A PANDEMO_ISO_OUT -d "$arg" -j ACCEPT
    ipt -A PANDEMO_ISO_OUT -j DROP
    ipt -C INPUT -j PANDEMO_ISO_IN 2>/dev/null || ipt -I INPUT 1 -j PANDEMO_ISO_IN
    ipt -C OUTPUT -j PANDEMO_ISO_OUT 2>/dev/null || ipt -I OUTPUT 1 -j PANDEMO_ISO_OUT
    log "isolated; only $arg is reachable"
    ;;
  release)
    while ipt -D INPUT -j PANDEMO_ISO_IN 2>/dev/null; do :; done
    while ipt -D OUTPUT -j PANDEMO_ISO_OUT 2>/dev/null; do :; done
    for c in PANDEMO_ISO_IN PANDEMO_ISO_OUT; do ipt -F "$c" 2>/dev/null || true; ipt -X "$c" 2>/dev/null || true; done
    log "released"
    ;;
  *)
    log "usage: pandemo-contain kill <name> | isolate <soc-ip> | release"; exit 2 ;;
esac
