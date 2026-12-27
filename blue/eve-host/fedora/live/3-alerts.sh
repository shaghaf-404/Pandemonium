#!/bin/bash
cd ~/pandemonium; S="ssh -tt -o LogLevel=QUIET -F vm/lab_cfg eve"
while true; do ./lab.sh ssh 'cat > /tmp/eve_alerts.py' < live/eve_alerts.py 2>/dev/null && $S 'exec python3 -u /tmp/eve_alerts.py' 2>/dev/null; echo "Waiting for EVE"; sleep 10; done
