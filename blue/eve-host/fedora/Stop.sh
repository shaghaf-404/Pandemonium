#!/bin/bash
# Shuts the whole lab down properly. About 3 to 4 minutes. Always do this before the laptop is shut down.
cd ~/pandemonium; live/say "STOP: the whole lab"
./lab.sh stop-all 2>&1 | tee >(live/say -); r=${PIPESTATUS[0]}
[ "$r" = 0 ] && live/say "STOP finished   OK" || live/say "STOP did not finish   FAIL"
read -rp "Press Enter to close this window." || true
