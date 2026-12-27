#!/bin/bash
tail -n 60 -F ~/pandemonium/live/live.log 2>/dev/null | sed -u -E 's/\b(OK|PASS|PASSED)\b/\x1b[1;32m\1\x1b[0m/g; s/\b(FAIL|FAILED|WRONG|EMPTY|SLOW)\b/\x1b[1;31m\1\x1b[0m/g; s/^(\[[0-9:]+\])/\x1b[1;36m\1\x1b[0m/'
