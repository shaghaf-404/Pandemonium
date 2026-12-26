#!/bin/bash
# The same start as the firewall run, with its own SOAR folder, soar-dc5, and console port 8772. Usage: run-dc5.sh grc | console | watch | kpis   (the first three each in their own window or background job)
# The run id and the GRC database are still those of run-1902. Set RUN for another run id.
# GRC gets its own new database. The Docker GRC's data is not touched. Port 8765 is free in the EVE boot, because Docker is off.
E=${PRIV_DIR:?set PRIV_DIR to a private folder outside the repo}; CODE=${CODE:-code-main}; PY=${PY:?set PY to the Python that has Blue installed}; OUT=${OUT_DIR:?set OUT_DIR to the folder for results}; P=${GRCPORT:-8765}
export PYTHONIOENCODING=utf-8 PANDEMONIUM_GRC_URL=http://127.0.0.1:$P PANDEMONIUM_RUN_ID=${RUN:-run-1902}
# Python must load Blue from the chosen folder, not from the copy installed in the venv (that happened in run-1901).
export PYTHONPATH="$E/$CODE/blue"; W=$(cd $E/soar-dc5 && $PY -c "import pandemonium_blue as p; print(p.__file__.replace(chr(92),'/'))")
case $W in $E/$CODE/blue/*) echo "Blue code: $W ($(git -C $E/$CODE rev-parse --short HEAD))" >&2;; *) echo "STOP: wrong Blue code: $W" >&2; exit 1;; esac
case $1 in
grc) cd $E/$CODE; mkdir -p $E/grc-db-1902; $PY -B grc/server.py --db $E/grc-db-1902/grc.sqlite3 --port $P & G=$!; trap 'kill $G' EXIT; sleep 6
     cd blue; $PY $E/soar-dc5/run_blue.py grc --var $E/soar-dc5 export $E/grc-db-1902/import.json && curl -sf -X POST -H 'Content-Type: application/json' --data-binary @$E/grc-db-1902/import.json http://127.0.0.1:$P/api/v1/assets/import | cut -c1-120; echo
     curl -s http://127.0.0.1:$P/api/v1/assets/profile | grep -q '"WS-01"' && echo "GRC READY, WS-01 is listed" || echo "GRC HAS NO WS-01: the case would be refused"; wait $G;;
console) cd $E/$CODE/blue; exec $PY -u $E/soar-dc5/run_blue.py soar --var $E/soar-dc5 serve --host 127.0.0.1 --port 8772;;
watch) cd $E/$CODE/blue; exec $PY -u $E/soar-dc5/run_blue.py soar --var $E/soar-dc5 watch --env lab --no-triage --window 120 --interval 10;;
kpis) cd $E/$CODE/blue; exec $PY $E/soar-dc5/run_blue.py grc --var $E/soar-dc5 kpis ${RUN:-run-1902} --out $OUT/grc-kpis-${RUN:-run-1902}.csv;;
*) echo "grc | console | watch | kpis"; exit 2;;
esac
