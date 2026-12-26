#!/bin/bash
# After EVE starts: copy DC-01's alerts of 25 Dec, 21:07 to 21:42 UTC, and count what Blue makes of them. Reads only.
export MSYS_NO_PATHCONV=1 PYTHONIOENCODING=utf-8 PYTHONDONTWRITEBYTECODE=1; N=${LAB_DIR:?set LAB_DIR to the folder with eve.sh, fw.sh and lab_cfg}; O=${OUT_DIR:?set OUT_DIR to the folder for results}/dc-quiet; P=${PY:?set PY to the Python that has Blue installed}; C=${BLUE_DIR:?set BLUE_DIR to the blue folder}; T=${CASES_PY:?set CASES_PY to cases.py}; mkdir -p $O
bash $N/eve.sh "docker exec pandemonium-blue-wazuh.manager-1 sh -c 'cd /var/ossec/logs/alerts; (cat 2026/Dec/ossec-alerts-25.json 2>/dev/null || zcat 2026/Dec/ossec-alerts-25.json.gz) | grep -a \"\\\"name\\\":\\\"DC-01\\\"\"'" > $O/dc-25.jsonl; wc -l $O/dc-25.jsonl
$P - $O <<'Q'
import json,sys,collections
o=sys.argv[1]; n=0; c=collections.Counter(); ts=[]; bad=0
with open(o+"/quiet.jsonl","w",encoding="utf-8") as f:
    for l in open(o+"/dc-25.jsonl",encoding="utf-8",errors="replace"):
        try:a=json.loads(l)
        except ValueError: bad+=1; continue
        if "2026-12-25T21:07:10"<=a["timestamp"][:19]<"2026-12-25T21:42:00":
            f.write(l); n+=1; ts.append(a["timestamp"]); c[(a["rule"]["id"],a["rule"]["level"],a["rule"]["description"][:70])]+=a["rule"]["level"]>=7
print(n,"alerts",min(ts,default=None),max(ts,default=None),"unreadable",bad); print([x for x in c.most_common(10) if x[1]])
Q
cd $C && $P -m pandemonium_blue normalize --wazuh-file $O/quiet.jsonl --out $O/ev | head -2; $P -m pandemonium_blue detect $O/ev/events.jsonl --out $O/det | tail -8
$P $T $C $O/cases $O/quiet.jsonl 30 | tail -12
