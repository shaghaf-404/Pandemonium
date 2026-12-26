"""score.py BLUE_DIR ALERTS EVENTS TARGETS_CSV : Blue's rules on what real Wazuh kept. Event times are put back from the recording."""
import csv, json, os, sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
al = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8")]; files = {json.loads(l)["name"]: json.loads(l)["file"] for l in open(sys.argv[3], encoding="utf-8")}
rows = list(csv.DictReader(open(sys.argv[4], encoding="utf-8"))); sys.path.insert(0, sys.argv[1]); os.chdir(sys.argv[1])
from pandemonium_blue.normalize import Normalizer
from pandemonium_blue.detect.sigma import Detector, RuleSet
from pandemonium_blue.detect.ruletest import SIGMA_DIR
from pandemonium_blue.detect import winlogs
R = RuleSet.load(SIGMA_DIR); stems = winlogs._rule_stems(R); by = defaultdict(list)
for i, a in enumerate(al):
    w = a["data"]["win"]["system"]; a["timestamp"] = w["systemTime"].replace(" ", "T"); by[files[w["message"].strip('"').split()[-1]]].append((i, a))
got = {}
for f, items in by.items():
    N = Normalizer(now=lambda: datetime.now(timezone.utc)); ev = [e.to_dict() for e in (N.process("wazuh", str(i), a) for i, a in items) if e]
    ev.sort(key=lambda e: e["timestamp"]); got[f] = {stems.get(d["detector"].split(":")[-1], d["detector"]) for d in Detector(R).run(ev)}
hit = Counter(); tot = Counter(); miss = []
for r in rows:
    tot[r["rule"]] += 1; ok = r["rule"] in got.get(r["file"], ()); hit[r["rule"]] += ok
    if not ok: miss.append((r["rule"], r["file"]))
print(len(al), "alerts; caught", sum(hit.values()), "of", len(rows), {k: f"{hit[k]}/{v}" for k, v in tot.items()}); print("  missed:", miss)
