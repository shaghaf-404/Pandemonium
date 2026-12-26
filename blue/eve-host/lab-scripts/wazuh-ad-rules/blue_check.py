"""blue_check.py BLUE_DIR ALERTS : which Blue Sigma rules fire on each alert, one alert at a time."""
import json, os, sys
from datetime import datetime, timezone
al = [json.loads(l) for l in open(sys.argv[2], encoding="utf-8")]; sys.path.insert(0, sys.argv[1]); os.chdir(sys.argv[1])
from pandemonium_blue.normalize import Normalizer
from pandemonium_blue.detect.sigma import Detector, RuleSet
from pandemonium_blue.detect.ruletest import SIGMA_DIR
N = Normalizer(now=lambda: datetime.now(timezone.utc)); R = RuleSet.load(SIGMA_DIR)
for i, a in enumerate(al):
    e = N.process("wazuh", str(i), a).to_dict()
    print(a["data"]["win"]["system"]["message"], a["rule"]["id"], [d["detector"] for d in Detector(R).run([e])] or "no Blue rule")
