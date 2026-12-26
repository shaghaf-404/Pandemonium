"""make_samples.py TARGETS_CSV SAMPLES OUT : every record of the target sample files as raw Windows XML, one JSON line each."""
import csv, json, re, sys
from collections import Counter
from pathlib import Path
from Evtx.Evtx import Evtx
def native(x):
    x = re.sub(r"<\?xml.*?\?>", "", x).strip()
    x = re.sub(r'\s[A-Za-z]+=""', "", x); x = re.sub(r">\n<", "><", x)
    x = re.sub(r"<(\w+)((?: [^<>]*)?)></\1>", r"<\1\2/>", x)
    return re.sub(r'(\s[A-Za-z][\w:.-]*)="([^"]*)"', r"\1='\2'", x)
want = sorted({r["file"] for r in csv.DictReader(open(sys.argv[1], encoding="utf-8"))}); c = Counter()
paths = {p.name: p for p in Path(sys.argv[2]).rglob("*.evtx")}
with open(sys.argv[3], "w", encoding="utf-8", newline="\n") as f:
    for i, n in enumerate(want):
        with Evtx(str(paths[Path(n).name])) as log:
            for r in log.records():
                try: x = native(r.xml())
                except Exception: c["damaged"] += 1; continue
                if len(x) > 60000: c["too long"] += 1; continue
                f.write(json.dumps({"name": f"{i}", "file": n, "xml": x}) + "\n"); c["events"] += 1
print(len(want), "files", dict(c))
