"""No request may stall the watcher: the rules' patterns stay fast on text built to slow them down.

Each pattern runs in a child process with a time limit, because a runaway match cannot be interrupted from outside.
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

RULES = Path(__file__).resolve().parents[1] / "pandemonium_blue" / "detect" / "rules" / "sigma"
LIMIT_SEC = 20          # for all inputs of one rule; a healthy rule needs well under a second
STARTS = ["/a?x=", "/a?x=union", "/a?x='", "/a?x=%27 or ", "/a?x=sleep", "/a.php?x=", "/a?x=;", "/a?x=<", "/a?x=into", "/login?"]
PARTS = ["/*a*/", "/**/", "/*", "*/", "/***", " ", "+", "%20", "%27", "'", "'a", "a", "1", "=", "&", "..", "../", "%2e", "%25",
         ";", "|", "<", "%3c", "http://", ".1", ".txt", "or ", "union ", "all ", "cmd=", ".php?"]
CHILD = """
import json, re, sys
job = json.load(sys.stdin)
for p in job["patterns"]:
    rx = re.compile(p, re.I)
    for text in job["texts"]:
        rx.search(text)
"""


def _patterns(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if "|re" in str(key):
                yield from (value if isinstance(value, list) else [value])
            else:
                yield from _patterns(value)
    elif isinstance(node, list):
        for item in node:
            yield from _patterns(item)


@pytest.mark.parametrize("path", sorted(RULES.rglob("*.yml")), ids=lambda p: p.stem)
def test_patterns_stay_fast(path):
    docs = yaml.safe_load_all(path.read_text(encoding="utf-8"))
    patterns = [p for doc in docs for p in _patterns((doc or {}).get("detection"))]
    if not patterns:
        pytest.skip("no regular expression in this rule")
    texts = [start + part * (2000 // len(part)) + "!" for start in STARTS for part in PARTS]
    subprocess.run([sys.executable, "-c", CHILD], input=json.dumps({"patterns": patterns, "texts": texts}),
                   text=True, timeout=LIMIT_SEC, check=True)
