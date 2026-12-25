"""DEP-02 (the no-cheating rule): exercise tags never reach an ML feature.

The SRS asks the team to prove in the oral defense that X-Exercise-Run-ID
(and Red's X-Attack-Stage) is used only for correlation and scoring and is
stripped before ML feature extraction. These tests are that proof:

1. no feature name refers to a run, stage, label, finding or address;
2. changing every exercise and label field on the same traffic leaves the
   feature matrix byte-for-byte identical (only ``y`` follows the label);
3. a run id that Red hides in the User-Agent or the URL does not change any
   feature either.
"""
from __future__ import annotations

import copy
import re

import pytest

np = pytest.importorskip("numpy")

from pandemonium_blue.detect.ml.features import FEATURES, build_features, strip_exercise_tags

TAG_FIELDS = ("exercise_run_id", "run_id_source", "attack_stage", "finding_id", "label_source", "attack_class", "dataset")


def _traffic(ua: str = "curl/8.5", url: str = "/login?user=admin") -> list[dict]:
    events = []
    for i in range(30):
        uid = f"C{i:04d}"
        t = f"2026-12-14T10:{i // 6:02d}:{(i * 10) % 60:02d}.000000Z"
        events.append({"event_id": f"evt-{i:016x}", "timestamp": t, "sensor": "zeek", "kind": "event", "category": "flow",
                       "raw_ref": f"conn.log:{i}", "flow_ref": f"zeek:{uid}", "protocol": "tcp", "app_protocol": "http",
                       "source": {"ip": "203.0.113.10", "port": 40000 + i}, "destination": {"ip": "172.16.10.10", "port": 80},
                       "network": {"start": t, "duration": 0.2 + i / 100, "bytes_out": 300 + i, "bytes_in": 900,
                                   "packets_out": 5, "packets_in": 4, "state": "SF", "history": "ShADadFf"},
                       "exercise_run_id": "run-0042", "run_id_source": "header", "attack_stage": "initial-access",
                       "finding_id": "find-1a2b", "label": "malicious" if i % 2 else "benign",
                       "label_source": "steplog", "attack_class": "web" if i % 2 else None, "dataset": "lab/run-0042"})
        events.append({"event_id": f"evt-h{i:015x}", "timestamp": t, "sensor": "zeek", "kind": "event", "category": "http",
                       "raw_ref": f"http.log:{i}", "flow_ref": f"zeek:{uid}",
                       "source": {"ip": "203.0.113.10"}, "destination": {"ip": "172.16.10.10", "port": 80},
                       "details": {"method": "POST", "url": url, "user_agent": ua, "status": 401},
                       "exercise_run_id": "run-0042", "attack_stage": "initial-access"})
    return events


def test_no_feature_names_an_exercise_tag_label_or_address():
    bad = re.compile(r"run|stage|label|finding|exercise|attack_class|(^|_)ip($|_)|addr|community|uid", re.I)
    dns_name_parts = {"dns_labels", "dns_label_max"}       # the dots in a DNS query name, not a ground-truth label
    assert not [f for f in FEATURES if bad.search(f) and f not in dns_name_parts]


def test_features_ignore_every_exercise_and_label_field():
    base = _traffic()
    other = copy.deepcopy(base)
    for e in other:
        for k in (*TAG_FIELDS, "label"):
            e.pop(k, None)
    flipped = copy.deepcopy(base)
    for e in flipped:
        e["exercise_run_id"], e["attack_stage"], e["finding_id"] = "run-9999", "exfiltration", "find-ffff"
    a, b, c = (build_features(x, "t", progress=False) for x in (base, other, flipped))
    assert a.X.shape[0] == 30
    assert np.array_equal(a.X, b.X) and np.array_equal(a.X, c.X)
    assert a.y.sum() == 15 and b.y.sum() == 0          # only y follows the label, never X


def test_run_id_hidden_in_user_agent_or_url_does_not_change_features():
    plain = build_features(_traffic(ua="curl/8.5", url="/login?user=admin"), "t", progress=False)
    tagged = build_features(_traffic(ua="curl/8.5 (run-0042)", url="/login?user=admin"), "t", progress=False)
    assert np.array_equal(plain.X, tagged.X)
    assert strip_exercise_tags("Mozilla/5.0 run-0042") == "Mozilla/5.0"
    assert strip_exercise_tags("/a?x=1&X-Exercise-Run-Id=run-0042") == "/a?x=1&"
