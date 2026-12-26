"""M09-03: distinguish logical access evidence from facility entry."""
import json
import sys
import unittest
from pathlib import Path

GRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(GRC))

from governance import compliance_drift
from standards_engine import Corpus, map_document


class DriftScopeTest(unittest.TestCase):
    def test_web_finding_does_not_imply_facility_entry(self):
        finding = json.loads((GRC / "examples/finding.json").read_text(encoding="utf-8"))
        profile = {"applicable_standards": ["ISO27001", "PCIDSS", "PDPL"], "data_classes": ["pii"]}
        drift = compliance_drift(Corpus(), profile, finding)
        controls = {c["control_id"] for c in drift["controls"]}
        self.assertIn("ISO27001:A.8.2", controls)
        self.assertIn("PCIDSS:7.2.1", controls)
        self.assertNotIn("PCIDSS:9.2.1", controls)
        self.assertIn("PDPL:Art.7", {c["control_id"] for c in drift["notification_review"]})

    def test_facility_entry_remains_mappable(self):
        clause = {"clause_id": "p1-1", "page": 1,
                  "text": "The organization shall control physical entry to facilities holding cardholder data."}
        report = map_document(Corpus(), [clause], "Synthetic facility policy", ["PCIDSS"], use_llm=False)
        links = report["requirements"][0]["mappings"]
        self.assertIn("PCIDSS:9.2.1", {m["control_id"] for m in links})
