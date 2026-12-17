"""Tests for the engines TestResult -> Finding evidence adapter."""
from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402

from pandemonium_red.engines import (  # noqa: E402
    CATEGORY_META, Evidence, TestResult, TestStatus, VulnCategory, meta_for, to_finding,
)
from pandemonium_red.findings import Finding  # noqa: E402
from pandemonium_red.gateway import Gateway, GatewayError  # noqa: E402

SCHEMA = pathlib.Path(__file__).resolve().parent.parent / "schemas" / "finding.schema.json"
SQLI_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _result(status=TestStatus.VERIFIED, evidence=True, **kw) -> TestResult:
    kw.setdefault("engine", "web-session")  # evidence must name a trusted producing engine
    r = TestResult(test_id="test-1", category=VulnCategory.SQLI, target="WEB-01",
                   endpoint="http://172.16.10.10:3000/search", status=status, **kw)
    if evidence:
        r.add_evidence("db_oracle", "error-based oracle returned DB version", "SQLITE_VERSION=3.45")
    return r


def test_engines_package_imports():
    import importlib
    mod = importlib.import_module("pandemonium_red.engines")
    for name in ("CATEGORY_META", "meta_for", "to_finding"):
        assert name in mod.__all__ and hasattr(mod, name)


def test_every_category_has_metadata():
    for cat in VulnCategory:
        assert cat.value in CATEGORY_META
        assert set(meta_for(cat)) == {"title", "cwe_id", "stride_category", "mitre_technique_id"}


def test_known_category_metadata():
    m = meta_for(VulnCategory.SQLI)
    assert m["cwe_id"] == "CWE-89" and m["mitre_technique_id"] == "T1190"
    assert meta_for("XSS")["cwe_id"] == "CWE-79"   # string, case-insensitive
    assert meta_for(VulnCategory.IDOR)["cwe_id"] == "CWE-639"


def test_meta_for_returns_copy():
    meta_for("sqli")["cwe_id"] = "tampered"
    assert CATEGORY_META["sqli"]["cwe_id"] == "CWE-89"


@pytest.mark.parametrize("bad", ["nonsense", "", None, 42])
def test_unknown_category_is_safe(bad):
    m = meta_for(bad)
    assert m["cwe_id"] is None and m["mitre_technique_id"] is None and m["title"]


def test_no_category_claims_a_cvss_score():
    assert all("cvss" not in v for v in CATEGORY_META.values())


def test_valid_result_becomes_verified_finding():
    f = to_finding(_result(), exercise_run_id="run-0001")
    assert isinstance(f, Finding)
    assert f.exploit_status == "verified" and f.is_verified
    assert f.target_asset == "WEB-01" and f.exercise_run_id == "run-0001"
    assert f.cwe_id == "CWE-89" and f.mitre_technique_id == "T1190"
    assert "db_oracle" in f.verified_poc and "SQLITE_VERSION" in f.verified_poc
    assert len(f.chain) == 1 and f.chain[0].technique == "T1190"


def test_asset_id_overrides_target():
    r = _result()
    r.target = "http://172.16.10.10:3000"
    assert to_finding(r, asset_id="WEB-01").target_asset == "WEB-01"


@pytest.mark.parametrize("status", [TestStatus.UNVERIFIED, TestStatus.INCONCLUSIVE])
def test_evidence_alone_does_not_verify(status):
    f = to_finding(_result(status=status))
    assert f.exploit_status == "unverified"
    assert f.verified_poc == "" and f.chain == []


def test_rejected_stays_rejected():
    f = to_finding(_result(status=TestStatus.REJECTED))
    assert f.exploit_status == "rejected" and f.verified_poc == ""


def test_verified_without_evidence_is_downgraded():
    assert to_finding(_result(evidence=False)).exploit_status == "unverified"


def test_malformed_evidence_is_ignored():
    r = _result(evidence=False)
    r.evidence = [None, 5, "text", {"kind": "x"}, Evidence("response", "   ")]
    assert to_finding(r).exploit_status == "unverified"
    # A bare HTTP response is no longer proof of SQL injection (TASK 007) ...
    r.evidence.append({"kind": "response", "summary": "ok", "detail": "d"})
    assert to_finding(r).exploit_status == "unverified"
    # ... a well-formed oracle record for this claim, target and engine is.
    r.evidence.append({"kind": "db_oracle", "summary": "ok", "detail": "d", "source": "web-session",
                       "claim": "sqli", "target": "http://172.16.10.10:3000/search",
                       "oracle": "db_oracle", "independently_validated": True})
    f = to_finding(r)
    assert f.exploit_status == "verified" and "[db_oracle] ok" in f.verified_poc
    r.evidence = "not a list"
    assert to_finding(r).exploit_status == "unverified"


def test_bad_inputs_raise_cleanly():
    with pytest.raises(TypeError):
        to_finding({"category": "sqli"})
    r = _result()
    r.target = "  "
    with pytest.raises(ValueError):
        to_finding(r)


def test_unknown_category_result_does_not_crash():
    r = _result()
    r.category = "brand_new_class"
    f = to_finding(r)
    assert f.cwe_id is None and f.mitre_technique_id is None and f.title


def test_result_classification_overrides_only_when_wellformed():
    f = to_finding(_result(cwe_id="CWE-564", mitre_technique="T1059.007", cvss_vector=SQLI_VECTOR))
    assert (f.cwe_id, f.mitre_technique_id, f.cvss_vector) == ("CWE-564", "T1059.007", SQLI_VECTOR)
    g = to_finding(_result(cwe_id="bogus", mitre_technique="1190", cvss_vector="9.8"))
    assert (g.cwe_id, g.mitre_technique_id, g.cvss_vector) == ("CWE-89", "T1190", None)


def test_cvss_never_invented():
    assert to_finding(_result()).cvss_vector is None


def test_long_detail_is_capped():
    r = _result(evidence=False)
    r.add_evidence("response", "big", "A" * 10000)
    assert len(to_finding(r).verified_poc) < 2200


def test_gateway_semantics(tmp_path):
    gw = Gateway(exercise_run_id="run-0001", mode="standalone", out_dir=tmp_path)
    with pytest.raises(GatewayError):
        gw.publish_finding(to_finding(_result(status=TestStatus.UNVERIFIED)))
    with pytest.raises(GatewayError):
        gw.publish_finding(to_finding(_result(evidence=False)))
    out = gw.publish_finding(to_finding(_result(), exercise_run_id="run-0001"))
    payload = json.loads(pathlib.Path(out["written"]).read_text())
    assert payload["provenance"] == "verified" and payload["exercise_run_id"] == "run-0001"


@pytest.mark.parametrize("status", list(TestStatus))
def test_serializes_against_finding_schema(status):
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA.read_text())
    f = to_finding(_result(status=status, cvss_vector=SQLI_VECTOR), exercise_run_id="run-0001")
    jsonschema.Draft7Validator(schema).validate(f.to_dict())
    jsonschema.Draft7Validator(schema).validate(json.loads(f.to_json()))
