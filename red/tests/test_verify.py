"""Tests for the verification layer (anti-hallucination).

A fake executor returns canned scan output so the whole decision — confirm vs
reject vs leave unverified — is exercised offline, with no network and no
HexStrike. The key guarantee under test: nothing becomes ``verified`` without
real evidence.
"""
from __future__ import annotations

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.executor import Executor, ToolResult
from pandemonium_red.findings import ChainStep, Finding
from pandemonium_red.verify import (
    OpenServiceVerifier,
    VerifierRegistry,
    WebVulnVerifier,
    default_registry,
)

LAB = Allowlist.from_entries(["172.16.10.0/24"])


class FakeExecutor(Executor):
    """An executor that returns a fixed ToolResult (allowlist still enforced)."""

    def __init__(self, raw: str, ok: bool = True) -> None:
        super().__init__(LAB)
        self._raw = raw
        self._ok = ok

    def _run(self, tool: str, target: str, **kwargs) -> ToolResult:
        return ToolResult(tool=tool, target=target, ok=self._ok, raw=self._raw)


def _service_finding(target: str = "172.16.10.10") -> Finding:
    return Finding(
        target_asset="WEB-01",
        title="Exposed HTTP service on WEB-01",
        mitre_technique_id="T1046",
        chain=[ChainStep(order=1, target=target, technique="T1046")],
    )


def test_applies_to_network_service_finding():
    v = OpenServiceVerifier()
    assert v.applies_to(_service_finding()) is True
    # An unrelated finding is not this verifier's job.
    other = Finding(target_asset="APP-01", title="Weak password policy")
    assert v.applies_to(other) is False


def test_confirmed_when_scan_shows_open():
    ex = FakeExecutor("PORT     STATE SERVICE\n3000/tcp open  http")
    finding = default_registry().verify(_service_finding(), ex)
    assert finding.exploit_status == "verified"
    assert "open" in finding.verified_poc.lower()
    assert "3000/tcp" in finding.verified_poc


def test_rejected_when_scan_shows_nothing_open():
    ex = FakeExecutor("PORT     STATE SERVICE\n3000/tcp closed http", ok=True)
    finding = default_registry().verify(_service_finding(), ex)
    assert finding.exploit_status == "rejected"
    assert finding.verified_poc == ""  # no false evidence


def test_unverified_when_no_verifier_matches():
    ex = FakeExecutor("whatever")
    finding = Finding(target_asset="APP-01", title="Weak password policy")
    out = VerifierRegistry().verify(finding, ex)  # empty registry
    assert out.exploit_status == "unverified"


def test_rejected_when_target_outside_allowlist():
    # The executor's allowlist refuses 8.8.8.8, so the scan never runs and the
    # finding cannot be confirmed — it must not be marked verified.
    ex = FakeExecutor("3000/tcp open http")
    finding = _service_finding(target="8.8.8.8")
    out = default_registry().verify(finding, ex)
    assert out.exploit_status == "rejected"
    assert out.verified_poc == ""


# --- WebVulnVerifier (nuclei) -------------------------------------------

def _web_finding(target: str = "http://172.16.10.10:3000") -> Finding:
    return Finding(
        target_asset="WEB-01",
        title="Exploit public-facing application on WEB-01",
        mitre_technique_id="T1190",
        chain=[ChainStep(order=1, target=target, technique="T1190")],
    )

# A nuclei match line: [template] [protocol] [severity] matched-url
NUCLEI_HIT = "[CVE-2021-1234] [http] [high] http://172.16.10.10:3000/admin"


def test_web_verifier_applies_to_web_finding():
    v = WebVulnVerifier()
    assert v.applies_to(_web_finding()) is True
    assert v.applies_to(_service_finding()) is False  # recon finding isn't its job


def test_web_vuln_confirmed_on_serious_severity():
    finding = default_registry().verify(_web_finding(), FakeExecutor(NUCLEI_HIT))
    assert finding.exploit_status == "verified"
    assert "high" in finding.verified_poc.lower()
    assert "CVE-2021-1234" in finding.verified_poc


def test_web_vuln_rejected_when_no_serious_finding():
    # nuclei ran but found nothing worth reporting.
    finding = default_registry().verify(_web_finding(), FakeExecutor("[inf] no issues"))
    assert finding.exploit_status == "rejected"
    assert finding.verified_poc == ""
