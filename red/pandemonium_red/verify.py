"""The verification layer — anti-hallucination.

A finding is only trusted when a ``Verifier`` confirms it *programmatically*
(by actually re-running a tool and reading real evidence), never because a
model said so. This file defines the interface, a registry, and the first
concrete check. Richer checks per vulnerability class are added in later steps.

This is the highest-value graded piece (M04-02 / M04-03), so it is deliberately
its own layer, separate from the LLM that proposes findings.
"""
from __future__ import annotations

import re
from abc import ABC, abstractmethod

from .allowlist import extract_host
from .exceptions import PandemoniumRedError
from .executor import Executor
from .findings import Finding
from .trust import (
    make_record, record_problems, same_target, trust_source,
)

# Severity markers nuclei prints for a match, e.g. "[high]".
SERIOUS_SEVERITIES = ("[critical]", "[high]", "[medium]")

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# nmap's port table: "3000/tcp  open  http". The state column must be exactly "open"
# ("open|filtered", "filtered", "closed" and prose containing the word do not count).
_OPEN_PORT = re.compile(r"^\s*(\d{1,5})/(tcp|udp)\s+open\s+(\S.*)?$", re.IGNORECASE)
_REPORT_FOR = re.compile(r"scan report for\s+(.+)$", re.IGNORECASE)
# nuclei: "[template-id] [protocol] [severity] matched-url ..."
_NUCLEI = re.compile(
    r"^\s*\[(?P<tpl>[A-Za-z0-9][A-Za-z0-9._:/-]{0,100})\]\s+\[(?P<proto>[A-Za-z0-9._-]+)\]\s+"
    r"\[(?P<sev>critical|high|medium)\]\s+(?P<url>\S+)", re.IGNORECASE)


def open_port_lines(raw: str, target: str = "") -> list[str]:
    """Port-table lines whose state is exactly ``open``.

    If the output names the host(s) it scanned ("Nmap scan report for ..."), at least
    one must be ``target``'s host; output about some other host proves nothing about
    this target. Output that names no host is judged on the port table alone.
    """
    text = _ANSI.sub("", raw or "")
    lines = text.splitlines()
    hosts = [m.group(1).strip() for ln in lines if (m := _REPORT_FOR.search(ln))]
    if hosts and target:
        want = extract_host(target).strip("[]").lower()
        names = set()
        for h in hosts:  # "name (1.2.3.4)" or "1.2.3.4"
            names.update(re.findall(r"[A-Za-z0-9._:-]+", h.lower()))
        if want not in names:
            return []
    return [ln.strip() for ln in lines if _OPEN_PORT.match(ln)]


def web_template_hits(raw: str, target: str = "") -> list[tuple[str, str, str]]:
    """Well-formed nuclei match lines as (line, template_id, severity).

    A line only counts if it names a template, a protocol and a serious severity AND its
    matched URL is an absolute http(s) URL on ``target``'s host and port. A bare severity
    word, a relative path or another host's URL is not a match for this target.
    """
    hits: list[tuple[str, str, str]] = []
    for line in _ANSI.sub("", raw or "").splitlines():
        m = _NUCLEI.match(line)
        if not m or not m.group("url").lower().startswith(("http://", "https://")):
            continue
        if target and not same_target(m.group("url"), target):
            continue
        hits.append((line.strip(), m.group("tpl"), m.group("sev").lower()))
    return hits


def recon_confirms(raw: str, target: str = "") -> bool:
    """True when a recon scan's output shows at least one open port."""
    return bool(open_port_lines(raw, target))


def web_vuln_hits(raw: str, target: str = "") -> list[str]:
    """The lines of a web scan that are well-formed serious nuclei matches."""
    return [line for line, _, _ in web_template_hits(raw, target)]


class Verifier(ABC):
    """Confirms (or rejects) one class of finding with deterministic evidence."""

    name: str = "verifier"

    @abstractmethod
    def applies_to(self, finding: Finding) -> bool:
        """Whether this verifier knows how to check this finding."""
        raise NotImplementedError

    @abstractmethod
    def verify(self, finding: Finding, executor: Executor) -> bool:
        """Return True and set ``finding.verified_poc`` on success."""
        raise NotImplementedError


class VerifierRegistry:
    """Routes a finding to the first verifier that applies to it.

    This is the only place a finding becomes ``verified``. The resulting
    ``Finding.confirmation`` records how far: ``scanner`` for a scanner template match
    (detected, not exploited), ``exposure`` for a re-scanned open service, ``configuration`` for a header-only check, ``exploit``
    only for a claim whose own oracle reproduced the weakness. Registering a verifier
    trusts its name (``verifier:<name>``) as an evidence source.
    """

    def __init__(self) -> None:
        self._verifiers: list[Verifier] = []

    def register(self, verifier: Verifier) -> None:
        self._verifiers.append(verifier)
        trust_source(f"verifier:{verifier.name}")

    def verify(self, finding: Finding, executor: Executor) -> Finding:
        """Run the matching verifier and stamp the finding's status.

        Whatever status, proof or record the finding arrived with is discarded
        first: a proposer cannot pre-verify. No verifier for this finding → it stays
        ``unverified`` and is never reported as real. A verifier that fails →
        ``rejected``. A verifier that returns True but leaves no valid
        ``VerificationRecord`` (right claim, trusted source, independently validated,
        bound to this asset and proof) does **not** verify the finding: it stays
        ``unverified``. Only that combination yields ``verified``, the only status the
        gateway will publish to GRC.
        """
        finding.exploit_status = "unverified"
        finding.verified_poc = ""
        finding.verification = None
        finding.status_note = ""
        finding.inconclusive = False
        finding.unverified_evidence = []
        for verifier in self._verifiers:
            if verifier.applies_to(finding):
                try:
                    ok = verifier.verify(finding, executor)
                except PandemoniumRedError:
                    ok = False
                if finding.inconclusive:
                    # A verifier that could not complete its check neither verifies nor
                    # rejects the finding, whatever it returned: it stays unverified.
                    finding.exploit_status = "unverified"
                    finding.verified_poc = ""
                    finding.verification = None
                    finding.status_note = finding.status_note or "inconclusive: verifier could not complete the check"
                    return finding
                if not ok:
                    finding.exploit_status = "rejected"
                    finding.verified_poc = ""
                    finding.verification = None
                    return finding
                problems = record_problems(finding)
                if problems:
                    finding.exploit_status = "unverified"
                    finding.verified_poc = ""
                    finding.verification = None
                    finding.status_note = "unverified: verifier gave no valid proof — " + "; ".join(problems)
                else:
                    finding.exploit_status = "verified"
                return finding
        return finding


class OpenServiceVerifier(Verifier):
    """Confirm an exposed-service finding by actually re-scanning the target.

    This is the simplest honest verifier: it does not take the agent's word
    that a port is open — it re-runs recon through the executor and only
    confirms the finding if the live scan really reports the port ``open``.
    The exact scan line that proved it becomes the reproducible ``verified_poc``.

    It applies to network-service-discovery findings (MITRE ``T1046``) or any
    finding whose title describes an exposed/open service.
    """

    name = "open-service"
    _KEYWORDS = ("open port", "exposed", "service exposure", "reachable service")

    def _target(self, finding: Finding) -> str:
        # Prefer the concrete address recorded in the first chain step; fall
        # back to the asset id (useful when the asset id is itself an address).
        if finding.chain:
            return finding.chain[0].target
        return finding.target_asset

    def applies_to(self, finding: Finding) -> bool:
        tech = finding.mitre_technique_id or ""
        if tech.startswith("T1046"):
            return True
        title = finding.title.lower()
        return any(k in title for k in self._KEYWORDS)

    def verify(self, finding: Finding, executor: Executor) -> bool:
        target = self._target(finding)
        try:
            # The allowlist is enforced inside executor.run; a refused target
            # or an unreachable tool means we simply cannot confirm.
            result = executor.run("recon", target)
        except PandemoniumRedError:
            return False

        evidence = result.raw or ""
        if not result.ok or not same_target(result.target, target):
            return False
        lines = open_port_lines(evidence, target)
        if not lines:
            return False
        finding.verified_poc = (
            f"re-ran recon on {target}; open service confirmed:\n" + "\n".join(lines)
        ).strip()
        finding.verification = make_record(
            claim="open_service", oracle="port_state_rescan", source=f"verifier:{self.name}",
            asset=finding.target_asset, target=target, observed=lines[0],
            poc=finding.verified_poc, independently_validated=True)
        return True


class WebVulnVerifier(Verifier):
    """Confirm a web-application finding by actually scanning it with nuclei.

    Like OpenServiceVerifier, it does not trust the proposal: it re-runs a real
    web vulnerability scan (``web_scan`` -> nuclei via HexStrike) and only
    confirms the finding if the scan reports a well-formed match (template id,
    protocol, critical/high/medium, matched URL on this target). The exact scan
    line becomes the ``verified_poc``. This is scanner-strength evidence of a known
    vulnerability, recorded as such; it cannot verify exploit-class claims
    (injection, XSS, SSRF, ...), which need a claim-specific oracle.

    It applies to exploit-of-public-facing-app findings (MITRE ``T1190``) or any
    finding whose title describes a web vulnerability.
    """

    name = "web-vuln"
    _KEYWORDS = ("web vuln", "cve-", "vulnerab")
    # Exploit-class claims (injection, XSS, SSRF, ...) need a claim-specific oracle; a
    # nuclei template match cannot prove them, so this verifier refuses to judge them
    # and such findings stay unverified.
    _EXPLOIT_CLASS = ("injection", "xss", "sqli", "cross-site", "ssrf", "idor", "csrf", "rce")

    def _target(self, finding: Finding) -> str:
        if finding.chain:
            return finding.chain[0].target
        return finding.target_asset

    def applies_to(self, finding: Finding) -> bool:
        title = finding.title.lower()
        if any(k in title for k in self._EXPLOIT_CLASS):
            return False
        tech = finding.mitre_technique_id or ""
        if tech.startswith("T1190"):
            return True
        return any(k in title for k in self._KEYWORDS)

    def verify(self, finding: Finding, executor: Executor) -> bool:
        target = self._target(finding)
        try:
            result = executor.run("web_scan", target)
        except PandemoniumRedError:
            return False

        if not result.ok or not same_target(result.target, target):
            return False
        hits = web_template_hits(result.raw or "", target)
        if not hits:
            return False
        finding.verified_poc = (
            f"ran web scan on {target}; scanner template match (detected by nuclei, "
            "not exploited):\n" + "\n".join(line for line, _, _ in hits)
        ).strip()
        # A scanner match proves a known weakness was detected, not that it was exploited:
        # whatever the proposer called the finding, it leaves verification worded accordingly.
        finding.title = f"Scanner-detected web vulnerability on {finding.target_asset} (not exploited)"
        finding.verification = make_record(
            claim="known_vulnerability", oracle="scanner_template_match",
            source=f"verifier:{self.name}", asset=finding.target_asset, target=target,
            observed=hits[0][0], poc=finding.verified_poc, independently_validated=True,
            strength="scanner")
        return True


def default_registry() -> VerifierRegistry:
    """A registry pre-loaded with the built-in verifiers.

    Wire-up convenience: ``default_registry().verify(finding, executor)`` is the
    one call the rest of the pipeline makes before publishing.
    """
    registry = VerifierRegistry()
    registry.register(OpenServiceVerifier())
    registry.register(WebVulnVerifier())
    return registry


# TODO (later): more concrete verifiers — reflected input confirmed by a
# headless-browser callback, blind SQLi confirmed by boolean/time inference,
# blind SSRF confirmed by an out-of-band listener. Each sets verified_poc to
# reproducible evidence, exactly as WebVulnVerifier does.
