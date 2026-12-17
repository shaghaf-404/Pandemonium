"""Strict target validation, tested through the real execution boundary.

The important assertion is not "a helper rejects a string" but "for a rejected
target, no request is ever built for HexStrike": ``urllib.request.urlopen`` is
patched to fail the test if it is touched, ``HexStrikeExecutor._send`` is a spy,
and ``DryRunExecutor`` must record no call. No test touches the network or DNS.
"""
from __future__ import annotations

import urllib.request

import pytest

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.exceptions import PandemoniumRedError, TargetNotAllowedError
from pandemonium_red.executor import DryRunExecutor, HexStrikeExecutor
from pandemonium_red.findings import Finding
from pandemonium_red.target import InvalidTargetError, validate_target
from pandemonium_red.verify import WebVulnVerifier

LAB = Allowlist.from_entries(["172.16.10.0/24", "::1/128"], hostnames=["web-01.lab"], resolve=False)
OK_RESPONSE = {"success": True, "stdout": "3000/tcp open http\n[CVE-1] [http] [high] /", "return_code": 0}

TOOLS = ["recon", "nmap", "web_scan", "nuclei"]

VALID = [
    "http://172.16.10.10:3000",
    "https://172.16.10.10",
    "http://172.16.10.10:3000/app/login",
    "http://172.16.10.10/",
    "172.16.10.10",
    "172.16.10.10:8080",
    "web-01.lab",
    "web-01.lab:80",
    "http://web-01.lab:3000/x",
    "[::1]:8080",
    "http://[::1]:3000/x",
]

INVALID = {
    # scheme
    "file:///etc/passwd": "scheme",
    "ftp://172.16.10.10": "scheme",
    "gopher://172.16.10.10:70": "scheme",
    "javascript:alert(1)": "characters",
    "data:text/html,x": "characters",
    "//172.16.10.10": "authority",
    "http:///172.16.10.10": "authority",
    "http://": "authority",
    # userinfo / authority confusion
    "http://user:pw@172.16.10.10": "credentials",
    "http://172.16.10.10@8.8.8.8": "credentials",
    "http://8.8.8.8\\@172.16.10.10": "backslash",
    "http://172.16.10.10:80@evil.example": "credentials",
    "http://a:b:c": "IPv6",
    # ports
    "http://172.16.10.10:0": "port",
    "http://172.16.10.10:65536": "port",
    "http://172.16.10.10:99999": "port",
    "http://172.16.10.10:-1": "characters",
    "http://172.16.10.10:abc": "port",
    "http://172.16.10.10:": "port",
    "http://172.16.10.10:03000": "port",
    # malformed
    "http://[::1": "bracket",
    "http://[::1]x": "after IPv6",
    "http://[::1%eth0]": "percent",
    "http://::1": "IPv6",
    "http://a..b": "host",
    "http://-a.lab": "host",
    "http://evil.com.": "host",
    "172.16.10.10/x": "scheme",
    "http://172.16.10.10:3000/../etc": "path",
    "http://172.16.10.10:3000//x": "path",
    "http://172.16.10.10:3000/%2e%2e/x": "percent",
    # query / fragment (not part of the tool-target contract)
    "http://172.16.10.10:3000/?q=1": "query",
    "http://172.16.10.10:3000/#/login": "fragment",
    # whitespace / control / non-ASCII
    " http://172.16.10.10": "whitespace",
    "http://172.16.10.10 ": "whitespace",
    "http://172.16.10.10\n": "whitespace",
    "http://172.16.10.10\r\nHost: evil": "whitespace",
    "http://172.16.10.10\x00": "whitespace",
    "http://172.16.10.10\t-oX x": "whitespace",
    "http://１７２.16.10.10": "non-ASCII",
    "": "empty",
    # shell metacharacters
    "http://172.16.10.10:3000;id": "characters",
    "http://172.16.10.10:3000$(id)": "characters",
    "http://172.16.10.10:3000`id`": "characters",
    "http://172.16.10.10|id": "characters",
    "http://172.16.10.10&id": "characters",
    "http://172.16.10.10:3000/x>out": "characters",
    "http://172.16.10.10:3000/'x'": "characters",
    "http://172.16.10.10:3000/\"x\"": "characters",
    "http://172.16.10.10:3000/{a,b}": "characters",
    "http://172.16.10.10 -oX /tmp/x": "whitespace",
    # numeric / deceptive host spellings that resolvers still treat as IPs
    "http://0x7f000001": "host",
    "http://2130706433": "host",
    "http://127.1": "IPv4",
    "http://010.1.1.1": "IPv4",
    "http://172.16.10.256": "IPv4",
    "http://172.16.010.10": "IPv4",
}


class _NoNetwork:
    """Fails the test if anything reaches urllib's HTTP layer."""

    def __init__(self, monkeypatch):
        self.hits = 0

        def boom(*a, **k):
            self.hits += 1
            raise AssertionError("an HTTP request was attempted")

        monkeypatch.setattr(urllib.request, "urlopen", boom)


def _hexstrike(monkeypatch, allowlist=LAB, **kw):
    ex = HexStrikeExecutor(allowlist, base_url="http://127.0.0.1:8888", **kw)
    sent: list[tuple[str, dict]] = []

    def spy(path, body):
        sent.append((path, body))
        return OK_RESPONSE

    monkeypatch.setattr(ex, "_send", spy)
    return ex, sent


# --- accepted targets ----------------------------------------------------

@pytest.mark.parametrize("target", VALID)
@pytest.mark.parametrize("tool", TOOLS)
def test_valid_targets_reach_hexstrike(monkeypatch, tool, target):
    ex, sent = _hexstrike(monkeypatch)
    result = ex.run(tool, target)
    assert result.ok and len(sent) == 1


def test_urls_are_forwarded_in_canonical_form(monkeypatch):
    ex, sent = _hexstrike(monkeypatch)
    ex.run("web_scan", "HTTP://172.16.10.10:3000/App")
    assert sent[-1][1]["target"] == "http://172.16.10.10:3000/App"  # scheme lowercased, path untouched
    ex.run("web_scan", "WEB-01.lab:80")
    assert sent[-1][1]["target"] == "web-01.lab:80"
    ex.run("recon", "http://172.16.10.10:3000/app")
    assert sent[-1][1]["target"] == "172.16.10.10"  # nmap still gets a bare host


def test_existing_supported_formats_unchanged(monkeypatch):
    ex, sent = _hexstrike(monkeypatch)
    ex.run("web_scan", "http://172.16.10.10:3000")
    assert sent[-1][1]["target"] == "http://172.16.10.10:3000"
    r = DryRunExecutor(LAB).run("recon", "172.16.10.10:8080")
    assert r.target == "172.16.10.10:8080"


# --- rejected targets never reach HexStrike -------------------------------

@pytest.mark.parametrize("target", list(INVALID))
@pytest.mark.parametrize("tool", TOOLS)
def test_invalid_targets_never_reach_hexstrike(monkeypatch, tool, target):
    net = _NoNetwork(monkeypatch)
    ex, sent = _hexstrike(monkeypatch)
    with pytest.raises(InvalidTargetError):
        ex.run(tool, target)
    assert sent == [] and net.hits == 0


@pytest.mark.parametrize("target", list(INVALID))
def test_invalid_targets_never_reach_http_layer_unmocked(monkeypatch, target):
    # Same check without replacing _send: the real transport must stay untouched.
    net = _NoNetwork(monkeypatch)
    ex = HexStrikeExecutor(LAB, base_url="http://127.0.0.1:8888", evasion=True)
    with pytest.raises(InvalidTargetError):
        ex.run("web_scan", target)
    assert net.hits == 0


@pytest.mark.parametrize("target", list(INVALID)[:20])
def test_dry_run_executor_records_nothing_for_invalid(target):
    dry = DryRunExecutor(LAB)
    with pytest.raises(InvalidTargetError):
        dry.run("recon", target)
    assert dry.calls == []


def test_invalid_target_is_a_refusal_and_has_a_reason():
    with pytest.raises(TargetNotAllowedError) as exc:
        HexStrikeExecutor(LAB).run("recon", "ftp://172.16.10.10")
    assert isinstance(exc.value, PandemoniumRedError) and "scheme" in str(exc.value)


@pytest.mark.parametrize("bad", [None, 5, b"172.16.10.10", ["172.16.10.10"]])
def test_non_string_targets_are_rejected(monkeypatch, bad):
    ex, sent = _hexstrike(monkeypatch)
    with pytest.raises(InvalidTargetError):
        ex.run("recon", bad)
    assert sent == []


# --- allowlist stays mandatory / cannot be bypassed -----------------------

@pytest.mark.parametrize("target", [
    "http://8.8.8.8",                       # plainly outside the lab
    "http://172.16.10.10.evil.example",     # lab IP used as a hostname prefix
    "https://web-01.lab.evil.example",      # lab name used as a prefix
    "http://[::2]:3000",                    # other IPv6
    "http://[::ffff:8.8.8.8]",              # IPv4-mapped IPv6 pointing outside
])
def test_valid_but_off_list_targets_are_still_refused(monkeypatch, target):
    net = _NoNetwork(monkeypatch)
    ex, sent = _hexstrike(monkeypatch)
    with pytest.raises(TargetNotAllowedError) as exc:
        ex.run("web_scan", target)
    assert not isinstance(exc.value, InvalidTargetError)  # well-formed, but not allowed
    assert sent == [] and net.hits == 0


def test_validator_and_allowlist_must_agree_on_the_host(monkeypatch):
    class Liar(Allowlist):
        def enforce(self, target):
            return "172.16.10.99"  # pretends to have checked a different host

    ex, sent = _hexstrike(monkeypatch, allowlist=Liar.from_entries(["172.16.10.0/24"]))
    with pytest.raises(InvalidTargetError):
        ex.run("web_scan", "http://172.16.10.10:3000")
    assert sent == []


def test_runner_receives_only_the_validated_form(monkeypatch):
    seen = []

    class Spy(DryRunExecutor):
        def _run(self, tool, target, **kw):
            seen.append(target)
            return super()._run(tool, target, **kw)

    Spy(LAB).run("recon", "HTTP://172.16.10.10:3000")
    assert seen == ["http://172.16.10.10:3000"]


# --- callers that catch refusals keep working ----------------------------

def test_verifier_treats_invalid_target_as_unverified(monkeypatch):
    net = _NoNetwork(monkeypatch)
    ex, sent = _hexstrike(monkeypatch)
    finding = Finding(target_asset="WEB-01", title="SQL injection",
                      mitre_technique_id="T1190")
    finding.target_asset = "http://172.16.10.10:3000;id"
    assert WebVulnVerifier().verify(finding, ex) is False
    assert sent == [] and net.hits == 0


# --- validator contract (cheap, but the tests above are what matter) ------

def test_validate_target_parts():
    t = validate_target("https://web-01.lab:8443/a/b")
    assert (t.scheme, t.host, t.port, t.path) == ("https", "web-01.lab", 8443, "/a/b")
    v6 = validate_target("::1")
    assert v6.is_ipv6 and v6.canonical == "[::1]"
    assert validate_target("172.16.10.10").scheme is None
