"""Tests for the execution layer.

These never touch the network: the HexStrike transport (`_send`) is patched
with a canned response, so the whole pipe (allowlist -> build body -> parse)
is exercised offline. The one thing we most want to prove — that the allowlist
blocks a bad target *before* any tool runs — is checked directly.
"""
from __future__ import annotations

import pytest

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.exceptions import TargetNotAllowedError
from pandemonium_red.executor import (
    DryRunExecutor,
    ExecutorError,
    HexStrikeExecutor,
    ToolResult,
    looks_blocked,
)

# A tiny lab allowlist: one network that WEB-01 lives in.
LAB = Allowlist.from_entries(["172.16.10.0/24"])

# What HexStrike's /api/tools/nmap returns (shape taken from its Flask API).
FAKE_NMAP_RESPONSE = {
    "success": True,
    "stdout": "PORT     STATE SERVICE\n3000/tcp open  http",
    "stderr": "",
    "return_code": 0,
}


def _exec(monkeypatch, response=FAKE_NMAP_RESPONSE):
    """A HexStrikeExecutor whose network call is replaced by `response`."""
    ex = HexStrikeExecutor(LAB, base_url="http://127.0.0.1:8888")
    monkeypatch.setattr(ex, "_send", lambda path, body: response)
    return ex


def test_allowlist_blocks_before_any_run(monkeypatch):
    # Target outside the lab must be refused by the base class, and _send
    # must never be called.
    called = {"hit": False}

    ex = HexStrikeExecutor(LAB)
    monkeypatch.setattr(ex, "_send", lambda *a, **k: called.__setitem__("hit", True))

    with pytest.raises(TargetNotAllowedError):
        ex.run("recon", "http://8.8.8.8")
    assert called["hit"] is False


def test_recon_maps_to_nmap_and_parses(monkeypatch):
    ex = _exec(monkeypatch)
    result = ex.run("recon", "http://172.16.10.10:3000")

    assert isinstance(result, ToolResult)
    assert result.ok is True
    assert "3000/tcp open" in result.raw
    assert result.structured["endpoint"] == "/api/tools/nmap"
    # URL was normalised to a bare host for nmap.
    assert result.structured["request"]["target"] == "172.16.10.10"


def test_web_scan_maps_to_nuclei_with_full_url(monkeypatch):
    sent = {}
    ex = HexStrikeExecutor(LAB, base_url="http://127.0.0.1:8888")
    monkeypatch.setattr(
        ex, "_send",
        lambda path, body: sent.update(path=path, body=body) or {"success": True, "stdout": ""},
    )
    ex.run("web_scan", "http://172.16.10.10:3000")

    assert sent["path"] == "/api/tools/nuclei"
    # nuclei scans the full URL, it is NOT reduced to a bare host like nmap.
    assert sent["body"]["target"] == "http://172.16.10.10:3000"
    assert sent["body"]["severity"] == "critical,high,medium"


def test_unknown_tool_raises(monkeypatch):
    ex = _exec(monkeypatch)
    with pytest.raises(ExecutorError):
        ex.run("sqlmap", "http://172.16.10.10")


def test_failed_scan_sets_ok_false(monkeypatch):
    ex = _exec(monkeypatch, response={"success": False, "stderr": "host down"})
    result = ex.run("recon", "172.16.10.10")
    assert result.ok is False


def test_dry_run_still_enforces_allowlist():
    dry = DryRunExecutor(LAB)
    with pytest.raises(TargetNotAllowedError):
        dry.run("recon", "http://1.1.1.1")
    # An allowed target goes through and is recorded.
    out = dry.run("recon", "172.16.10.10")
    assert out.structured["dry_run"] is True
    assert len(dry.calls) == 1


# --- E01: WAF evasion ----------------------------------------------------

def test_looks_blocked_detects_waf():
    assert looks_blocked("HTTP/1.1 403 Forbidden (cloudflare)") is True
    assert looks_blocked("3000/tcp open http") is False


def test_evasion_retries_with_extra_args_when_blocked(monkeypatch):
    calls = []
    # First scan is blocked; the retry (with evasion args) gets through.
    responses = [
        {"success": True, "stdout": "403 Forbidden - blocked by Cloudflare"},
        {"success": True, "stdout": "[CVE-1] [http] [high] /admin"},
    ]

    def fake_send(path, body):
        calls.append(body.get("additional_args", ""))
        return responses[len(calls) - 1]

    ex = HexStrikeExecutor(LAB, evasion=True)
    monkeypatch.setattr(ex, "_send", fake_send)
    result = ex.run("web_scan", "http://172.16.10.10:3000")

    assert len(calls) == 2                       # it retried once
    assert "User-Agent" in calls[1]              # evasion args were added
    assert result.structured["evasion_applied"] is True
    assert result.structured["evaded_block"] is True
    assert "high" in result.raw.lower()


def test_no_evasion_when_disabled(monkeypatch):
    ex = HexStrikeExecutor(LAB, evasion=False)
    monkeypatch.setattr(ex, "_send", lambda p, b: {"success": True, "stdout": "403 forbidden"})
    result = ex.run("web_scan", "http://172.16.10.10:3000")
    assert "evasion_applied" not in result.structured
