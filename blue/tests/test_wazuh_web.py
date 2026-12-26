"""Wazuh rule 100103 lets suspicious web requests through, so Blue's web rules also work on live traffic.

Blue reads Wazuh's alerts only, and Wazuh keeps plain Suricata HTTP records at level 0.
"""
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml

BLUE = Path(__file__).resolve().parents[1]
CASES = BLUE / "pandemonium_blue" / "detect" / "rules" / "tests"
# judged from one address; the others need a count, a user agent or a whole session
RULES = ("web_cmd_injection", "web_path_traversal", "web_php_injection", "web_rfi", "web_sqli", "web_webshell", "web_xss")


def _pattern() -> re.Pattern:
    text = (BLUE / "configs" / "wazuh" / "rules" / "local_rules.xml").read_text(encoding="utf-8")
    rule = next(r for r in ET.fromstring(f"<all>{text}</all>").iter("rule") if r.get("id") == "100103")
    assert rule.findtext("if_sid") == "86602"
    return re.compile(rule.findtext("field"))


@pytest.mark.parametrize("name", RULES)
def test_every_web_attack_case_reaches_blue(name):
    wanted = _pattern()
    urls = []
    for case in yaml.safe_load((CASES / f"{name}.yml").read_text(encoding="utf-8"))["positive"]:
        for e in case.get("events") or [case["event"]]:
            urls.append((e.get("details") or {}).get("url"))
    urls = [u for u in urls if u]
    assert urls and [u for u in urls if not wanted.search(u)] == []


def test_ordinary_requests_stay_out():
    wanted = _pattern()
    for url in ("/", "/index.html", "/login", "/search?q=red+shoes&page=2", "/api/v1/items/42?sort=price", "/static/app.min.js?v=1.2.3"):
        assert not wanted.search(url), url
