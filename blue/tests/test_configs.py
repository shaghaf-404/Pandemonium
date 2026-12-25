"""Static checks on the stack's configuration files.

These run without Docker, so a broken XML rule file or an unpinned image is
caught on every pull request before anyone starts the stack.
"""
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

BLUE = Path(__file__).resolve().parents[1]
CONFIGS = BLUE / "configs"


def _xml_fragment(path: Path) -> ET.Element:
    """Wazuh files have several top-level elements and comments; wrap them."""
    text = path.read_text(encoding="utf-8")
    return ET.fromstring(f"<root>{text}</root>")


def _compose() -> dict:
    return yaml.safe_load((BLUE / "docker-compose.yml").read_text(encoding="utf-8"))


def test_every_image_is_pinned():
    for name, svc in _compose()["services"].items():
        image = svc.get("image", "")
        assert image, f"{name} has no image"
        tag = image.rsplit(":", 1)[-1] if ":" in image else ""
        assert tag and tag != "latest", f"{name} image {image!r} is not pinned"
        # ${VAR:-x.y.z} defaults must be concrete versions too
        default = re.search(r":-([^}]+)\}", image)
        if default:
            assert re.match(r"^\d+(\.\d+)+$", default.group(1)), image


def test_ports_bind_to_configurable_address():
    for name, svc in _compose()["services"].items():
        for port in svc.get("ports", []):
            assert str(port).startswith("${BLUE_BIND_ADDR:-127.0.0.1}:"), f"{name} exposes {port} on all interfaces"


def test_every_mounted_repo_file_exists():
    generated = ("configs/wazuh/certs",)
    for name, svc in _compose()["services"].items():
        for vol in svc.get("volumes", []):
            src = str(vol).split(":", 1)[0]
            if not src.startswith("./") or src.startswith(tuple("./" + g for g in generated)):
                continue
            assert (BLUE / src).exists(), f"{name} mounts missing {src}"


def test_every_wazuh_group_is_mounted():
    mounted = {
        Path(str(v).split(":", 1)[0]).parent.name
        for v in _compose()["services"]["wazuh.manager"]["volumes"]
        if "/shared/" in str(v)
    }
    groups = {p.name for p in (CONFIGS / "wazuh" / "shared").iterdir() if p.is_dir()}
    assert groups == mounted


@pytest.mark.parametrize("path", sorted((CONFIGS / "wazuh").rglob("*.xml"))
                         + sorted((CONFIGS / "wazuh").rglob("*.conf")), ids=lambda p: p.name)
def test_wazuh_xml_is_well_formed(path):
    _xml_fragment(path)


def test_wazuh_local_rule_ids_are_unique_and_in_blue_range():
    root = _xml_fragment(CONFIGS / "wazuh" / "rules" / "local_rules.xml")
    ids = [int(r.get("id")) for r in root.iter("rule")]
    assert len(ids) == len(set(ids))
    assert all(100100 <= i <= 100999 for i in ids)


def test_manager_reads_sensor_output():
    root = _xml_fragment(CONFIGS / "wazuh" / "manager" / "ossec.conf")
    locations = {lf.findtext("location") for lf in root.iter("localfile")}
    assert "/var/log/pandemonium/suricata/eve.json" in locations
    assert "/var/log/pandemonium/zeek/notice.log" in locations
    assert "/var/log/pandemonium/ingest/suricata-eve.json" in locations
    assert "/var/log/pandemonium/ingest/zeek-notice.json" in locations


def test_live_suricata_can_widen_external_net_and_replays_cannot():
    services = _compose()["services"]
    arg = "vars.address-groups.EXTERNAL_NET=${SURICATA_EXTERNAL_NET:-!$$HOME_NET}"
    assert arg in services["suricata"]["command"]
    assert "EXTERNAL_NET" not in str(services["suricata-offline"])
    base = yaml.safe_load((CONFIGS / "suricata" / "pandemonium.yaml").read_text(encoding="utf-8"))
    assert base["vars"]["address-groups"]["EXTERNAL_NET"] == "!$HOME_NET"      # the default is the file's own value


def test_wazuh_groups_are_handed_to_the_wazuh_user():
    assert "./configs/wazuh/entrypoint:/entrypoint-scripts:ro" in _compose()["services"]["wazuh.manager"]["volumes"]
    script = (CONFIGS / "wazuh" / "entrypoint" / "10-shared-groups.sh").read_bytes()
    assert b"chown -R wazuh:wazuh" in script and b"\r" not in script


def test_audit_rules_survive_a_missing_folder():
    lines = (CONFIGS / "auditd" / "pandemonium.rules").read_text(encoding="utf-8").splitlines()
    assert "-i" in lines and lines.index("-i") < next(i for i, x in enumerate(lines) if x.startswith("-w"))


def test_suricata_local_rules_sids():
    sids = []
    for line in (CONFIGS / "suricata" / "rules" / "local.rules").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            m = re.search(r"\bsid:(\d+);", line)
            assert m, line
            sids.append(int(m.group(1)))
            assert "rev:" in line and "msg:" in line and "classtype:" in line
    assert sids and len(sids) == len(set(sids))
    assert all(9_000_000 <= s <= 9_099_999 for s in sids)


def test_suricata_overrides_parse_and_keep_flow_logging():
    conf = yaml.safe_load((CONFIGS / "suricata" / "pandemonium.yaml").read_text())
    eve = next(o["eve-log"] for o in conf["outputs"] if "eve-log" in o)
    types = [t if isinstance(t, str) else next(iter(t)) for t in eve["types"]]
    assert {"alert", "flow", "http", "dns", "tls"} <= set(types)
    assert eve["community-id"] is True
    # An include replaces the whole vars node, so port-groups must be repeated.
    assert "TEREDO_PORTS" in conf["vars"]["port-groups"]


def test_zeek_site_loads_every_local_script():
    site = CONFIGS / "zeek" / "site"
    main = (site / "pandemonium.zeek").read_text()
    for script in (site / "pandemonium").glob("*.zeek"):
        assert f"@load ./pandemonium/{script.stem}" in main
    assert "detect-MHR" not in main.replace("detect-MHR does", "")


def test_shell_scripts_use_lf():
    for path in list(BLUE.rglob("*.sh")) + list(CONFIGS.rglob("*.zeek")):
        assert b"\r\n" not in path.read_bytes(), f"{path} has CRLF line endings"


def test_the_canary_is_watched_before_its_folder():
    """The kernel gives an event the key of the first audit rule that matches."""
    lines = (CONFIGS / "auditd" / "pandemonium.rules").read_text(encoding="utf-8").splitlines()
    watches = [line for line in lines if line.startswith("-w /srv/pii")]
    assert len(watches) == 4 and watches[0].endswith("-k pdm_canary")
