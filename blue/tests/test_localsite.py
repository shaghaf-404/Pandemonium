"""The live test on this PC: the test shop, the local attacks, the watcher reading the
shop's log, and SOAR locking the account through the shop's admin API.

The shop runs on a free 127.0.0.1 port with its files in a temp folder.
"""
import threading

import pytest

from pandemonium_blue.localsite import attack, site
from pandemonium_blue.soar import abuse, playbooks, watch
from pandemonium_blue.soar.engine import SoarError


@pytest.fixture
def shop(tmp_path, monkeypatch):
    d = tmp_path / "localsite"
    for name, val in (("DIR", d), ("LOG", d / "http.log"), ("ADMIN_LOG", d / "admin.log"),
                      ("ACCOUNTS", d / "accounts.json"), ("ENV_FILE", d / "site.env")):
        monkeypatch.setattr(site, name, val)
    srv = site.serve(port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("LOCALSITE_ADMIN_TOKEN", site.admin_token())
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture
def soar(tmp_path, shop):
    s, _ = abuse._soar(tmp_path / "soar")
    s.sender = None                     # real HTTP to the shop, no fake device
    env = s.cfg.env("local")
    env.adapters["sitelock"]["base_url"] = f"http://127.0.0.1:{shop}"
    env.live_playbooks = {"disable_ad_account"}
    return s


def test_shop_only_listens_on_loopback():
    with pytest.raises(ValueError):
        site.serve(host="0.0.0.0", port=0)
    with pytest.raises(ValueError):
        attack.run(host="192.0.2.10")


def test_attack_is_logged_in_zeek_http_layout(shop):
    codes = attack.run(port=shop, log=lambda m: None)
    assert set(codes["bruteforce"]) == {401}
    lines = site.LOG.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 25 + 3 + 4
    import json
    first = json.loads(lines[0])
    assert first["_path"] == "http" and first["method"] == "POST" and first["username"] == "alice"
    assert first["id.orig_h"] == "127.0.0.1" and first["status_code"] == 401


def test_watcher_case_then_lock_verify_and_roll_back(soar, shop, tmp_path):
    w = watch.Watcher(soar, watch.FileFetch(site.LOG, tmp_path / "off"), env="local", window=900,
                      state_path=tmp_path / "w.json", log=lambda m: None)
    attack.run(port=shop, log=lambda m: None)
    assert w.poll()["opened"] == 1
    case = soar.store.cases()[0]
    f = case["facts"]
    assert f["user"] == "alice" and f["asset_id"] == "SHOP-01"
    assert playbooks.select(f, soar.cfg.env("local"))[0][0] == "disable_ad_account"

    with pytest.raises(SoarError):      # loopback is never blocked, and the local env has no firewall
        soar.propose(case["case_id"], "block_ip_edge", mode="dry-run")

    a = soar.propose(case["case_id"], mode="live", actor="kareem")
    assert a["params"] == {"user": "alice", "attacker_ip": None}
    a = soar.approve(a["action_id"], "analyst2", a["params_hash"])
    assert a["state"] == "contained"
    assert site.accounts()["alice"]["locked"] is True
    pw = site.accounts()["alice"]["password"]
    assert attack._req(f"http://127.0.0.1:{shop}", "POST", "/login", "test", ("alice", pw)) == 423

    r = soar.rollback(a["action_id"], "kareem")
    assert r["state"] == "rolled_back"
    assert attack._req(f"http://127.0.0.1:{shop}", "POST", "/login", "test", ("alice", pw)) == 200


def test_admin_api_needs_the_token(shop):
    import json
    import urllib.error
    import urllib.request
    req = urllib.request.Request(f"http://127.0.0.1:{shop}/admin/lock", method="POST",
                                 data=json.dumps({"user": "alice"}).encode(), headers={"Authorization": "Bearer wrong"})
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=5)
    assert exc.value.code == 401
    assert site.accounts()["alice"]["locked"] is False
