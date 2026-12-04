"""Dataset manifest and local file discovery."""
import json

import pytest

from pandemonium_blue.replay import datasets


def test_manifest_has_both_public_datasets():
    data = datasets.load_manifest()["datasets"]
    assert {"cic-ids2017", "unsw-nb15"} <= set(data)
    for spec in data.values():
        assert spec["pcap_source"].startswith("https://")
        assert spec["home_net"] and spec["files"]
        for f in spec["files"]:
            assert {"day", "pattern", "sha256"} <= set(f)


def test_unknown_dataset():
    with pytest.raises(KeyError):
        datasets.load("nope")


def test_files_and_check(tmp_path):
    ds = datasets.load("unsw-nb15", root=tmp_path)
    day = ds.local_dir / "22-1-2015"
    day.mkdir(parents=True)
    for n in ("2.pcap", "1.pcap", "notes.txt"):
        (day / n).write_bytes(b"x" * 10)
    files = list(ds.files("2015-01-22"))
    assert [f.path.name for f in files] == ["1.pcap", "2.pcap"]
    rows = {r["day"]: r for r in datasets.check(ds)}
    assert rows["2015-01-22"]["files"] == 2 and rows["2015-01-22"]["bytes"] == 20
    assert rows["2015-02-17"]["files"] == 0


def test_check_hash_matches_manifest(tmp_path):
    import hashlib

    manifest = tmp_path / "m.json"
    digest = hashlib.sha256(b"pcap").hexdigest()
    manifest.write_text(json.dumps({"datasets": {"d": {
        "local_dir": "d", "home_net": ["10.0.0.0/8"],
        "files": [{"day": "one", "pattern": "a.pcap", "sha256": digest}]}}}))
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "a.pcap").write_bytes(b"pcap")
    ds = datasets.load("d", root=tmp_path, manifest=manifest)
    assert datasets.check(ds, hash_files=True)[0]["hash"] == "ok"
    (tmp_path / "d" / "a.pcap").write_bytes(b"tampered")
    assert datasets.check(ds, hash_files=True)[0]["hash"].startswith("MISMATCH")


def test_replay_without_files_says_how_to_fix(tmp_path):
    ds = datasets.load("cic-ids2017", root=tmp_path)
    with pytest.raises(FileNotFoundError, match="datasets check"):
        datasets.replay(ds, replayer=None)
