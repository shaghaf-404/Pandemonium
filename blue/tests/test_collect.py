"""Raw telemetry readers."""
import json

from pandemonium_blue.collect import WazuhIndexer, read_eve, read_zeek_log


def test_read_eve_filters_and_refs(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_text(
        json.dumps({"event_type": "flow"}) + "\n"
        + json.dumps({"event_type": "alert", "alert": {"signature_id": 1}}) + "\n"
        + "{broken\n"
        + json.dumps({"event_type": "alert"}),  # half-written, no newline yet
        encoding="utf-8",
    )
    errors = []
    got = list(read_eve(eve, {"alert"}, errors=errors))
    assert [ref.rsplit(":", 1)[1] for ref, _ in got] == ["2"]
    assert errors == [f"{eve.as_posix()}:3"]


def test_read_eve_resumes_from_line(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_text("".join(json.dumps({"event_type": "dns", "n": i}) + "\n" for i in range(5)))
    assert [r["n"] for _, r in read_eve(eve, start_line=4)] == [3, 4]


def test_read_zeek_json(tmp_path):
    log = tmp_path / "http.log"
    log.write_text(json.dumps({"_path": "http", "uri": "/a", "exercise_run_id": "run-0001"}) + "\n")
    [(ref, rec)] = list(read_zeek_log(log))
    assert rec["exercise_run_id"] == "run-0001" and ref.endswith(":1")


def test_read_zeek_json_without_path_gets_file_stem(tmp_path):
    log = tmp_path / "conn.log"
    log.write_text(json.dumps({"uid": "C1"}) + "\n")
    assert next(read_zeek_log(log))[1]["_path"] == "conn"


TSV = (
    "#separator \\x09\n"
    "#set_separator\t,\n"
    "#path\tconn\n"
    "#fields\tts\tuid\tid.orig_p\tduration\tlocal_orig\ttunnel_parents\tservice\n"
    "#types\ttime\tstring\tport\tinterval\tbool\tset[string]\tstring\n"
    "1421927414.0\tCabc\t41000\t0.5\tT\t(empty)\t-\n"
    "1421927415.0\tCdef\t41001\t-\tF\ta,b\thttp\n"
    "#close\t2015-01-22-23-00-00\n"
)


def test_read_zeek_tsv_is_typed(tmp_path):
    log = tmp_path / "conn.log"
    log.write_text(TSV)
    recs = [r for _, r in read_zeek_log(log)]
    assert recs[0] == {"_path": "conn", "ts": 1421927414.0, "uid": "Cabc", "id.orig_p": 41000,
                       "duration": 0.5, "local_orig": True, "tunnel_parents": [], "service": None}
    assert recs[1]["tunnel_parents"] == ["a", "b"] and recs[1]["duration"] is None


def test_read_zeek_tsv_resume_keeps_types(tmp_path):
    log = tmp_path / "conn.log"
    log.write_text(TSV)
    [(ref, rec)] = list(read_zeek_log(log, start_line=7))
    assert rec["uid"] == "Cdef" and rec["id.orig_p"] == 41001


def test_indexer_query_shape():
    body = WazuhIndexer().alerts_query(since="2026-01-01T00:00:00Z", rule_ids=["100100"], size=5)
    filters = body["query"]["bool"]["filter"]
    assert {"range": {"timestamp": {"gte": "2026-01-01T00:00:00Z"}}} in filters
    assert {"terms": {"rule.id": ["100100"]}} in filters
    assert body["size"] == 5


def test_indexer_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("WAZUH_INDEXER_URL", "https://10.10.40.10:9200")
    monkeypatch.setenv("WAZUH_INDEXER_PASSWORD", "x")
    monkeypatch.delenv("WAZUH_INDEXER_CA", raising=False)
    idx = WazuhIndexer.from_env(tmp_path / "missing.pem")
    assert idx.url == "https://10.10.40.10:9200" and idx.password == "x" and idx.ca_file is None
