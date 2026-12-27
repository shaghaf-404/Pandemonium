"""The running watcher keeps finding attacks while the LLM is still writing."""
import threading
import time

from test_watch import T0, FakeIndexer, _alert, _watcher, soar  # noqa: F401  (soar is a fixture)

REC = {"status": "accepted", "output": {"verdict": "malicious", "playbook": {"name": "block_ip_edge"}}}


def _until(check, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.05)
    return False


def test_a_second_attack_opens_its_case_while_the_llm_is_writing(soar):  # noqa: F811
    fetch, writing, finish, running = FakeIndexer(), threading.Event(), threading.Event(), []

    def slow(inc, dets, events, **kw):
        running.append(1)
        assert len(running) == 1        # one at a time
        writing.set()
        finish.wait(30)
        running.pop()
        return REC

    fetch.alerts = [_alert(1)]
    w = _watcher(soar, fetch, triage=slow)
    threading.Thread(target=w.run, kwargs={"interval": 0.1}, daemon=True).start()
    assert writing.wait(20)
    fetch.alerts = fetch.alerts + [_alert(2, src="203.0.113.77")]
    assert _until(lambda: len(soar.store.cases()) == 2)
    assert not any(c.get("triage") for c in soar.store.cases())      # the LLM has not answered yet
    finish.set()
    assert _until(lambda: all(c.get("triage") for c in soar.store.cases()))
    assert soar.store.verify_audit()["ok"]


def test_an_alert_that_arrives_late_is_still_checked_once(soar):  # noqa: F811
    fetch = FakeIndexer()
    now = [T0 + 60]
    w = _watcher(soar, fetch)
    w.window, w.clock = 120.0, lambda: now[0]
    w.poll()
    fetch.alerts = [_alert(1, minute=1)]
    now[0] = T0 + 60 + 400              # older than the window when it is read
    assert w.poll()["opened"] == 1
    for later in (10, 400, 5000):       # the indexer returns the last alert again each time
        now[0] += later
        assert w.poll()["opened"] == 0
    again = _watcher(soar, fetch)       # and after a restart much later
    again.window, again.clock = 120.0, lambda: now[0] + 9000
    assert again.poll()["opened"] == 0
    assert len(soar.store.cases()) == 1


def test_a_failing_llm_does_not_stop_the_triage_thread(soar):  # noqa: F811
    fetch, calls = FakeIndexer(), []

    def first_fails(inc, dets, events, **kw):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("out of memory")
        return REC

    fetch.alerts = [_alert(1)]
    w = _watcher(soar, fetch, triage=first_fails)
    threading.Thread(target=w.run, kwargs={"interval": 0.1}, daemon=True).start()
    assert _until(lambda: calls)
    fetch.alerts = fetch.alerts + [_alert(2, src="203.0.113.77")]
    assert _until(lambda: any(c.get("triage") for c in soar.store.cases()))
