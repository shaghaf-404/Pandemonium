"""Proof tests for the four E08 chaos properties at the client boundary."""
from __future__ import annotations

import io
import urllib.error

import pytest

from pandemonium_orchestrator.client import (
    CircuitOpen,
    PeerProtocolError,
    PeerRejected,
    PeerUnavailable,
    ResilientClient,
)
from stub_peer import FakeResponse, scripted, transport_error


def _client(opener, **kw) -> ResilientClient:
    defaults = dict(attempts=3, backoff=0.0, max_backoff=0.0, breaker_threshold=3,
                    breaker_cooldown=10.0, sleep=lambda _seconds: None)
    defaults.update(kw)
    return ResilientClient("http://127.0.0.1:9", opener=opener, **defaults)


def test_every_post_carries_an_idempotency_key_and_retry_reuses_it():
    applied: dict[str, dict] = {}

    def peer(request):
        key = request.get_header("Idempotency-key")
        if key in applied:
            return FakeResponse(200, {"record_id": "inc-1", "duplicate": True})
        applied[key] = {"body": request.data}
        # The record is committed, but the response is lost. The client must retry
        # with the same key; the peer's idempotent replay returns 200, not 201.
        raise transport_error()

    opener = scripted(peer, peer)
    client = _client(opener, attempts=2)
    response = client.post_json(
        "/api/v1/incidents", {"incident_id": "inc-1"}, idempotency_key="run-0001:incident:inc-1"
    )

    assert response.status == 200
    assert response.attempts == 2
    assert len(applied) == 1
    assert [call["headers"].get("Idempotency-key") for call in opener.calls] == [
        "run-0001:incident:inc-1",
        "run-0001:incident:inc-1",
    ]


def test_transient_5xx_is_retried_with_exponential_backoff_and_same_key():
    delays: list[float] = []
    opener = scripted(
        FakeResponse(503, {"error": "synthetic unavailable"}),
        FakeResponse(500, {"error": "synthetic still unavailable"}),
        FakeResponse(201, {"record_id": "find-1"}),
    )
    client = _client(
        opener,
        attempts=3,
        backoff=0.5,
        max_backoff=2.0,
        sleep=delays.append,
    )
    response = client.post_json("/api/v1/findings", {"finding_id": "find-1"}, idempotency_key="k-1")

    assert response.status == 201
    assert response.attempts == 3
    assert delays == [0.5, 1.0]
    assert all(call["headers"].get("Idempotency-key") == "k-1" for call in opener.calls)


def test_422_is_surfaced_without_retry_or_opening_the_breaker():
    opener = scripted(FakeResponse(422, {"error": "incident contract failure"}))
    client = _client(opener, attempts=4)
    with pytest.raises(PeerRejected) as caught:
        client.post_json("/api/v1/incidents", {"incident_id": "bad"}, idempotency_key="k-422")

    assert caught.value.status == 422
    assert "contract failure" in str(caught.value)
    assert len(opener.calls) == 1
    assert client.circuit_open is False


def test_outage_is_bounded_and_circuit_breaker_short_circuits_then_recovers():
    now = [100.0]
    opener = scripted(transport_error(), transport_error(), transport_error(), default=FakeResponse(200, []))
    client = _client(
        opener,
        attempts=2,
        breaker_threshold=2,
        breaker_cooldown=5.0,
        clock=lambda: now[0],
    )

    with pytest.raises(PeerUnavailable):
        client.get_json("/api/v1/assets/profile")
    assert client.circuit_open is True

    with pytest.raises(CircuitOpen):
        client.get_json("/api/v1/assets/profile")
    assert len(opener.calls) == 2  # no third network call while open

    now[0] += 6.0
    response = client.get_json("/api/v1/assets/profile")
    assert response.status == 200
    assert client.circuit_open is False


def test_post_without_an_explicit_key_still_gets_one():
    opener = scripted(FakeResponse(201, {"ok": True}))
    client = _client(opener)
    response = client.post_json("/api/v1/incidents", {"incident_id": "inc-auto"}, idempotency_key="")
    key = opener.calls[0]["headers"].get("Idempotency-key")
    assert key and key.startswith("auto-")
    assert response.idempotency_key == key


def test_non_json_422_body_is_still_a_non_retryable_rejection():
    error = urllib.error.HTTPError(
        "http://127.0.0.1:9/api/v1/incidents", 422, "Unprocessable Entity",
        {}, io.BytesIO(b"<html>synthetic invalid payload</html>"),
    )
    opener = scripted(error)
    client = _client(opener, attempts=3)
    with pytest.raises(PeerRejected) as caught:
        client.post_json("/api/v1/incidents", {"incident_id": "bad"}, idempotency_key="k-html")
    assert caught.value.status == 422
    assert "synthetic invalid payload" in str(caught.value)
    assert len(opener.calls) == 1


def test_non_json_2xx_is_a_protocol_error_not_a_silent_success():
    opener = scripted(FakeResponse(200, {"unused": True}))
    client = _client(opener)
    # Replace the encoded body with malformed bytes while keeping a 2xx status.
    response = opener.script[0]
    response._body = b"<html>not json</html>"
    with pytest.raises(PeerProtocolError):
        client.get_json("/api/v1/assets/profile")
