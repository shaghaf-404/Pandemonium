"""Small deterministic peer stubs for chaos tests (no network)."""
from __future__ import annotations

import json
import urllib.error
from dataclasses import dataclass, field
from typing import Any, Callable


class FakeResponse:
    def __init__(self, status: int = 200, body: Any = None, headers: dict | None = None) -> None:
        self.status = status
        self._body = json.dumps(body).encode("utf-8") if body is not None else b""
        self.headers = headers or {}

    def read(self, limit: int = -1) -> bytes:
        return self._body if limit < 0 else self._body[:limit]

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *args: Any) -> None:
        return None


@dataclass
class ScriptedOpener:
    """An opener whose responses can be scripted; it records every request."""

    script: list[Any] = field(default_factory=list)
    calls: list[dict] = field(default_factory=list)
    default: Any = None

    def __call__(self, request, timeout: float | None = None):
        body = request.data.decode("utf-8") if request.data else ""
        self.calls.append({
            "url": request.full_url,
            "method": request.get_method(),
            "headers": dict(request.header_items()),
            "body": body,
            "timeout": timeout,
        })
        index = len(self.calls) - 1
        action = self.script[index] if index < len(self.script) else self.default
        if action is None:
            action = FakeResponse(200, {"ok": True})
        if callable(action):
            return action(request)
        if isinstance(action, BaseException):
            raise action
        return action


def transport_error() -> urllib.error.URLError:
    return urllib.error.URLError("synthetic peer outage")


def scripted(*items: Any, default: Any = None) -> ScriptedOpener:
    return ScriptedOpener(script=list(items), default=default)
