"""A small Ollama client on the standard library (no extra packages).

Only three calls are used: ``/api/chat`` (with a JSON schema in ``format`` so
the model has to answer in the triage shape), ``/api/embed`` for the RAG
index, and ``/api/pull``. The server is local (``OLLAMA_HOST``, default
127.0.0.1:11434), so no lab data leaves the machine.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

DEFAULT_MODEL = "qwen2.5:3b"
DEFAULT_EMBED_MODEL = "all-minilm"


class OllamaError(RuntimeError):
    pass


def default_host() -> str:
    host = os.environ.get("OLLAMA_HOST", "127.0.0.1:11434")
    if host.startswith("0.0.0.0"):
        host = "127.0.0.1" + host[len("0.0.0.0"):]
    return host if host.startswith("http") else f"http://{host}"


@dataclass
class ChatResult:
    content: str
    model: str
    prompt_tokens: int = 0
    eval_tokens: int = 0
    seconds: float = 0.0           # wall clock, request to last token
    load_seconds: float = 0.0
    prompt_seconds: float = 0.0
    eval_seconds: float = 0.0
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def tokens_per_second(self) -> float:
        return self.eval_tokens / self.eval_seconds if self.eval_seconds else 0.0


class Ollama:
    def __init__(self, host: str | None = None, timeout: float = 1800.0):
        self.host = (host or default_host()).rstrip("/")
        self.timeout = timeout

    # -- plumbing ---------------------------------------------------------
    def _post(self, path: str, body: dict[str, Any], stream: bool = False):
        req = urllib.request.Request(self.host + path, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:500]
            raise OllamaError(f"{path}: HTTP {e.code} {detail}") from e
        except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
            raise OllamaError(f"cannot reach Ollama at {self.host}: {e}") from e
        if not stream:
            with resp:
                return json.loads(resp.read())
        return resp

    def _get(self, path: str) -> dict[str, Any]:
        try:
            with urllib.request.urlopen(self.host + path, timeout=10) as resp:
                return json.loads(resp.read())
        except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
            raise OllamaError(f"cannot reach Ollama at {self.host}: {e}") from e

    # -- api --------------------------------------------------------------
    def version(self) -> str | None:
        try:
            return self._get("/api/version").get("version")
        except OllamaError:
            return None

    def models(self) -> list[str]:
        return [m["name"] for m in self._get("/api/tags").get("models", [])]

    def has_model(self, model: str) -> bool:
        names = self.models()
        want = model if ":" in model else f"{model}:latest"
        return want in names or model in names

    def pull(self, model: str, progress: Callable[[dict[str, Any]], None] | None = None) -> None:
        resp = self._post("/api/pull", {"model": model, "stream": True}, stream=True)
        with resp:
            for line in resp:
                if not line.strip():
                    continue
                msg = json.loads(line)
                if msg.get("error"):
                    raise OllamaError(f"pull {model}: {msg['error']}")
                if progress:
                    progress(msg)

    def embed(self, model: str, texts: list[str]) -> list[list[float]]:
        # Newer Ollama servers (0.13.x) refuse an input longer than the embedding model's
        # context even with truncate=true; all-minilm has only 256 tokens. Shorten and retry.
        for _ in range(4):
            try:
                out = self._post("/api/embed", {"model": model, "input": texts, "truncate": True})
                return out["embeddings"]
            except OllamaError as exc:
                if "context length" not in str(exc) or max(len(t) for t in texts) < 200:
                    raise
                texts = [t[: max(200, len(t) * 2 // 3)] for t in texts]
        out = self._post("/api/embed", {"model": model, "input": texts, "truncate": True})
        return out["embeddings"]

    def chat(self, model: str, messages: list[dict[str, str]], *, schema: dict[str, Any] | None = None,
             options: dict[str, Any] | None = None, keep_alive: str = "30m",
             on_token: Callable[[str, int], None] | None = None) -> ChatResult:
        """One chat turn. Streams so a long CPU generation can show progress."""
        body: dict[str, Any] = {"model": model, "messages": messages, "stream": True, "keep_alive": keep_alive,
                                "options": options or {}}
        if schema is not None:
            body["format"] = schema
        t0 = time.time()
        parts: list[str] = []
        final: dict[str, Any] = {}
        resp = self._post("/api/chat", body, stream=True)
        with resp:
            for line in resp:
                if not line.strip():
                    continue
                msg = json.loads(line)
                if msg.get("error"):
                    raise OllamaError(f"chat: {msg['error']}")
                piece = (msg.get("message") or {}).get("content") or ""
                if piece:
                    parts.append(piece)
                    if on_token:
                        on_token(piece, len(parts))
                if msg.get("done"):
                    final = msg
        ns = 1e9
        return ChatResult(content="".join(parts), model=final.get("model", model),
                          prompt_tokens=final.get("prompt_eval_count", 0), eval_tokens=final.get("eval_count", 0),
                          seconds=time.time() - t0, load_seconds=final.get("load_duration", 0) / ns,
                          prompt_seconds=final.get("prompt_eval_duration", 0) / ns,
                          eval_seconds=final.get("eval_duration", 0) / ns,
                          raw={k: v for k, v in final.items() if k != "message"})
