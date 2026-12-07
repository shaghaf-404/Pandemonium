"""The ATT&CK retrieval index: BM25 over technique pages, plus dense vectors
from a local Ollama embedding model when one is available.

The two rankings are merged with reciprocal rank fusion. BM25 alone needs no
download and is the fallback; ``evaluate`` reports recall for both so the
gain from the embeddings is measured rather than assumed.

The index is one JSON file (``var/triage/index/attack-index.json``) with the
BM25 statistics and, if built with embeddings, one vector per technique. 706
techniques by 384 dimensions is small enough for plain Python, so the index
needs neither numpy nor a vector database.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from ..replay.compose import BLUE_DIR
from .attack import KB_FILE, full_name, kb_meta, load_kb

INDEX_FILE = BLUE_DIR / "var" / "triage" / "index" / "attack-index.json"
_TOKEN = re.compile(r"t\d{4}(?:\.\d{3})?|[a-z][a-z0-9]+")
STOP = set("""a an and are as at be been but by can could do does for from has have if in into is it its
may might more most not of on or other such than that the their them then there these they this those to
used use uses using via was were which while will with within without adversaries adversary e g also""".split())


def tokens(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in STOP and len(t) > 1]


def doc_text(t: dict[str, Any]) -> str:
    name = full_name(t)
    return " ".join([t["id"], name, name, name, " ".join(t["tactics"]), " ".join(t["data_sources"]),
                     t["description"], t.get("detection", "")])


class Bm25:
    def __init__(self, docs: dict[str, list[str]], k1: float = 1.4, b: float = 0.75):
        self.k1, self.b = k1, b
        self.tf = {d: Counter(toks) for d, toks in docs.items()}
        self.len = {d: len(toks) for d, toks in docs.items()}
        self.avg = sum(self.len.values()) / max(len(self.len), 1)
        df = Counter(t for toks in self.tf.values() for t in toks)
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def scores(self, query: list[str]) -> dict[str, float]:
        out: dict[str, float] = {}
        q = Counter(query)
        for d, tf in self.tf.items():
            s = 0.0
            norm = self.k1 * (1 - self.b + self.b * self.len[d] / self.avg)
            for term, qn in q.items():
                f = tf.get(term)
                if f:
                    s += self.idf.get(term, 0.0) * f * (self.k1 + 1) / (f + norm)
            if s:
                out[d] = s
        return out


def _cos(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


class AttackIndex:
    def __init__(self, kb: dict[str, dict[str, Any]], vectors: dict[str, list[float]] | None = None,
                 embed_model: str | None = None, meta: dict[str, Any] | None = None):
        self.kb = kb
        self.bm25 = Bm25({tid: tokens(doc_text(t)) for tid, t in kb.items()})
        self.vectors = vectors or {}
        self.embed_model = embed_model if self.vectors else None
        self.meta = meta or {}
        self._client = None

    # -- building ---------------------------------------------------------
    @classmethod
    def build(cls, kb: dict[str, dict[str, Any]] | None = None, *, client=None, embed_model: str | None = None,
              out: Path = INDEX_FILE, log=print) -> "AttackIndex":
        kb = kb or load_kb()
        vectors: dict[str, list[float]] = {}
        if client is not None and embed_model:
            ids = sorted(kb)
            for i in range(0, len(ids), 32):
                batch = ids[i:i + 32]
                texts = [f"{full_name(kb[t])}. {kb[t]['description'][:1200]}" for t in batch]
                for tid, vec in zip(batch, client.embed(embed_model, texts)):
                    vectors[tid] = [round(v, 5) for v in vec]
                log(f"  embedded {min(i + 32, len(ids))}/{len(ids)} techniques with {embed_model}")
        meta = {"attack": kb_meta(KB_FILE), "techniques": len(kb), "embed_model": embed_model if vectors else None,
                "dims": len(next(iter(vectors.values()))) if vectors else 0}
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"meta": meta, "embed_model": meta["embed_model"], "vectors": vectors}),
                       encoding="utf-8")
        return cls(kb, vectors, embed_model, meta)

    @classmethod
    def load(cls, path: Path = INDEX_FILE, kb: dict[str, dict[str, Any]] | None = None) -> "AttackIndex":
        kb = kb or load_kb()
        if not path.is_file():
            return cls(kb)
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(kb, data.get("vectors") or {}, data.get("embed_model"), data.get("meta"))

    # -- searching --------------------------------------------------------
    def attach(self, client) -> None:
        """Give the index an Ollama client so queries can be embedded."""
        self._client = client

    def _dense(self, text: str) -> dict[str, float]:
        if not self.vectors or self._client is None:
            return {}
        q = self._client.embed(self.embed_model, [text])[0]
        return {tid: _cos(q, v) for tid, v in self.vectors.items()}

    def search(self, text: str, k: int = 3, mode: str = "hybrid", exclude: Iterable[str] = ()) -> list[tuple[str, float]]:
        """Top ``k`` technique ids for a query. ``mode`` is bm25, dense or hybrid (RRF)."""
        skip = set(exclude)
        rankings: list[list[str]] = []
        if mode in ("bm25", "hybrid"):
            s = self.bm25.scores(tokens(text))
            rankings.append(sorted(s, key=lambda d: -s[d]))
        if mode in ("dense", "hybrid"):
            s = self._dense(text)
            if s:
                rankings.append(sorted(s, key=lambda d: -s[d]))
        if not rankings:
            return []
        if len(rankings) == 1:
            ranked = [(d, 1.0 / (60 + r)) for r, d in enumerate(rankings[0], 1)]
        else:
            fused: Counter = Counter()
            for ranking in rankings:
                for r, d in enumerate(ranking[:200], 1):
                    fused[d] += 1.0 / (60 + r)
            ranked = fused.most_common()
        return [(d, round(s, 5)) for d, s in ranked if d not in skip][:k]

    @property
    def modes(self) -> list[str]:
        return ["bm25", "dense", "hybrid"] if self.vectors and self._client is not None else ["bm25"]
