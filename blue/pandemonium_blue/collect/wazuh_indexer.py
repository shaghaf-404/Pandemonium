"""Minimal Wazuh indexer (OpenSearch) client, standard library only.

Checks the cluster is up, pulls alerts by time window and rule id (the
telemetry gate and the replay smoke check), and pages through every alert in
a window for the normalizer (``iter_alerts``).
"""
from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Sequence

ALERTS_INDEX = "wazuh-alerts-4.x-*"


class IndexerError(RuntimeError):
    pass


@dataclass
class WazuhIndexer:
    url: str = "https://127.0.0.1:9200"
    user: str = "admin"
    password: str = "SecretPassword"
    ca_file: str | None = None
    timeout: float = 15.0

    @classmethod
    def from_env(cls, ca_default: str | Path | None = None) -> "WazuhIndexer":
        """Settings from WAZUH_INDEXER_URL / _USER / _PASSWORD / _CA, as in .env."""
        ca = os.environ.get("WAZUH_INDEXER_CA") or (str(ca_default) if ca_default else None)
        return cls(
            url=os.environ.get("WAZUH_INDEXER_URL") or cls.url,
            user=os.environ.get("WAZUH_INDEXER_USER") or cls.user,
            password=os.environ.get("WAZUH_INDEXER_PASSWORD") or cls.password,
            ca_file=ca if ca and Path(ca).is_file() else None,
        )

    def _context(self) -> ssl.SSLContext:
        if self.ca_file:
            ctx = ssl.create_default_context(cafile=self.ca_file)
            # The indexer cert names wazuh.indexer, but from the host we reach
            # it as 127.0.0.1. The chain is still checked against our own CA,
            # so only a cert we issued is accepted.
            ctx.check_hostname = False
            return ctx
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.url.rstrip("/") + path, data=data, method=method)
        token = base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        req.add_header("Authorization", f"Basic {token}")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._context()) as resp:
                return json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            raise IndexerError(f"{method} {path}: HTTP {exc.code} {detail}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise IndexerError(f"{method} {path}: {exc}") from exc

    def health(self) -> dict[str, Any]:
        return self.request("GET", "/_cluster/health")

    def alerts_query(self, since: str | None = None, rule_ids: Sequence[str] = (),
                     location_prefix: str | None = None, size: int = 100) -> dict[str, Any]:
        """The search body, kept separate so tests can check it without a server."""
        filters: list[dict[str, Any]] = []
        if since:
            filters.append({"range": {"timestamp": {"gte": since}}})
        if rule_ids:
            filters.append({"terms": {"rule.id": list(rule_ids)}})
        if location_prefix:
            filters.append({"prefix": {"location": location_prefix}})
        return {
            "size": size,
            "sort": [{"timestamp": {"order": "asc"}}],
            "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
        }

    def iter_alerts(self, since: str | None = None, until: str | None = None, page_size: int = 500,
                    limit: int | None = None) -> Iterator[tuple[str, dict[str, Any]]]:
        """Every alert in ``[since, until]``, oldest first, paged with ``search_after``.

        Sorted on ``timestamp`` then the alert's own ``id`` so pages never
        skip or repeat an alert that shares a timestamp with its neighbour.
        """
        filters: list[dict[str, Any]] = []
        rng = {k: v for k, v in (("gte", since), ("lte", until)) if v}
        if rng:
            filters.append({"range": {"timestamp": rng}})
        body: dict[str, Any] = {
            "size": page_size,
            "sort": [{"timestamp": {"order": "asc"}}, {"id": {"order": "asc"}}],
            "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
        }
        count = 0
        while True:
            hits = self.request("POST", f"/{ALERTS_INDEX}/_search", body).get("hits", {}).get("hits", [])
            for hit in hits:
                yield f"{hit['_index']}/_doc/{hit['_id']}", hit.get("_source", {})
                count += 1
                if limit is not None and count >= limit:
                    return
            if len(hits) < page_size:
                return
            body["search_after"] = hits[-1]["sort"]

    def alerts(self, since: str | None = None, rule_ids: Sequence[str] = (),
               location_prefix: str | None = None, size: int = 100) -> Iterator[tuple[str, dict[str, Any]]]:
        """Yield ``("<index>/_doc/<id>", alert)`` pairs, oldest first."""
        body = self.alerts_query(since, rule_ids, location_prefix, size)
        result = self.request("POST", f"/{ALERTS_INDEX}/_search", body)
        for hit in result.get("hits", {}).get("hits", []):
            yield f"{hit['_index']}/_doc/{hit['_id']}", hit.get("_source", {})
