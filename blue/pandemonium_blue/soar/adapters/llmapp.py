"""AI-01 LLM chatbot: rate-limit the endpoint through its admin API.

``PUT /admin/ratelimit`` sets a per-client limit (requests per minute) for
one source address, or for everyone when no client is given. The adapter
reads the current settings first so rollback restores them, and the
verification sends a burst over the limit and expects HTTP 429.

In the Docker lab the API is only reachable from inside the lab, so the
calls go through the lab's SOC container (``via_container``) with curl.
"""
from __future__ import annotations

import json
from typing import Any

from ..guards import CONTAINER_RE, check_choice
from .base import Adapter, Call, Outcome, secret


class LlmApp(Adapter):
    name = "llmapp"
    device = "AI-01 chatbot admin API"

    def _call(self, method: str, path: str, purpose: str, body: Any = None) -> Call:
        token = secret(self.settings.get("token_env"), required=not self.dry_run)
        via = self.settings.get("via_container")
        if via:
            via = check_choice(via, CONTAINER_RE, "bad_container")

            def argv(tok: str) -> list[str]:
                a = ["exec", via, "curl", "-sS", "--fail-with-body", "--max-time", "5", "-X", method,
                     "-H", "Content-Type: application/json", "-H", f"Authorization: Bearer {tok}",
                     "-w", "\n%{http_code}", self.settings["base_url"].rstrip("/") + path]
                if body is not None:
                    a += ["--data", json.dumps(body, sort_keys=True)]
                return a
            return Call("docker", via, purpose, method, path, argv("****"),
                        headers={"Authorization": "Bearer ****"}, secret_body=argv(token) if token else None)
        return Call("https", self.settings["base_url"], purpose, method, path, body,
                    headers={"Authorization": "Bearer ****"},
                    secret_headers={"Authorization": f"Bearer {token}"} if token else {})

    @staticmethod
    def _json(result) -> Any:
        out = result.output
        if isinstance(out, str):          # curl: body then status line
            body = out.rsplit("\n", 1)[0] if "\n" in out else out
            try:
                return json.loads(body)
            except ValueError:
                return None
        return out

    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        before = self.send(self._call("GET", "/admin/ratelimit", "read the current limits"))
        body = {"limit_per_minute": int(p["limit_per_minute"]), "client": p.get("ip") or "*", "tag": action_id}
        out = self.run("apply", [self._call("PUT", "/admin/ratelimit", "set the limit", body)])
        out.results.insert(0, before)
        prev = self._json(before) if before.sent else None
        out.state = {"previous": prev, "client": p.get("ip")}
        return out

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        out = self.run("verify", [self._call("GET", "/admin/ratelimit", "read the limits back")])
        want = int(p["limit_per_minute"])
        if self.dry_run:
            self.check(out, "limit_set", None, f"{p.get('ip') or 'all clients'} limited to {want}/min")
        else:
            data = self._json(out.results[0]) or {}
            rules = data.get("rules", []) if isinstance(data, dict) else []
            hit = any(r.get("client") == (p.get("ip") or "*") and int(r.get("limit_per_minute", -1)) == want for r in rules if isinstance(r, dict))
            self.check(out, "limit_set", hit, f"rules={rules}")
        self._burst(out, p, want)
        return self.finish_verify(out)

    def _burst(self, out: Outcome, p: dict[str, Any], want: int) -> None:
        """Docker lab: send limit + 4 chat requests from the client's container; one must get 429."""
        probes = self.env.probes if self.env else {}
        ai = (self.env.services if self.env else {}).get("ai")
        box = probes.get(p.get("ip") or "")
        if not (box and ai):
            return
        from .dockerlab import dexec
        script = ('i=0; while [ $i -lt "$1" ]; do i=$((i+1)); curl -s -o /dev/null -w "%{http_code}\\n" --max-time 4 '
                  """-H "Content-Type: application/json" -d '{"prompt":"hello"}' "http://$2/chat"; done""")
        r = self.send(dexec(box, "sh", "-c", script, "_", str(want + 4), ai, purpose=f"burst {want + 4} requests from {p.get('ip')}"))
        out.results.append(r)
        codes = str(r.output or "").split()
        self.check(out, "over_limit_gets_429", ("429" in codes) if r.sent else None,
                   f"status codes: {' '.join(codes)}" if r.sent else f"{want + 4} requests, expect 429 after {want}")

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        client = p.get("ip") or "*"
        out = self.run("rollback", [self._call("DELETE", f"/admin/ratelimit/{client}", "remove the limit")])
        if not self.dry_run and out.ok:
            r = self.send(self._call("GET", "/admin/ratelimit", "read the limits back"))
            out.results.append(r)
            rules = (self._json(r) or {}).get("rules", []) if r.ok else None
            self.check(out, "limit_removed", None if rules is None else not any(x.get("client") == client for x in rules),
                       f"rules={rules}")
        return out
