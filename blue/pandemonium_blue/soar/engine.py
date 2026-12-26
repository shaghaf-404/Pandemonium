"""The containment lifecycle: propose, approve, apply, verify, roll back.

Every step is a state change on one action, written to the audit chain and
timestamped for MTTC::

    proposed --approve x N--> approved --apply--> applying --verify--> contained
        |                                   |                    +--> verify_failed
        +--reject--> rejected (logged FP)   +--> apply_failed (partial changes undone)
        +--ttl--> expired                                         dry-run: rendered
    contained --rollback approval--> rolling_back --> rolled_back | rollback_failed

Rules the engine enforces, whoever calls it (UI, CLI, a script):

* nothing is applied without the required number of approvals from distinct
  analysts (two for a critical asset); the proposer is never an approver;
* an approval names the hash of the exact parameters it saw, so parameters
  cannot change between the analyst's look and the click;
* a proposal expires after ``proposal_ttl_minutes``;
* parameters are re-checked by the guards at apply time, the kill switch and
  the active-containment cap are checked then too;
* the triage model's verdict never proposes, approves, rejects or closes
  anything; it is stored as ``ai_inferred`` and shown next to the proposal.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from . import adapters, guards, playbooks as pb_mod, taint
from .config import SoarConfig
from .store import Store, canonical, now
from .vault import Vault

ACTIVE = ("applying", "contained", "applied_unverified", "verify_failed", "rolling_back", "rollback_failed")
OPEN = ("proposed", "approved")
SYSTEM = "soar:engine"


class SoarError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


def _ts(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _secs(a: str | None, b: str | None) -> float | None:
    ta, tb = _ts(a), _ts(b)
    return None if ta is None or tb is None else round((tb - ta).total_seconds(), 3)


def params_hash(playbook: str, env: str, mode: str, params: dict[str, Any]) -> str:
    return hashlib.sha256(canonical({"playbook": playbook, "env": env, "mode": mode, "params": params}).encode()).hexdigest()[:16]


class Soar:
    def __init__(self, cfg: SoarConfig, store: Store | None = None, vault: Vault | None = None,
                 books: dict[str, pb_mod.Playbook] | None = None,
                 sender: Callable | None = None, clock: Callable[[], str] = now):
        self.cfg = cfg
        cfg.var_dir.mkdir(parents=True, exist_ok=True)
        self.store = store or Store(cfg.var_dir / "soar.db")
        self.vault = vault or Vault(cfg.var_dir / "vault")
        self.books = books or pb_mod.load_all()
        self.sender = sender
        self.clock = clock
        self.outbox = cfg.var_dir / "outbox"
        self._exec_lock = threading.Lock()
        self.listeners: list[Callable[[dict[str, Any]], None]] = []
        #: Called with the case id after a rollback or a rejection (soar/deliver.py).
        self.on_settled: list[Callable[[str], None]] = []

    # ------------------------------------------------------------------ helpers

    def _audit(self, actor: str, event: str, case_id: str | None = None, action_id: str | None = None, **data):
        row = self.store.audit(actor, event, case_id, action_id, **data)
        for fn in list(self.listeners):
            try:
                fn(row)
            except Exception:   # a listener must never break the engine
                pass
        return row

    def _settled(self, case_id: str) -> None:
        for fn in list(self.on_settled):
            try:
                fn(case_id)
            except Exception:   # reporting must never break a response
                pass

    def _publish(self, topic: str, message: dict[str, Any]) -> None:
        self.outbox.mkdir(parents=True, exist_ok=True)
        message = {**message, "audit_head": self.store.audit_head(), "published_at": now()}
        with open(self.outbox / f"{topic}.jsonl", "a", encoding="utf-8") as f:
            f.write(canonical(message) + "\n")

    def _vault(self, case_id: str, name: str, content: Any, actor: str, note: str = "") -> None:
        self.vault.add(case_id, name, content, actor, self.store.audit_head(), note)

    def _need(self, action_id: str) -> dict[str, Any]:
        a = self.store.action(action_id)
        if a is None:
            raise SoarError("unknown_action", action_id)
        return a

    def _adapter(self, action: dict[str, Any]):
        env = self.cfg.env(action["env"])
        name, settings = env.adapter_for(action["playbook"])
        return adapters.make(name, settings, action["mode"], env, action["playbook"], self.sender)

    # ------------------------------------------------------------------ cases

    def open_case(self, incident: dict[str, Any], facts: dict[str, Any], env: str, *, events=(), detections=(),
                  triage: dict[str, Any] | None = None, dataset: str | None = None, actor: str = "soar:ingest") -> dict[str, Any]:
        case_id = incident["incident_id"]
        if self.store.case(case_id):
            return self.store.case(case_id)
        self.cfg.env(env)
        events, detections = list(events), list(detections)
        tnt = taint.scan(events + detections)
        row = {"case_id": case_id, "env": env, "dataset": dataset, "status": "open", "facts": facts,
               "incident": incident, "triage": triage, "taint": tnt, "created_at": self.clock()}
        self.store.insert("cases", row)
        self._audit(actor, "case_opened", case_id, env=env, dataset=dataset, detections=len(detections),
                    events=len(events), tainted=tnt["tainted"])
        self._vault(case_id, "incident.json", incident, actor, "incident as correlated by Blue (verified)")
        if detections:
            self._vault(case_id, "detections.jsonl", detections, actor, "detections with rule match or SHAP explanation")
        if events:
            self._vault(case_id, "events.jsonl", events, actor, "raw evidence events (normalized Blue schema)")
        if triage:
            self._vault(case_id, "triage.json", {**triage, "provenance": "ai_inferred"}, actor,
                        "LLM triage, advisory only (ai_inferred)")
        if tnt["tainted"]:
            self._audit(SYSTEM, "evidence_tainted", case_id, patterns=tnt["patterns"], hits=len(tnt["hits"]))
        return self.store.case(case_id)

    def add_evidence(self, case_id: str, detections, events=(), actor: str = "soar:ingest") -> None:
        """More detections for a case that is still open (the same attacker kept going)."""
        case = self.store.case(case_id)
        if case is None:
            raise SoarError("unknown_case", case_id)
        detections, events = list(detections), list(events)
        n = 2
        while self.vault.folder(case_id).joinpath(f"detections-{n:03d}.jsonl").exists():
            n += 1
        self._vault(case_id, f"detections-{n:03d}.jsonl", detections, actor, "more detections for this case")
        if events:
            self._vault(case_id, f"events-{n:03d}.jsonl", events, actor, "more evidence events (normalized Blue schema)")
        tnt = taint.scan(events + detections)
        self._audit(actor, "evidence_added", case_id, detections=len(detections), events=len(events),
                    tainted=tnt["tainted"])
        if tnt["tainted"] and not (case.get("taint") or {}).get("tainted"):
            self.store.update("cases", "case_id", case_id, taint=tnt)
            self._audit(SYSTEM, "evidence_tainted", case_id, patterns=tnt["patterns"], hits=len(tnt["hits"]))

    def set_triage(self, case_id: str, triage: dict[str, Any], actor: str = "soar:ingest") -> None:
        """Attach the LLM's triage to a case opened before it was ready. Advice only (ai_inferred)."""
        case = self.store.case(case_id)
        if case is None:
            raise SoarError("unknown_case", case_id)
        if case.get("triage"):          # the first advice stands; the vault never overwrites
            return
        self.store.update("cases", "case_id", case_id, triage=triage)
        self._vault(case_id, "triage.json", {**triage, "provenance": "ai_inferred"}, actor,
                    "LLM triage, advisory only (ai_inferred)")
        self._audit(actor, "triage_attached", case_id, status=triage.get("status"),
                    verdict=(triage.get("output") or {}).get("verdict"))

    # ------------------------------------------------------------------ propose

    def propose(self, case_id: str, playbook: str | None = None, *, mode: str | None = None,
                overrides: dict[str, Any] | None = None, actor: str = "soar:proposer") -> dict[str, Any]:
        case = self.store.case(case_id)
        if case is None:
            raise SoarError("unknown_case", case_id)
        env = self.cfg.env(case["env"])
        mode = mode or self.cfg.default_mode
        candidates = pb_mod.select(case["facts"], env)
        if playbook is None:
            # SOAR's own pick: the best fit this environment has a device for
            candidates = [c for c in candidates if c[0] in env.playbook_adapters] or candidates
            if not candidates:
                self._audit(actor, "no_playbook_fits", case_id)
                raise SoarError("no_playbook", "no playbook fits this incident's evidence")
            playbook, reason = candidates[0]
        else:
            reason = dict(candidates).get(playbook, "chosen by an analyst")
        if playbook not in self.books:
            raise SoarError("unknown_playbook", playbook)
        book = self.books[playbook]
        try:
            guards.check_mode(mode, self.cfg, env, playbook)
            guards.check_asset(case["facts"].get("asset_id"), self.cfg)
            params = pb_mod.build_params(book, case["facts"], self.cfg, env, overrides)
            adapter_name, _ = env.adapter_for(playbook)
        except (guards.GuardError, KeyError) as exc:
            code = getattr(exc, "code", "config")
            self._audit(actor, "proposal_refused", case_id, playbook=playbook, code=code, reason=str(exc))
            raise SoarError("refused", str(exc)) from None
        phash = params_hash(playbook, env.name, mode, params)
        for a in self.store.actions(case_id=None, states=OPEN + ACTIVE):
            if a["params_hash"] == phash:   # the same containment is already pending or in place
                if a["case_id"] != case_id:
                    self._audit(actor, "proposal_merged", case_id, a["action_id"], into_case=a["case_id"], playbook=playbook)
                return a
        if mode == "live":
            self._check_capacity(env.name)
        crit = case["facts"].get("asset_criticality")
        required = self.cfg.required_approvals(crit)
        created = self.clock()
        action = {
            "action_id": "act-" + secrets.token_hex(6), "case_id": case_id, "playbook": playbook, "env": env.name,
            "mode": mode, "adapter": adapter_name, "params": params, "params_hash": phash, "state": "proposed",
            "required_approvals": required, "reason": reason, "proposed_by": actor, "created_at": created,
            "expires_at": (_ts(created) + timedelta(minutes=self.cfg.proposal_ttl_minutes)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "outcomes": [],
        }
        self.store.insert("actions", action)
        tri = (case.get("triage") or {}).get("output") or {}
        self._audit(actor, "proposed", case_id, action["action_id"], playbook=playbook, params=params,
                    params_hash=phash, mode=mode, required_approvals=required, reason=reason,
                    alternatives=[p for p, _ in candidates if p != playbook],
                    triage_playbook=(tri.get("playbook") or {}).get("name"), triage_verdict=tri.get("verdict"))
        return self.store.action(action["action_id"])

    def _check_capacity(self, env: str) -> None:
        live = [a for a in self.store.actions(states=OPEN + ACTIVE) if a["env"] == env and a["mode"] == "live"]
        if len(live) >= self.cfg.max_active_actions:
            raise SoarError("capacity", f"{len(live)} live containments already pending or active in {env} "
                                        f"(limit {self.cfg.max_active_actions}); an analyst must clear some first")

    # ------------------------------------------------------------------ approve / reject

    def _expired(self, action: dict[str, Any]) -> bool:
        return _ts(self.clock()) > _ts(action["expires_at"])

    def approve(self, action_id: str, analyst: str, seen_hash: str, comment: str = "",
                execute: bool = True) -> dict[str, Any]:
        a = self._need(action_id)
        if not analyst or analyst.startswith(("soar:", "policy:")):
            raise SoarError("not_an_analyst", "approvals come from named analysts only")
        if a["state"] != "proposed":
            raise SoarError("bad_state", f"action is {a['state']}, not waiting for approval")
        if self._expired(a):
            self.store.update("actions", "action_id", action_id, state="expired")
            self._audit(SYSTEM, "expired", a["case_id"], action_id)
            raise SoarError("expired", "the proposal expired; raise a new one from fresh evidence")
        if seen_hash != a["params_hash"]:
            self._audit(analyst, "approval_refused", a["case_id"], action_id, code="hash_mismatch", seen=seen_hash)
            raise SoarError("hash_mismatch", "the parameters changed since you looked; reload and check them again")
        if analyst == a["proposed_by"].rsplit("/", 1)[-1]:   # the console records "soar:proposer/<name>"
            self._audit(analyst, "approval_refused", a["case_id"], action_id, code="separation_of_duties")
            raise SoarError("separation_of_duties", "the proposer cannot approve")
        if any(v["analyst"] == analyst for v in self.store.approvals(action_id, "apply")):
            self._audit(analyst, "approval_refused", a["case_id"], action_id, code="duplicate_analyst")
            raise SoarError("duplicate_analyst", f"{analyst} already approved; a second analyst must approve")
        self.store.insert("approvals", {"action_id": action_id, "analyst": analyst, "decision": "approve",
                                        "kind": "apply", "params_hash": seen_hash, "comment": comment, "ts": self.clock()})
        votes = self.store.approvals(action_id, "apply")
        self._audit(analyst, "approved", a["case_id"], action_id, votes=len(votes), required=a["required_approvals"],
                    comment=comment)
        if len(votes) >= a["required_approvals"]:
            self.store.update("actions", "action_id", action_id, state="approved", t_approve=self.clock())
            self._audit(SYSTEM, "quorum_reached", a["case_id"], action_id, approvers=[v["analyst"] for v in votes])
            if execute:
                return self.execute(action_id)
        return self.store.action(action_id)

    def policy_approve(self, action_id: str, policy: str, **evidence: Any) -> dict[str, Any]:
        """Approval by the tiered-autonomy policy (soar/autonomy.py, SRS M07-02), never by a model.

        Only for a one-approval action (Tier 3/4 assets) proposed by SOAR's own
        rules; the same expiry, parameter hash and apply-time guards hold.
        """
        a = self._need(action_id)
        if not policy.startswith("policy:"):
            raise SoarError("not_a_policy", policy)
        if a["state"] != "proposed":
            raise SoarError("bad_state", f"action is {a['state']}, not waiting for approval")
        if a["required_approvals"] != 1:
            raise SoarError("needs_humans", "a critical asset needs two named analysts")
        if self._expired(a):
            self.store.update("actions", "action_id", action_id, state="expired")
            raise SoarError("expired", "the proposal expired")
        self.store.insert("approvals", {"action_id": action_id, "analyst": policy, "decision": "approve",
                                        "kind": "apply", "params_hash": a["params_hash"],
                                        "comment": f"auto: confidence {evidence.get('confidence')} >= "
                                                   f"{evidence.get('threshold')} on a tier {evidence.get('tier')} asset",
                                        "ts": self.clock()})
        self._audit(policy, "auto_approved", a["case_id"], action_id, **evidence)
        self.store.update("actions", "action_id", action_id, state="approved", t_approve=self.clock())
        self._audit(SYSTEM, "quorum_reached", a["case_id"], action_id, approvers=[policy])
        return self.execute(action_id)

    def reject(self, action_id: str, analyst: str, reason: str, false_positive: bool = True) -> dict[str, Any]:
        a = self._need(action_id)
        if a["state"] != "proposed":
            raise SoarError("bad_state", f"action is {a['state']}")
        if not analyst or analyst.startswith("soar:"):
            raise SoarError("not_an_analyst", "rejections come from named analysts only")
        self.store.insert("approvals", {"action_id": action_id, "analyst": analyst, "decision": "reject",
                                        "kind": "apply", "params_hash": a["params_hash"], "comment": reason, "ts": self.clock()})
        self.store.update("actions", "action_id", action_id, state="rejected")
        case = self.store.case(a["case_id"])
        # a leftover proposal says nothing about a case whose attack was really contained
        contained_before = case["status"] in ("contained", "recovered")
        self._audit(analyst, "rejected", a["case_id"], action_id, reason=reason,
                    false_positive=false_positive and not contained_before)
        if false_positive and not contained_before:
            self.store.update("cases", "case_id", a["case_id"], status="false_positive")
            fb = self.cfg.var_dir / "feedback"
            fb.mkdir(parents=True, exist_ok=True)
            rules = sorted((case["facts"].get("detectors") or {}).keys()) if isinstance(case["facts"].get("detectors"), dict) else case["facts"].get("detectors") or []
            with open(fb / "false_positives.jsonl", "a", encoding="utf-8") as f:
                f.write(canonical({"case_id": a["case_id"], "action_id": action_id, "playbook": a["playbook"],
                                   "detectors": rules, "analyst": analyst, "reason": reason, "ts": self.clock()}) + "\n")
        self._settled(a["case_id"])
        return self.store.action(action_id)

    # ------------------------------------------------------------------ execute

    def execute(self, action_id: str) -> dict[str, Any]:
        with self._exec_lock:
            a = self._need(action_id)
            if a["state"] != "approved":
                raise SoarError("bad_state", f"action is {a['state']}; only approved actions run")
            votes = [v for v in self.store.approvals(action_id, "apply") if v["decision"] == "approve"]
            if len({v["analyst"] for v in votes}) < a["required_approvals"]:
                raise SoarError("not_approved", "not enough distinct approvals")
            case = self.store.case(a["case_id"])
            env = self.cfg.env(a["env"])
            book = self.books[a["playbook"]]
            try:   # re-check at apply time: config, kill switch or protected lists may have changed
                guards.check_mode(a["mode"], self.cfg, env, a["playbook"])
                again = pb_mod.build_params(book, case["facts"], self.cfg, env, a["params"])
                if params_hash(a["playbook"], a["env"], a["mode"], again) != a["params_hash"]:
                    raise guards.GuardError("params_changed", "parameters differ from the approved ones")
                adapter = self._adapter(a)
            except (guards.GuardError, KeyError) as exc:
                self.store.update("actions", "action_id", action_id, state="refused", error=str(exc))
                self._audit(SYSTEM, "apply_refused", a["case_id"], action_id, reason=str(exc))
                return self.store.action(action_id)
            t0 = self.clock()
            self.store.update("actions", "action_id", action_id, state="applying", t_apply_start=t0)
            self._audit(SYSTEM, "applying", a["case_id"], action_id, adapter=adapter.name, device=adapter.device, mode=a["mode"])
            outcomes = []
            try:
                applied = adapter.apply(a["params"], action_id)
            except Exception as exc:    # device unreachable, missing credential, guard inside an adapter
                applied = adapters.Outcome("apply", False, note=f"{type(exc).__name__}: {exc}")
            outcomes.append(applied.to_dict())
            if applied.ok is False:
                undo = None
                try:
                    undo = adapter.rollback(a["params"], applied.state, action_id)
                    outcomes.append({**undo.to_dict(), "step": "undo_partial"})
                except Exception as exc:
                    outcomes.append({"step": "undo_partial", "ok": False, "note": str(exc), "calls": [], "checks": [], "state": {}})
                self.store.update("actions", "action_id", action_id, state="apply_failed", outcomes=outcomes,
                                  error=applied.note or "a call failed")
                self._audit(SYSTEM, "apply_failed", a["case_id"], action_id, note=applied.note,
                            undone=bool(undo and undo.ok))
                self._record(a, outcomes)
                return self.store.action(action_id)
            t_contain = self.clock()
            self.store.update("actions", "action_id", action_id, t_contain=t_contain, rollback_state=applied.state,
                              outcomes=outcomes)
            self._audit(SYSTEM, "applied", a["case_id"], action_id, calls=len(applied.results), dry_run=adapter.dry_run)
            try:
                ver = adapter.verify(a["params"], applied.state, action_id)
            except Exception as exc:
                ver = adapters.Outcome("verify", False, note=f"{type(exc).__name__}: {exc}")
            outcomes.append(ver.to_dict())
            t_verify = self.clock()
            if adapter.dry_run:
                state = "rendered"
            else:
                state = {True: "contained", False: "verify_failed", None: "applied_unverified"}[ver.ok]
            ttl = book.ttl_hours
            self.store.update("actions", "action_id", action_id, state=state, t_verify=t_verify, outcomes=outcomes,
                              verified=None if ver.ok is None else int(bool(ver.ok)),
                              ttl_until=(_ts(t_contain) + timedelta(hours=ttl)).isoformat().replace("+00:00", "Z")
                              if ttl and not adapter.dry_run else None)
            self._audit(SYSTEM, "verified" if ver.ok else ("verify_failed" if ver.ok is False else "verify_skipped"),
                        a["case_id"], action_id, checks=ver.checks)
            if state == "contained":
                self.store.update("cases", "case_id", a["case_id"], status="contained")
            elif state == "rendered" and case["status"] == "open":
                self.store.update("cases", "case_id", a["case_id"], status="dry_run")
            self._record(a, outcomes)
            return self.store.action(action_id)

    def _record(self, a: dict[str, Any], outcomes: list[dict[str, Any]], suffix: str = "apply") -> None:
        fresh = self.store.action(a["action_id"])
        rec = {"action": {k: fresh[k] for k in fresh if k not in ("outcomes",)},
               "approvals": self.store.approvals(a["action_id"]), "outcomes": outcomes}
        self._vault(a["case_id"], f"action-{a['action_id']}-{suffix}.json", rec, SYSTEM,
                    f"{a['playbook']} {suffix}: exact calls ({a['mode']}) and responses")
        self._publish("blue.containment", {"incident_id": a["case_id"], "action_id": a["action_id"],
                                           "playbook": a["playbook"], "mode": a["mode"], "state": fresh["state"],
                                           "t_approve": fresh["t_approve"], "t_contain": fresh["t_contain"],
                                           "t_recover": fresh["t_recover"], "verified": fresh["verified"],
                                           "provenance": "human_approved"})

    # ------------------------------------------------------------------ rollback

    def rollback(self, action_id: str, analyst: str, reason: str = "") -> dict[str, Any]:
        a = self._need(action_id)
        if a["state"] not in ("contained", "applied_unverified", "verify_failed", "rendered", "rollback_failed"):
            raise SoarError("bad_state", f"action is {a['state']}; nothing to roll back")
        if not self.books[a["playbook"]].rollback_supported:
            raise SoarError("no_rollback", f"{a['playbook']} has no rollback")
        system = analyst == "soar:ttl"
        if not system:
            if not analyst or analyst.startswith("soar:"):
                raise SoarError("not_an_analyst", "rollbacks come from named analysts")
            if any(v["analyst"] == analyst for v in self.store.approvals(action_id, "rollback")):
                raise SoarError("duplicate_analyst", f"{analyst} already asked for this rollback")
            self.store.insert("approvals", {"action_id": action_id, "analyst": analyst, "decision": "approve",
                                            "kind": "rollback", "params_hash": a["params_hash"], "comment": reason,
                                            "ts": self.clock()})
            votes = self.store.approvals(action_id, "rollback")
            self._audit(analyst, "rollback_approved", a["case_id"], action_id, reason=reason, votes=len(votes))
            if len(votes) < int(self.cfg.approvals.get("rollback", 1)):
                return self.store.action(action_id)
        with self._exec_lock:
            adapter = self._adapter(a)
            self.store.update("actions", "action_id", action_id, state="rolling_back", t_rollback_start=self.clock())
            self._audit(analyst, "rolling_back", a["case_id"], action_id)
            try:
                out = adapter.rollback(a["params"], a.get("rollback_state") or {}, action_id)
            except Exception as exc:
                out = adapters.Outcome("rollback", False, note=f"{type(exc).__name__}: {exc}")
            outcomes = list(a["outcomes"]) + [out.to_dict()]
            ok = out.ok is not False and not any(c.get("passed") is False for c in out.checks)
            self.store.update("actions", "action_id", action_id, outcomes=outcomes,
                              state="rolled_back" if ok else "rollback_failed",
                              t_recover=self.clock() if ok else None)
            self._audit(SYSTEM, "rolled_back" if ok else "rollback_failed", a["case_id"], action_id,
                        note=out.note, checks=out.checks)
            if ok and not any(x["state"] == "contained" for x in self.store.actions(case_id=a["case_id"])):
                self.store.update("cases", "case_id", a["case_id"], status="recovered")
                self._withdraw_twins(a)
            self._record(a, [out.to_dict()], suffix="rollback")
            self._settled(a["case_id"])
            return self.store.action(action_id)

    def _withdraw_twins(self, done: dict[str, Any]) -> None:
        """Close waiting dry-run proposals for the action that was just done live and rolled back.

        They have nothing left to show, and an open proposal keeps the case from reaching GRC.
        """
        if done["mode"] != "live":
            return
        for a in self.store.actions(case_id=done["case_id"], states=("proposed",)):
            if a["mode"] != "live" and (a["playbook"], a["params"]) == (done["playbook"], done["params"]):
                self.store.update("actions", "action_id", a["action_id"], state="expired")
                self._audit(SYSTEM, "withdrawn", a["case_id"], a["action_id"], done_live_as=done["action_id"])

    # ------------------------------------------------------------------ housekeeping

    def sweep(self) -> dict[str, int]:
        """Expire stale proposals; lift containments whose time-to-live ran out."""
        n_exp = n_ttl = 0
        now_ = _ts(self.clock())
        for a in self.store.actions(states=("proposed",)):
            if now_ > _ts(a["expires_at"]):
                self.store.update("actions", "action_id", a["action_id"], state="expired")
                self._audit(SYSTEM, "expired", a["case_id"], a["action_id"])
                self._settled(a["case_id"])     # it may have been the last thing the case waited for
                n_exp += 1
        for a in self.store.actions(states=("contained", "applied_unverified")):
            if a.get("ttl_until") and now_ > _ts(a["ttl_until"]):
                self.rollback(a["action_id"], "soar:ttl", "time-to-live reached")
                n_ttl += 1
        return {"expired": n_exp, "ttl_rolled_back": n_ttl}

    def timeline(self, action: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
        """MTTC split into approval wait and apply time, MTTR, as the plan defines them."""
        inc = case["incident"]
        t_detect = inc.get("t_detect")
        return {
            "t_attack_start": case["facts"].get("t_attack_start"), "t_detect": t_detect,
            "t_propose": action["created_at"], "t_approve": action["t_approve"], "t_contain": action["t_contain"],
            "t_verify": action["t_verify"], "t_recover": action["t_recover"],
            "approval_wait_sec": _secs(action["created_at"], action["t_approve"]),
            "apply_sec": _secs(action["t_apply_start"], action["t_contain"]),
            "verify_sec": _secs(action["t_contain"], action["t_verify"]),
            "propose_to_contain_sec": _secs(action["created_at"], action["t_contain"]),
            "mttc_sec": _secs(t_detect, action["t_contain"]),
            "mttr_sec": _secs(action["t_contain"], action["t_recover"]),
            "mttd_sec": _secs(case["facts"].get("t_attack_start"), t_detect),
        }

    def summary(self) -> dict[str, Any]:
        acts = self.store.actions()
        by_state: dict[str, int] = {}
        for a in acts:
            by_state[a["state"]] = by_state.get(a["state"], 0) + 1
        return {"cases": len(self.store.cases()), "actions": len(acts), "by_state": by_state,
                "audit": self.store.audit_head(), "halted": self.cfg.halted}
