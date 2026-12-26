"""AI FinOps: token, cost and latency records for every LLM call (SRS E05-01)."""

import html
import re
import sqlite3
from contextlib import closing

import llm
from common import now


OUTCOMES = ("supported", "abstained", "rejected", "invalid_output")


class UsageMeter:
    """Records every LLM call for FinOps (SRS E05-01) in the GRC database."""

    def __init__(self, database):
        self.database = database

    def record(self, operation, model, refs, input_tokens, output_tokens, token_source, latency_ms, status, cost,
               cost_kind, local=False, run_id=None):
        refs = refs or {}
        run_id = run_id or refs.get("exercise_run_id") or refs.get("run_id")
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute(
                "INSERT INTO ai_usage (at, month, operation, model, document, incident, input_tokens, output_tokens, "
                "token_source, latency_ms, status, cost, cost_kind, local, run_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (now(), now()[:7], operation, model, refs.get("document"), refs.get("incident"), input_tokens,
                 output_tokens, token_source, latency_ms, status, cost, cost_kind, int(local), run_id))

    def record_degradation(self, operation, primary_model, fallback_model, reason, outcome, refs=None):
        refs = refs or {}
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute(
                "INSERT INTO ai_degradations (at, operation, primary_model, fallback_model, reason, outcome, document, "
                "incident, run_id) VALUES (?,?,?,?,?,?,?,?,?)",
                (now(), operation, primary_model, fallback_model, reason, outcome, refs.get("document"),
                 refs.get("incident"), refs.get("exercise_run_id") or refs.get("run_id")))

    def record_outcome(self, operation, outcome, reason=None, refs=None, reused=False):
        """What the checks made of a reply. A call that ran and an answer that may be used are different things."""
        refs = refs or {}
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO ai_outcomes (at, operation, outcome, reason, run_id, incident, reused) VALUES (?,?,?,?,?,?,?)",
                       (now(), operation, outcome, reason and reason[:300], refs.get("exercise_run_id") or refs.get("run_id"),
                        refs.get("incident"), int(reused)))

    def outcomes(self):
        """Replies by outcome. ``supported_rate`` is the share of checked replies that were used, not model accuracy."""
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute("SELECT operation, outcome, COUNT(*), SUM(reused) FROM ai_outcomes GROUP BY operation, outcome").fetchall()
        empty = {**dict.fromkeys(OUTCOMES, 0), "reused": 0}
        total, by_operation = dict(empty), {}
        for operation, outcome, count, reused in rows:
            for item in (total, by_operation.setdefault(operation, dict(empty))):
                item[outcome] = item.get(outcome, 0) + count
                item["reused"] += reused or 0
        for item in (total, *by_operation.values()):
            item["replies"] = sum(item[name] for name in OUTCOMES)
            item["supported_rate"] = round(item["supported"] / item["replies"], 3) if item["replies"] else None
        return {**total, "by_operation": by_operation, "notes": "supported: passed the evidence checks and was used; abstained: "
                "the model gave no answer; rejected: the checks removed the answer; invalid_output: the reply could not be read. "
                "Counted since this version; earlier calls have no outcome."}

    def degradations(self, limit=20):
        with closing(sqlite3.connect(self.database)) as db:
            total = db.execute("SELECT COUNT(*) FROM ai_degradations").fetchone()[0]
            rows = db.execute("SELECT at, operation, primary_model, fallback_model, reason, outcome, run_id "
                              "FROM ai_degradations ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        keys = ("at", "operation", "primary_model", "fallback_model", "reason", "outcome", "run_id")
        return {"total": total, "recent": [dict(zip(keys, row)) for row in rows]}

    def month_tokens(self, month=None):
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM ai_usage WHERE month = ?",
                             (month or now()[:7],)).fetchone()
        return row[0]

    def month_cost(self):
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT COALESCE(SUM(cost), 0) FROM ai_usage WHERE month = ?", (now()[:7],)).fetchone()
        return row[0]

    def month_external_cost(self, month=None):
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT COALESCE(SUM(cost), 0) FROM ai_usage WHERE month = ? AND local = 0 "
                             "AND status LIKE 'ok%'", (month or now()[:7],)).fetchone()
        return row[0]

    def month_local_hours(self, month=None):
        """Time the local model worked. A request that timed out used the computer too; reused and blocked ones took none."""
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT COALESCE(SUM(latency_ms), 0) FROM ai_usage WHERE month = ? AND local = 1",
                             (month or now()[:7],)).fetchone()
        return row[0] / 3_600_000

    def month_unpriced_calls(self, month=None):
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute("SELECT COUNT(*) FROM ai_usage WHERE month = ? AND cost IS NULL AND local = 0 AND status LIKE 'ok%'",
                             (month or now()[:7],)).fetchone()
        return row[0]

    def spending(self, calls):
        """Where money could go, keeping estimates, local use and unknowns apart."""
        answered = [c for c in calls if c["status"].startswith("ok")]
        local = [c for c in answered if c["local"]]
        external = [c for c in answered if not c["local"]]
        hours = sum(c["latency_ms"] for c in calls if c["local"]) / 3_600_000
        rate = llm.infra_cost_per_hour() or None        # 0 means that no rate is known, never that it is free
        limit = llm.cost_limit()
        snapshot = llm.budget_snapshot(self)
        spent = snapshot["estimated_spend_this_month"]
        unknown = [text for text, present in (
            ("local inference has no hourly rate", rate is None and local),
            ("external calls have no configured price", any(c["cost"] is None for c in external))) if present]
        return {
            "provider_reported_cost": None,
            "external_api_estimated_cost": round(sum(c["cost"] or 0 for c in external), 6),
            "external_unpriced_calls": sum(1 for c in external if c["cost"] is None),
            "local_inference_calls": len(local), "local_inference_hours": round(hours, 6),
            "infrastructure_estimate": None if rate is None else round(rate * hours, 6),
            "infrastructure_basis": ("unknown: set GRC_LLM_INFRA_COST_PER_HOUR to estimate it; local inference is not free"
                                     if rate is None else f"{rate} per inference hour (operator-supplied rate)"),
            "monthly_cost_limit": limit or None, "estimated_spend_this_month": spent,
            "estimate_complete": not unknown, "cost_not_included": unknown,
            "limit_percent_used": round(100 * spent / limit, 1) if limit else None,
        }

    def report(self):
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute("SELECT at, month, operation, model, document, incident, input_tokens, output_tokens, "
                              "token_source, latency_ms, status, cost, cost_kind, local, run_id FROM ai_usage "
                              "ORDER BY seq").fetchall()
        keys = ("at", "month", "operation", "model", "document", "incident", "input_tokens", "output_tokens",
                "token_source", "latency_ms", "status", "cost", "cost_kind", "local", "run_id")
        calls = [dict(zip(keys, row)) for row in rows]

        def group(field):
            out = {}
            for key, call in ((key, call) for call in calls for key in _keys(call, field)):
                item = out.setdefault(key, {"calls": 0, "input_tokens": 0, "output_tokens": 0, "estimated_cost": 0.0,
                                            "cost_unpriced_calls": 0, "local_calls": 0, "measured_token_calls": 0})
                item["calls"] += 1
                item["input_tokens"] += call["input_tokens"]
                item["output_tokens"] += call["output_tokens"]
                item["local_calls"] += bool(call["local"]) and call["status"].startswith("ok")
                item["measured_token_calls"] += call["token_source"] == "measured"
                if field == "incident":
                    item["shared_calls"] = item.get("shared_calls", 0) + (len(_keys(call, field)) > 1)
                if call["cost"] is None:
                    item["cost_unpriced_calls"] += call["status"].startswith("ok")
                else:
                    item["estimated_cost"] = round(item["estimated_cost"] + call["cost"], 6)
            return out

        latencies = sorted(c["latency_ms"] for c in calls if c["status"].startswith("ok"))

        def pct(p):
            return latencies[min(len(latencies) - 1, int(round(p * (len(latencies) - 1))))] if latencies else None

        month_tokens = self.month_tokens()
        snapshot = llm.budget_snapshot(self)
        return {
            "calls": len(calls), "successful_calls": sum(1 for c in calls if c["status"].startswith("ok")),
            "failed_calls": sum(1 for c in calls if c["status"] in FAILED),
            "outcomes": self.outcomes(),
            "cached_calls": sum(1 for c in calls if c["status"] == "cached"),
            "blocked_calls": sum(1 for c in calls if c["status"] == "blocked_budget"),
            "input_tokens": sum(c["input_tokens"] for c in calls), "output_tokens": sum(c["output_tokens"] for c in calls),
            "total_tokens": sum(c["input_tokens"] + c["output_tokens"] for c in calls),
            "spending": self.spending(calls),
            "by_operation": group("operation"), "by_document": group("document"), "by_incident": group("incident"),
            "by_month": group("month"), "by_model": group("model"), "by_run": group("run_id"),
            "runs": sorted({c["run_id"] for c in calls if c["run_id"]}),
            "unit_economics": _unit_economics(calls),
            "latency_ms": {"p50": pct(0.5), "p95": pct(0.95), "max": latencies[-1] if latencies else None,
                           "samples": len(latencies)},
            "budget": {
                "monthly_token_budget": snapshot["monthly_token_budget"], "used_this_month": month_tokens,
                "percent_used": (round(100 * month_tokens / snapshot["monthly_token_budget"], 1)
                                 if snapshot["monthly_token_budget"] else None),
                "warning": snapshot["warning"], "enforcement": snapshot,
            },
            "degradations": self.degradations(),
            "history": calls[-100:],
            "notes": "successful_calls counts replies that arrived; outcomes says how many could be used. "
                     "A call about several incidents is listed under each of them (shared_calls), so incident rows can add up "
                     "to more than the total. Tokens are 'measured' when the provider returned usage, otherwise 'estimated' (chars/4). "
                     "Costs are estimates from config/llm_pricing.json; unpriced models report no cost.",
        }


FAILED = ("error", "timeout", "busy")


def _keys(call, field):
    """The groups a call belongs to; an after-action summary can cover several incidents."""
    value = call[field]
    if value is None or value == "":
        return []
    return [part for part in value.split(",") if part] if field == "incident" else [value]


def _percentile(values, fraction):
    values = sorted(values)
    return values[min(len(values) - 1, int(round(fraction * (len(values) - 1))))] if values else None


def _unit_economics(calls):
    """Tokens, estimated cost and latency per module, split by exercise run when one is known."""
    groups = {}
    for call in calls:
        key = (call["run_id"], call["operation"])
        item = groups.setdefault(key, {"run_id": call["run_id"], "module": call["operation"], "calls": 0,
                                       "input_tokens": 0, "output_tokens": 0, "estimated_cost": 0.0,
                                       "unpriced_calls": 0, "local_calls": 0, "latencies": []})
        item["calls"] += 1
        item["input_tokens"] += call["input_tokens"]
        item["output_tokens"] += call["output_tokens"]
        if call["cost"] is None:
            item["unpriced_calls"] += call["status"].startswith("ok")
        else:
            item["estimated_cost"] = round(item["estimated_cost"] + call["cost"], 6)
        item["local_calls"] += bool(call["local"]) and call["status"].startswith("ok")
        if call["status"].startswith("ok"):
            item["latencies"].append(call["latency_ms"])
    out = []
    for item in groups.values():
        latencies = item.pop("latencies")
        item["total_tokens"] = item["input_tokens"] + item["output_tokens"]
        item["latency_ms"] = {"p50": _percentile(latencies, 0.5), "max": max(latencies) if latencies else None,
                              "avg": round(sum(latencies) / len(latencies), 1) if latencies else None}
        out.append(item)
    return sorted(out, key=lambda item: (item["run_id"] or "~", item["module"]))


PAGE_STYLE = """
.viz-root {
  color-scheme: light;
  --page: #f6f7f9; --surface-1: #ffffff; --surface-2: #f1f3f6; --text-primary: #191919; --text-secondary: #5f6368;
  --grid: #e3e5e8; --accent: #1b64be; --good: #0aac23; --critical: #dc3c3d; --warning: #b26a00;
}
@media (prefers-color-scheme: dark) {
  :root:where(:not([data-theme="light"])) .viz-root {
    color-scheme: dark;
    --page: #0b0b0b; --surface-1: #171819; --surface-2: #1f2022; --text-primary: #efefef; --text-secondary: #a0a4a8; --grid: #303236;
  }
}
* { box-sizing: border-box; }
body { margin: 0; }
.viz-root { background: var(--page); color: var(--text-primary); font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; padding: 18px 24px 48px; }
header { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; }
h1 { font-size: 20px; margin: 0; }
h2 { font-size: 15px; margin: 0 0 8px; }
a { color: var(--accent); }
.sub, .muted { color: var(--text-secondary); font-size: 12px; }
.row { display: flex; gap: 14px; align-items: center; flex-wrap: wrap; }
.card { background: var(--surface-1); border: 1px solid var(--grid); border-radius: 10px; padding: 14px; overflow-x: auto; margin-bottom: 14px; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 14px; }
.tile { background: var(--surface-1); border: 1px solid var(--grid); border-radius: 10px; padding: 10px 12px; }
.tile .v { font-size: 24px; font-weight: 650; font-variant-numeric: tabular-nums; }
.tile .l { color: var(--text-secondary); font-size: 12px; }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
th { text-align: left; color: var(--text-secondary); font-weight: 500; border-bottom: 1px solid var(--grid); padding: 6px 8px; vertical-align: bottom; }
td { border-bottom: 1px solid var(--grid); padding: 6px 8px; vertical-align: top; overflow-wrap: anywhere; }
@media (max-width: 760px) {
  .viz-root { padding: 14px 12px 40px; }
  thead { display: none; }
  tr { display: block; padding: 6px 0; border-bottom: 1px solid var(--grid); }
  td { display: grid; grid-template-columns: minmax(90px, 38%) minmax(0, 1fr); gap: 10px; border: 0; padding: 3px 0; }
  td::before { content: attr(data-label); color: var(--text-secondary); font-family: system-ui, sans-serif; }
  td[colspan] { display: block; }
}
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
.ok { color: var(--good); font-weight: 600; }
.bad { color: var(--critical); font-weight: 600; }
.warn { color: var(--warning); font-weight: 600; }
.state { padding: 12px; border-radius: 8px; background: var(--surface-2); color: var(--text-secondary); font-size: 13px; }
"""


def render_page(report, verify_url="/api/v1/finops"):
    """Server-rendered FinOps admin page in the same visual language as dashboard.html (E05-01)."""
    escape = html.escape
    snapshot = report["budget"]["enforcement"]
    spending = report["spending"]

    def money(value):
        return "unknown" if value is None else f"{value:.6f}".rstrip("0").rstrip(".") or "0"

    def cost(item):
        """A group's cost. Calls without a price, and local calls without an hourly rate, are never shown as free."""
        unpriced = item.get("unpriced_calls", item.get("cost_unpriced_calls", 0))
        parts = [money(item["estimated_cost"])] if item["estimated_cost"] or not (unpriced or item["local_calls"]) else []
        parts += [f"{unpriced} unpriced"] if unpriced else []
        parts += ["local cost not included"] if item["local_calls"] else []
        return " + ".join(parts)

    def history_cost(call):
        if not call["status"].startswith("ok"):
            return "–"
        return "unpriced" if call["cost"] is None else "local, no token price" if call["local"] else money(call["cost"])

    budget_rows = [
        ["Monthly token budget", snapshot["monthly_token_budget"] or "not set", report["budget"]["used_this_month"],
         snapshot["tokens_remaining"] if snapshot["tokens_remaining"] is not None else "unlimited",
         "blocked" if snapshot["blocking_reason"] == "monthly_token_budget" else "ok"],
        ["Monthly cost limit (API + infrastructure)", money(snapshot["monthly_cost_limit"]) if snapshot["monthly_cost_limit"] else "not set",
         money(snapshot["estimated_spend_this_month"]),
         money(snapshot["remaining_cost"]) if snapshot["remaining_cost"] is not None else "unlimited",
         "blocked" if snapshot["blocking_reason"] == "monthly_cost_limit" else "ok"],
        ["External API estimate", "–", money(snapshot["external_api_estimated_cost"]), "–",
         f'{snapshot["external_unpriced_calls"]} unpriced call(s)'],
        ["Infrastructure estimate", f'{snapshot["infra_cost_per_hour"] or "rate not set"} per hour',
         f'{money(snapshot["infrastructure_estimate"])} for {snapshot["local_inference_hours"]} h', "–",
         "operator-supplied rate" if snapshot["infra_cost_per_hour"] else "unknown: local inference is not free"],
    ]

    def tone(status):
        if status == "blocked":
            return "bad"
        return "warn" if status.startswith("error") or status.startswith("timeout") else "ok"

    budget_html = "".join(
        f'<tr><td>{escape(str(row[0]))}</td><td class="mono">{escape(str(row[1]))}</td>'
        f'<td class="mono">{escape(str(row[2]))}</td><td class="mono">{escape(str(row[3]))}</td>'
        f'<td class="{tone(str(row[4]))}">{escape(str(row[4]))}</td></tr>' for row in budget_rows)

    unit_rows = "".join(
        f'<tr><td class="mono">{escape(item["run_id"] or "no run")}</td><td>{escape(item["module"])}</td>'
        f'<td>{item["calls"]}</td><td class="mono">{item["total_tokens"]}</td>'
        f'<td class="mono">{escape(cost(item))}</td>'
        f'<td class="mono">{item["latency_ms"]["p50"] if item["latency_ms"]["p50"] is not None else "–"}</td>'
        f'<td class="mono">{item["latency_ms"]["avg"] if item["latency_ms"]["avg"] is not None else "–"}</td>'
        f'<td class="mono">{item["latency_ms"]["max"] if item["latency_ms"]["max"] is not None else "–"}</td></tr>'
        for item in report["unit_economics"]) or '<tr><td colspan="8" class="muted">No LLM calls recorded yet.</td></tr>'

    module_rows = "".join(
        f'<tr><td>{escape(name)}</td><td>{item["calls"]}</td><td class="mono">{item["input_tokens"]}</td>'
        f'<td class="mono">{item["output_tokens"]}</td><td class="mono">{escape(cost(item))}</td>'
        f'<td class="mono">{item["measured_token_calls"]}</td></tr>'
        for name, item in sorted(report["by_operation"].items())) or '<tr><td colspan="6" class="muted">No modules used AI.</td></tr>'

    run_rows = "".join(
        f'<tr><td class="mono">{escape(name)}</td><td>{item["calls"]}</td><td class="mono">{item["input_tokens"] + item["output_tokens"]}</td>'
        f'<td class="mono">{escape(cost(item))}</td></tr>'
        for name, item in sorted(report["by_run"].items())) or '<tr><td colspan="4" class="muted">No exercise-run metering yet.</td></tr>'

    degradation_rows = "".join(
        f'<tr><td class="mono">{escape(item["at"])}</td><td>{escape(item["operation"])}</td>'
        f'<td>{escape(str(item["primary_model"]))}</td><td>{escape(str(item["fallback_model"] or "none"))}</td>'
        f'<td>{escape(item["outcome"])}</td><td class="muted">{escape(item["reason"])}</td></tr>'
        for item in report["degradations"]["recent"]) or '<tr><td colspan="6" class="muted">No provider degradation recorded.</td></tr>'

    history_rows = "".join(
        f'<tr><td class="mono">{escape(call["at"])}</td><td>{escape(call["operation"])}</td><td>{escape(str(call["run_id"] or "–"))}</td>'
        f'<td>{escape(str(call["model"]))}</td><td class="mono">{call["input_tokens"]}/{call["output_tokens"]}</td>'
        f'<td>{escape(call["token_source"])}</td><td class="mono">{call["latency_ms"]}</td>'
        f'<td class="{tone(call["status"])}">{escape(call["status"])}</td>'
        f'<td class="mono">{escape(history_cost(call))}</td></tr>'
        for call in reversed(report["history"][-25:])) or '<tr><td colspan="9" class="muted">No calls yet.</td></tr>'

    if snapshot["blocking_reason"]:
        state = (f'<div class="state bad">AI calls are blocked: {escape(str(snapshot["message"]))}. '
                 f'Deterministic rules keep every feature working.</div>')
    elif snapshot["warning"]:
        state = f'<div class="state warn">{escape(str(snapshot["warning"]))}</div>'
    else:
        state = '<div class="state">Within budget. Values are estimates, never billing figures.</div>'

    outcome = report["outcomes"]
    outcome_rows = "".join(
        f'<tr><td>{escape(name)}</td>' + "".join(f'<td class="mono">{item[key]}</td>' for key in OUTCOMES) + "</tr>"
        for name, item in sorted(outcome["by_operation"].items())) or '<tr><td colspan="5" class="muted">No checked replies yet.</td></tr>'

    return label_cells(f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pandemonium GRC · AI FinOps (E05)</title>
<style>{PAGE_STYLE}</style>
</head>
<body>
<div class="viz-root">
  <header>
    <div>
      <h1>AI FinOps: metering, unit economics and budgets (E05-01)</h1>
      <div class="sub">Tokens, estimated cost and latency per module and per exercise run, with the monthly controls
        from GRC_LLM_MONTHLY_TOKEN_BUDGET, GRC_LLM_MONTHLY_COST_LIMIT and GRC_LLM_INFRA_COST_PER_HOUR.</div>
    </div>
    <div class="row">
      <a href="/">Back to the GRC dashboard</a>
      <a href="/timeline">End-to-end timeline</a>
      <a href="{escape(verify_url)}">FinOps JSON</a>
    </div>
  </header>
  {state}
  <div class="tiles">
    <div class="tile"><div class="v">{report["calls"]}</div><div class="l">LLM calls</div></div>
    <div class="tile"><div class="v">{report["total_tokens"]}</div><div class="l">tokens recorded</div></div>
    <div class="tile"><div class="v">{escape(money(snapshot["estimated_spend_this_month"]))}</div><div class="l">estimated spend this month{escape("" if spending["estimate_complete"] else "; not included: " + "; ".join(spending["cost_not_included"]))}</div></div>
    <div class="tile"><div class="v">{report["budget"]["percent_used"] if report["budget"]["percent_used"] is not None else "no cap"}</div><div class="l">% of token budget</div></div>
    <div class="tile"><div class="v">{escape(str(spending["limit_percent_used"]) if spending["limit_percent_used"] is not None else "no cap")}</div><div class="l">% of cost limit</div></div>
    <div class="tile"><div class="v">{report["latency_ms"]["p95"] if report["latency_ms"]["p95"] is not None else "–"}</div><div class="l">p95 latency (ms)</div></div>
    <div class="tile"><div class="v">{report["degradations"]["total"]}</div><div class="l">provider degradations</div></div>
  </div>
  <section class="card">
    <h2>Budget vs actual</h2>
    <table>
      <thead><tr><th>Control</th><th>Budget</th><th>Actual</th><th>Remaining</th><th>Status</th></tr></thead>
      <tbody>{budget_html}</tbody>
    </table>
    <p class="muted">Enforcement happens before every call. A blocked call is metered as "blocked_budget" and the caller
      uses deterministic logic, so no request fails because of a budget.</p>
  </section>
  <section class="card">
    <h2>Replies after the checks</h2>
    <table>
      <thead><tr><th>Module</th><th>Supported and used</th><th>Abstained</th><th>Rejected by the checks</th><th>Unreadable</th></tr></thead>
      <tbody>{outcome_rows}</tbody>
    </table>
    <p class="muted">A call that ran is not yet an answer that may be used. {escape(outcome["notes"])}</p>
  </section>
  <section class="card">
    <h2>Unit economics per module and run</h2>
    <table>
      <thead><tr><th>Exercise run</th><th>Module / operation</th><th>Calls</th><th>Tokens</th><th>Estimated cost</th>
        <th>Latency p50 (ms)</th><th>Latency avg (ms)</th><th>Latency max (ms)</th></tr></thead>
      <tbody>{unit_rows}</tbody>
    </table>
  </section>
  <section class="card">
    <h2>Per module</h2>
    <table>
      <thead><tr><th>Module</th><th>Calls</th><th>Input tokens</th><th>Output tokens</th><th>Estimated cost</th><th>Measured token calls</th></tr></thead>
      <tbody>{module_rows}</tbody>
    </table>
  </section>
  <section class="card">
    <h2>Per exercise run</h2>
    <table>
      <thead><tr><th>Run</th><th>Calls</th><th>Tokens</th><th>Estimated cost</th></tr></thead>
      <tbody>{run_rows}</tbody>
    </table>
  </section>
  <section class="card">
    <h2>Provider degradation log (E06-01)</h2>
    <table>
      <thead><tr><th>UTC time</th><th>Operation</th><th>Primary model</th><th>Fallback model</th><th>Outcome</th><th>Reason</th></tr></thead>
      <tbody>{degradation_rows}</tbody>
    </table>
  </section>
  <section class="card">
    <h2>Recent calls</h2>
    <table>
      <thead><tr><th>UTC time</th><th>Module</th><th>Run</th><th>Model</th><th>Tokens in/out</th><th>Source</th>
        <th>Latency (ms)</th><th>Status</th><th>Cost</th></tr></thead>
      <tbody>{history_rows}</tbody>
    </table>
  </section>
</div>
</body>
</html>
""")


def label_cells(page):
    """Give every cell its column name, so that a narrow screen can show a row as a list of labelled values."""
    def table(match):
        headers = re.findall(r"<th>(.*?)</th>", match[0], re.S)

        def row(line):
            names = iter(headers)
            return re.sub(r"<td(?![^>]*colspan)", lambda _: f'<td data-label="{next(names, "")}"', line[0])
        return re.sub(r"<tr>(?:(?!</tr>).)*</tr>", row, match[0], flags=re.S)
    return re.sub(r"<table>.*?</table>", table, page, flags=re.S)
