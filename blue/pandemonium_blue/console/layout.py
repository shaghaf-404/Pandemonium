"""Page frame and small HTML helpers shared by every console page.

Every value that reaches a page goes through ``e`` (html.escape); pages
carry no inline script or style, so the strict CSP of web.py holds.
"""
from __future__ import annotations

import html
from typing import Any, Iterable

from . import roles

e = html.escape

# (section, [(path, label, permission)])
NAV = [
    ("Monitor", [("/", "Overview", "view_metrics"), ("/health", "System health", "view_metrics"),
                 ("/telemetry", "Telemetry", "view_metrics")]),
    ("Detect", [("/incidents", "Incidents", "view_evidence"), ("/rules", "Sigma rules", "view_metrics"),
                ("/ml", "ML models", "view_metrics"), ("/deception", "Honeytokens", "view_metrics"),
                ("/redcheck", "Red tool check", "view_metrics")]),
    ("Triage", [("/triage", "LLM triage", "view_metrics")]),
    ("Respond", [("/queue", "Approval queue", "view_evidence"), ("/cases", "Cases", "view_evidence"),
                 ("/playbooks", "Playbooks", "view_metrics"), ("/vault", "Evidence vault", "view_evidence"),
                 ("/reports", "Reports", "view_evidence"), ("/soar-results", "SOAR results", "view_metrics")]),
    ("Test", [("/outcomes", "Outcomes", "view_metrics"), ("/lab/rules", "Rule lab", "view_metrics"),
              ("/lab/ml", "ML lab", "view_metrics"), ("/lab/soar", "Containment lab", "propose_dry_run")]),
    ("Admin", [("/audit", "Audit log", "view_audit"), ("/admin/accounts", "Accounts", "manage_accounts")]),
]


#: Sections open by default; the others fold away until clicked (or hold the open page).
OPEN_SECTIONS = ("Monitor", "Respond")


def nav_html(role: str, active: str) -> str:
    out = []
    for section, items in NAV:
        on = ' class="on"'
        links = [f"<a href='{p}'{on if p == active else ''}>{e(label)}</a>"
                 for p, label, perm in items if roles.can(role, perm)]
        if links:
            here = any(p == active for p, _, _ in items)
            opened = " open" if section in OPEN_SECTIONS or here else ""
            out.append(f"<details class='navsec'{opened}><summary>{e(section)}</summary>{''.join(links)}</details>")
    return "".join(out)


def frame(title: str, body: str, s: dict[str, Any] | None, *, active: str = "", halted: bool = False,
          data_attrs: str = "") -> str:
    if s:
        role = s["role"]
        user = (f"<span class='user'>{e(s['analyst'])}</span><span class='role'>{e(roles.label(role))}</span>"
                f"<form method='post' action='/logout' class='inline'><input type='hidden' name='csrf' value='{e(s['csrf'])}'>"
                f"<button class='quiet'>Sign out</button></form>")
        live = roles.can(role, "view_evidence") or roles.can(role, "view_audit")
        feed = "<aside id='feed-box'><h3>Activity</h3><ol id='feed'></ol></aside>" if live else ""
        side = f"<nav class='side'>{nav_html(role, active)}</nav>"
        shell = "shell" + (" with-feed" if live else "")
    else:
        user, feed, side, shell = "", "", "", "shell bare"
    sec = next((name for name, items in NAV for path, _, _ in items if path == active), "")
    if sec and body.startswith("<h1>"):
        body = f"<span class='eyebrow'>{e(sec)}</span>" + body
    banner = "<div class='banner bad'>Kill switch on: no containment is applied until a lead resumes.</div>" if halted else ""
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{e(title)} | Blue console</title>
<link rel="stylesheet" href="/static/app.css"></head><body {data_attrs}>
<header class="top"><a href="/" class="brand">Pandemonium <b>Blue</b></a><span class="sub">SOC console</span>
<div class="who">{user}</div></header>{banner}
<div class="{shell}">{side}<main>{body}</main>{feed}</div>
<script src="/static/app.js"></script></body></html>"""


# ---------------------------------------------------------------------- helpers

def fmt(v: Any, digits: int = 3) -> str:
    if v is None or v == "":
        return "-"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, int):
        return f"{v:,}"
    if isinstance(v, float):
        if v.is_integer() and abs(v) >= 1:
            return f"{int(v):,}"
        return f"{v:,.{digits}f}".rstrip("0").rstrip(".") if abs(v) < 1000 else f"{v:,.0f}"
    s = str(v)
    try:
        return fmt(int(s)) if s.lstrip("-").isdigit() else fmt(float(s), digits) if _floaty(s) else s
    except ValueError:
        return s


def _floaty(s: str) -> bool:
    try:
        float(s)
        return any(c.isdigit() for c in s) and s.strip().lower() not in ("nan", "inf", "-inf")
    except ValueError:
        return False


def pct(v: Any, digits: int = 1) -> str:
    try:
        return f"{100 * float(v):.{digits}f}%"
    except (TypeError, ValueError):
        return "-"


def table(head: Iterable[str], rows: Iterable[Iterable[Any]], *, cls: str = "", raw: bool = False, empty: str = "No rows.") -> str:
    """rows are escaped unless raw=True (then the caller has escaped every cell)."""
    head = list(head)
    body = []
    for r in rows:
        cells = "".join(f"<td>{c if raw else e(fmt(c))}</td>" for c in r)
        body.append(f"<tr>{cells}</tr>")
    if not body:
        body = [f"<tr><td colspan='{len(head)}' class='muted'>{e(empty)}</td></tr>"]
    return (f"<table class='{cls}'><thead><tr>" + "".join(f"<th>{e(h)}</th>" for h in head)
            + "</tr></thead><tbody>" + "".join(body) + "</tbody></table>")


def kv(pairs: Iterable[tuple[str, Any]]) -> str:
    return "<table class='kv'>" + "".join(f"<tr><th>{e(k)}</th><td>{e(fmt(v))}</td></tr>" for k, v in pairs) + "</table>"


def stat(value: Any, label: str, note: str = "", state: str = "") -> str:
    return (f"<div class='stat {state}'><b>{e(value if isinstance(value, str) else fmt(value))}</b><span>{e(label)}</span>"
            + (f"<small>{e(note)}</small>" if note else "") + "</div>")


def stats(items: Iterable[str]) -> str:
    return f"<div class='stats'>{''.join(items)}</div>"


def missing(what: str, command: str) -> str:
    return (f"<div class='empty'><b>{e(what)}</b> has not been produced on this machine yet. "
            f"Run <code>{e(command)}</code> and reload.</div>")


def bar(value: float | None, maximum: float, cls: str = "") -> str:
    """A plain horizontal bar for numbers in tables. The CSP forbids inline
    style attributes, so app.js sets the width from data-w."""
    if value is None or not maximum:
        return ""
    w = max(0.0, min(100.0, 100.0 * float(value) / float(maximum)))
    return f"<span class='bar {cls}' data-w='{w:.1f}'><i></i></span>"


def state_badge(state: str) -> str:
    cls = {"up": "good", "down": "bad", "off": "muted"}.get(state, "info")
    return f"<span class='badge {cls}'>{e(state)}</span>"


def section(title: str, body: str, note: str = "") -> str:
    return f"<section class='block'><h2>{e(title)}</h2>{f'<p class=note>{e(note)}</p>' if note else ''}{body}</section>"
