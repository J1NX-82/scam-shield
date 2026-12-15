"""Turns an Analysis into the chat reply."""

from __future__ import annotations

import html

from .analyzer import Analysis

ICON = {"scam": "🚨", "suspicious": "⚠️", "safe": "✅", "unclear": "❓"}
LABEL = {"scam": "SCAM", "suspicious": "SUSPICIOUS", "safe": "LOOKS SAFE", "unclear": "UNCLEAR"}


def format_reply(a: Analysis) -> str:
    """HTML for Telegram (parse_mode=HTML)."""
    e = html.escape
    lines = [f"{ICON[a.verdict]} <b>{LABEL[a.verdict]}</b> · {round(a.confidence * 100)}%", "", f"<b>{e(a.headline)}</b>"]
    if a.reasons:
        lines += [""] + [f"• {e(r)}" for r in a.reasons]
    if a.actions:
        lines += [""] + [f"👉 {e(x)}" for x in a.actions]
    if a.verdict in ("scam", "suspicious"):
        lines += ["", "📞 Cyber fraud helpline: <b>1930</b> · cybercrime.gov.in"]
    return "\n".join(lines)


def format_plain(a: Analysis) -> str:
    """Plain text, used by the command-line checker."""
    lines = [f"{ICON[a.verdict]} {LABEL[a.verdict]} ({round(a.confidence * 100)}%, {a.scam_type})", a.headline]
    lines += [f"  - {r}" for r in a.reasons]
    lines += [f"  > {x}" for x in a.actions]
    if a.rules.signals:
        lines.append("Rule hits: " + ", ".join(s.id for s in a.rules.signals))
    if a.safety_net_applied:
        lines.append("(Raised to suspicious by the rule safety net)")
    return "\n".join(lines)


def format_guardian_alert(name: str, a: Analysis) -> str:
    e = html.escape
    return (f"👪 <b>Heads-up:</b> {e(name)} just checked a message that looks like a "
            f"<b>{e(a.scam_type)}</b> scam ({LABEL[a.verdict].lower()}).\n"
            f"\"{e(a.headline)}\"\n\nIt might be worth giving them a call.")
