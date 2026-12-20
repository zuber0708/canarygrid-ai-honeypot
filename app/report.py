from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any


def render_html_report(stats: dict[str, Any], sessions: list[dict[str, Any]], events: list[dict[str, Any]]) -> str:
    generated = datetime.now(timezone.utc).isoformat()
    session_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(s['source_ip']))}</td>"
        f"<td>{html.escape(str(s['intent']))}</td>"
        f"<td>{s['max_risk']}</td>"
        f"<td>{s['event_count']}</td>"
        f"<td>{html.escape(str(s['mitre_id']))} · {html.escape(str(s['mitre_name']))}</td>"
        "</tr>"
        for s in sessions
    ) or "<tr><td colspan='5'>No sessions recorded.</td></tr>"
    event_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(e['created_at']))}</td>"
        f"<td>{html.escape(str(e['source_ip']))}</td>"
        f"<td>{html.escape(str(e['method']))} {html.escape(str(e['path']))}</td>"
        f"<td>{html.escape(str(e['intent']))}</td>"
        f"<td>{e['risk_score']}</td>"
        "</tr>"
        for e in events[:100]
    ) or "<tr><td colspan='5'>No events recorded.</td></tr>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>CanaryGrid Incident Report</title>
<style>body{{font-family:Inter,Arial,sans-serif;background:#07111f;color:#e8f2ff;margin:40px}}h1{{color:#67e8f9}}.cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}}.card,table{{background:#0d1b2e;border:1px solid #1e3a5f;border-radius:14px;padding:18px}}table{{width:100%;border-collapse:collapse;margin:18px 0}}th,td{{padding:10px;border-bottom:1px solid #1e3a5f;text-align:left}}small{{color:#9db4cc}}</style></head>
<body><h1>CanaryGrid Incident Report</h1><small>Generated {html.escape(generated)}</small>
<div class="cards"><div class="card"><h2>{stats['total_events']}</h2><p>Events</p></div><div class="card"><h2>{stats['sessions']}</h2><p>Sessions</p></div><div class="card"><h2>{stats['canary_hits']}</h2><p>Canary hits</p></div><div class="card"><h2>{stats['critical_events']}</h2><p>Critical events</p></div></div>
<h2>Highest-risk sessions</h2><table><tr><th>Source</th><th>Intent</th><th>Risk</th><th>Events</th><th>MITRE ATT&amp;CK</th></tr>{session_rows}</table>
<h2>Recent events</h2><table><tr><th>Time</th><th>Source</th><th>Request</th><th>Intent</th><th>Risk</th></tr>{event_rows}</table>
<p><small>CanaryGrid is a defensive deception and detection lab. Decoy data is synthetic; submitted passwords are never stored in plaintext.</small></p>
</body></html>"""
