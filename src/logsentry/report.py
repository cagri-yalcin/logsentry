"""JSON, HTML and remediation output.

Log lines are attacker-controlled (User-Agents, URLs, usernames), so the HTML
report escapes every value and ships a Content-Security-Policy that forbids
scripts: a payload in a log line can never run in the analyst's browser.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from logsentry import __version__
from logsentry.analysis import Analysis, blocklist
from logsentry.findings import Finding, Severity

# ----------------------------------------------------------------- JSON


def to_json(analysis: Analysis, generated: datetime | None = None) -> dict:
    generated = generated or datetime.now(timezone.utc)
    return {
        "tool": "LogSentry",
        "version": __version__,
        "generated": generated.isoformat(timespec="seconds"),
        "summary": {
            "auth_events": analysis.auth_events,
            "http_requests": analysis.http_requests,
            "findings": len(analysis.findings),
            "by_severity": analysis.by_severity(),
            "offending_ips": len(analysis.offenders),
        },
        "inputs": [vars(s) for s in analysis.stats],
        "offenders": [o.to_dict() for o in analysis.offenders],
        "findings": [f.to_dict() for f in analysis.findings],
        "suggested_blocklist": blocklist(analysis),
    }


def write_json(analysis: Analysis, path: Path) -> Path:
    path.write_text(json.dumps(to_json(analysis), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


# ----------------------------------------------------------------- remediation


def remediation_text(analysis: Analysis) -> str:
    ips = blocklist(analysis)
    rules = {f.rule_id for f in analysis.findings}
    parts = ["# LogSentry remediation suggestions",
             "# Review every line before applying. Addresses can be shared (NAT, VPN, CDN)."]
    if rules & {"LS-SSH-001", "LS-SSH-002", "LS-SSH-003", "LS-SSH-004"}:
        parts += ["", "## /etc/fail2ban/jail.local  (SSH)",
                  "[sshd]", "enabled  = true", "maxretry = 5", "findtime = 10m", "bantime  = 1h",
                  "", "## /etc/ssh/sshd_config  (then: sudo sshd -t && sudo systemctl reload ssh)",
                  "PasswordAuthentication no", "PermitRootLogin no", "MaxAuthTries 3"]
    if rules & {"LS-WEB-001", "LS-WEB-006", "LS-WEB-007"}:
        parts += ["", "## /etc/fail2ban/jail.local  (web scanners)",
                  "[nginx-botsearch]", "enabled  = true", "maxretry = 20", "findtime = 5m",
                  "bantime  = 1h"]
    if rules & {"LS-WEB-008", "LS-WEB-009"}:
        parts += ["", "## nginx rate limiting",
                  "# http { }   block:",
                  "limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;",
                  "# server { } or location { } block:",
                  "limit_req zone=perip burst=20 nodelay;"]
    if ips:
        parts += ["", "## Firewall (ufw) - addresses with high or critical findings"]
        parts += [f"sudo ufw deny from {ip}" for ip in ips]
        parts += ["", "## nginx deny list - include it in the server { } block"]
        parts += [f"deny {ip};" for ip in ips]
    return "\n".join(parts) + "\n"


# ----------------------------------------------------------------- HTML

_SEV_COLOR = {
    Severity.CRITICAL: "#ff4d6d", Severity.HIGH: "#ff9f43", Severity.MEDIUM: "#feca57",
    Severity.LOW: "#54a0ff", Severity.INFO: "#8395a7",
}


def _e(value: object) -> str:
    return escape("" if value is None else str(value), quote=True)


def _fmt(ts: datetime | None) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S %Z").strip() if ts else "-"


def _badge(sev: Severity) -> str:
    return f'<span class="badge" style="--c:{_SEV_COLOR[sev]}">{_e(sev.value.upper())}</span>'


def _finding_html(f: Finding) -> str:
    details = "".join(
        f"<li><b>{_e(k)}:</b> {_e(', '.join(map(str, v)) if isinstance(v, (list, tuple)) else json.dumps(v) if isinstance(v, dict) else v)}</li>"
        for k, v in f.details.items()
    )
    evidence = "".join(f"<pre>{_e(line)}</pre>" for line in f.evidence)
    return f"""
<article class="finding" style="--c:{_SEV_COLOR[f.severity]}">
  <header>{_badge(f.severity)}<h3>{_e(f.title)}</h3><code class="rule">{_e(f.rule_id)}</code></header>
  <div class="meta">
    <span><b>Source</b> {_e(f.ip or "multiple addresses")}</span>
    <span><b>Count</b> {_e(f.count)}</span>
    <span><b>First</b> {_e(_fmt(f.first_seen))}</span>
    <span><b>Last</b> {_e(_fmt(f.last_seen))}</span>
    {f'<span><b>MITRE ATT&amp;CK</b> {_e(f.mitre)}</span>' if f.mitre else ''}
  </div>
  <p>{_e(f.description)}</p>
  <p class="fix"><b>Recommended action:</b> {_e(f.recommendation)}</p>
  {f'<ul class="details">{details}</ul>' if details else ''}
  {f'<details><summary>Evidence ({len(f.evidence)} sample line(s), secrets redacted)</summary>{evidence}</details>' if evidence else ''}
</article>"""


def render_html(analysis: Analysis, generated: datetime | None = None) -> str:
    generated = generated or datetime.now(timezone.utc)
    sev = analysis.by_severity()
    cards = "".join(
        f'<div class="card" style="--c:{_SEV_COLOR[Severity(k)]}"><div class="n">{v}</div><div>{_e(k)}</div></div>'
        for k, v in sev.items()
    )
    offenders = "".join(
        f"<tr><td><code>{_e(o.ip)}</code></td><td>{_badge(o.worst)}</td><td>{o.score}</td>"
        f"<td>{o.events}</td><td>{_e(', '.join(sorted(o.rules)))}</td></tr>"
        for o in analysis.offenders[:25]
    ) or '<tr><td colspan="5">No offending addresses.</td></tr>'
    inputs = "".join(
        f"<tr><td>{_e(s.source)}</td><td>{s.total_lines}</td><td>{s.parsed}</td>"
        f"<td>{s.ignored}</td><td>{s.malformed}</td></tr>"
        for s in analysis.stats
    )
    findings = "".join(_finding_html(f) for f in analysis.findings) or \
        '<p class="ok">No findings. That is not a guarantee: see the limitations below.</p>'
    worst = analysis.worst()
    verdict = (f"Worst finding: {_badge(worst)}" if worst else "No suspicious activity detected")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LogSentry report</title>
<style>
:root {{ color-scheme: dark; --bg:#0d1117; --panel:#161b22; --line:#30363d; --text:#e6edf3; --muted:#8b949e; --accent:#3fb950; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
main {{ max-width:1100px; margin:0 auto; padding:32px 20px 60px; }}
h1 {{ margin:0; font-size:28px; letter-spacing:.5px; }} h1 span {{ color:var(--accent); }}
h2 {{ margin:40px 0 12px; font-size:19px; border-bottom:1px solid var(--line); padding-bottom:6px; }}
h3 {{ margin:0; font-size:16px; flex:1; }}
.sub {{ color:var(--muted); margin:6px 0 0; }}
.verdict {{ margin-top:16px; }}
.cards {{ display:grid; grid-template-columns:repeat(5,1fr); gap:12px; margin-top:20px; }}
.card {{ background:var(--panel); border:1px solid var(--line); border-top:3px solid var(--c); border-radius:10px; padding:14px; text-transform:capitalize; color:var(--muted); }}
.card .n {{ font-size:28px; font-weight:700; color:var(--text); }}
.stats {{ display:flex; gap:24px; flex-wrap:wrap; color:var(--muted); margin-top:14px; }} .stats b {{ color:var(--text); }}
table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); border-radius:10px; overflow:hidden; font-size:14px; }}
th,td {{ text-align:left; padding:9px 12px; border-bottom:1px solid var(--line); }} th {{ color:var(--muted); font-weight:600; }}
.badge {{ display:inline-block; padding:2px 9px; border-radius:999px; font-size:11px; font-weight:700; letter-spacing:.6px; color:#0d1117; background:var(--c); }}
.finding {{ background:var(--panel); border:1px solid var(--line); border-left:4px solid var(--c); border-radius:10px; padding:16px 18px; margin:14px 0; }}
.finding header {{ display:flex; align-items:center; gap:10px; }}
.rule {{ color:var(--muted); font-size:12px; }}
.meta {{ display:flex; flex-wrap:wrap; gap:6px 18px; color:var(--muted); font-size:13px; margin:10px 0 4px; }} .meta b {{ color:var(--text); font-weight:600; }}
.fix {{ background:#0f2a1a; border:1px solid #1f6f3a; padding:8px 12px; border-radius:8px; }}
.details {{ color:var(--muted); font-size:13px; margin:8px 0; padding-left:18px; word-break:break-word; }}
details summary {{ cursor:pointer; color:var(--muted); font-size:13px; }}
pre {{ background:#0b0f14; border:1px solid var(--line); padding:8px 10px; border-radius:6px; overflow-x:auto; font-size:12px; white-space:pre-wrap; word-break:break-all; }}
code {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }}
.ok {{ color:var(--accent); }}
.note {{ color:var(--muted); font-size:13px; }}
@media (max-width:700px) {{ .cards {{ grid-template-columns:repeat(2,1fr); }} }}
</style>
</head>
<body><main>
<h1>Log<span>Sentry</span> report</h1>
<p class="sub">Generated {_e(generated.strftime('%Y-%m-%d %H:%M UTC'))} &middot; LogSentry {_e(__version__)}</p>
<p class="verdict">{verdict}</p>
<div class="cards">{cards}</div>
<div class="stats"><span><b>{analysis.auth_events}</b> SSH auth events</span><span><b>{analysis.http_requests}</b> HTTP requests</span><span><b>{len(analysis.findings)}</b> findings</span><span><b>{len(analysis.offenders)}</b> offending addresses</span></div>

<h2>Top offending addresses</h2>
<table><thead><tr><th>Address</th><th>Worst</th><th>Risk score</th><th>Log events</th><th>Rules</th></tr></thead><tbody>{offenders}</tbody></table>

<h2>Findings</h2>
{findings}

<h2>Inputs</h2>
<table><thead><tr><th>File</th><th>Lines</th><th>Parsed</th><th>Ignored</th><th>Malformed</th></tr></thead><tbody>{inputs}</tbody></table>

<h2>Limitations</h2>
<p class="note">LogSentry reads logs; it does not test the server. Detections are heuristics: a match means
"look here", not proof of compromise, and an empty report does not prove the server is clean (attacks that
leave no trace in these logs, or logs that were rotated or wiped, are invisible to it). Syslog timestamps carry
no time zone and are shown as UTC. Remediation suggestions are written to <code>remediation.txt</code> and must
be reviewed before use: addresses can be shared by many users behind NAT, VPNs or CDNs.</p>
</main></body></html>
"""


def write_html(analysis: Analysis, path: Path) -> Path:
    path.write_text(render_html(analysis), encoding="utf-8")
    return path


def write_all(analysis: Analysis, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = [write_json(analysis, out_dir / "report.json"),
               write_html(analysis, out_dir / "report.html")]
    rem = out_dir / "remediation.txt"
    rem.write_text(remediation_text(analysis), encoding="utf-8")
    written.append(rem)
    return written
