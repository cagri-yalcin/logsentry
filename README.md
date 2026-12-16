<h1 align="center">🛡️ LogSentry</h1>

<p align="center">
  <b>Find SSH brute force, web scanners and injection attempts in your Linux server logs.</b><br>
  One command, zero dependencies, a report you can hand to a client.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-0-3fb950" alt="Zero dependencies">
  <a href="https://github.com/cagri-yalcin/logsentry/actions/workflows/tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/cagri-yalcin/logsentry/tests.yml?branch=main&label=tests&logo=github" alt="tests"></a>
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
  <img src="https://img.shields.io/badge/blue%20team-log%20analysis-0A66C2" alt="Blue team">
</p>

<p align="center"><img src="docs/assets/report.png" alt="LogSentry HTML report" width="820"></p>

---

## Why

Every server on the internet is attacked within minutes of going online. The traces are already in
`/var/log/auth.log` and the nginx/Apache access log, but nobody reads 200,000 lines by hand.
LogSentry reads them for you and answers three questions:

1. **Is someone attacking me?** Brute force, scanners, injection attempts, floods.
2. **Did anything get through?** A login that succeeded after 200 failures, an attack request that got a `200 OK`, a `.env` file that was downloaded.
3. **What do I do now?** Every finding comes with a concrete fix, and the tool writes ready-to-review fail2ban, sshd, nginx and ufw snippets.

## What it detects

| Rule | Detection | Severity |
|---|---|---|
| `LS-SSH-001` | SSH brute force (failed logins per address) | High |
| `LS-SSH-002` | **Successful login after repeated failures** (possible guessed password) | Critical |
| `LS-SSH-003` | Username enumeration (many non-existent users tried) | Medium |
| `LS-SSH-004` | Distributed attack / password spraying on one account from many addresses | Medium |
| `LS-SSH-005` | Direct `root` login over SSH | Medium |
| `LS-SSH-006` | Password authentication accepted (no SSH key) | Low |
| `LS-WEB-001` | Security scanners by User-Agent (sqlmap, nikto, ffuf, gobuster, nuclei, wpscan, …) | Medium |
| `LS-WEB-002` | SQL injection attempts | High |
| `LS-WEB-003` | Cross-site scripting attempts | Medium |
| `LS-WEB-004` | Path traversal / local file inclusion | High |
| `LS-WEB-005` | Command injection attempts | High |
| `LS-WEB-006` | Probing for sensitive files (`.env`, `.git/`, backups, `wp-config.php`) | Medium |
| `LS-WEB-007` | Content discovery: a burst of 4xx errors from one address | Medium |
| `LS-WEB-008` | Request flood from one address | High |
| `LS-WEB-009` | Login brute force over HTTP (POSTs to login endpoints) | High |

An attack signature that received a **2xx response** is raised one level (High → Critical,
Medium → High) and marked "check by hand": the request may have worked. Every finding is mapped to
a MITRE ATT&CK technique.

## Quick start

```bash
git clone https://github.com/cagri-yalcin/logsentry.git
cd logsentry
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e .

# try it on the included demo logs
logsentry --auth examples/auth.log --access examples/access.log --year 2026

# on a real server (rotated and .gz files are fine)
sudo logsentry --auth /var/log/auth.log* --access /var/log/nginx/access.log* --out report/
```

Output in the `--out` directory:

| File | Contents |
|---|---|
| `report.html` | The visual report: summary, top offending addresses, every finding with evidence and fix |
| `report.json` | The same data, machine-readable, for SIEM import or scripts |
| `remediation.txt` | fail2ban jails, sshd_config lines, nginx rate limits and a deny list, only for what was found |

Terminal summary on the demo logs:

```text
LogSentry 0.1.0
  auth.log: 353 lines, 346 parsed, 6 ignored, 1 malformed
  access.log: 2117 lines, 2116 parsed, 0 ignored, 1 malformed
  findings: 3 critical, 7 high, 7 medium, 1 low
  [CRITICAL] LS-SSH-002  203.0.113.45     Successful SSH login after repeated failures (226)
  [CRITICAL] LS-WEB-002  203.0.113.99     SQL injection attempts (40)
  [CRITICAL] LS-WEB-004  203.0.113.150    Path traversal / local file inclusion (4)
  [HIGH    ] LS-WEB-008  203.0.113.200    Request flood from a single address (520)
  [HIGH    ] LS-SSH-001  203.0.113.45     SSH brute force (226)
  ...
```

A full sample report is in [`docs/sample-report/`](docs/sample-report/).

### Useful options

```text
--ignore CIDR [CIDR ...]   skip your own addresses (office, monitoring, VPN)
--fail-on {low,medium,high,critical}
                           exit with code 2 if a finding reaches this level (cron / CI alerts)
--year YEAR                syslog lines carry no year; set it when analysing old logs
--ssh-bruteforce N         failed logins per address before LS-SSH-001 (default 10)
--web-404-burst N          4xx responses within 5 minutes before LS-WEB-007 (default 50)
--web-flood N              requests within 60 s before LS-WEB-008 (default 300)
```

Daily check from cron that only makes noise when something serious happened:

```bash
0 7 * * * logsentry --auth /var/log/auth.log --access /var/log/nginx/access.log \
          --out /var/reports/logsentry --fail-on high --quiet || mail -s "LogSentry alert" you@example.com < /dev/null
```

Exit codes: `0` finished, nothing at `--fail-on` level · `1` input or usage error · `2` findings at or above `--fail-on`.

## Built to be trusted

A security tool that cries wolf, or that can be fooled by the logs it reads, is worse than none.
These are deliberate design decisions, each covered by tests:

- **Log injection resistant.** The SSH username is attacker-controlled. A name like
  `x from 192.0.2.10 port 22` would make a naive parser blame an innocent address (the classic
  fail2ban injection). LogSentry's patterns are anchored to the end of the line, where sshd writes the
  real source address.
- **The report cannot be turned against the analyst.** User-Agents and URLs in logs can contain
  `<script>` payloads. Every value in the HTML report is escaped, and the page carries a
  Content-Security-Policy that blocks all scripts.
- **No secrets in reports.** Evidence lines are redacted: tokens, passwords, API keys, JWTs, Bearer
  credentials and e-mail addresses are masked before they are written anywhere.
- **No double counting.** sshd logs two lines for one guess at a non-existent user; LogSentry
  counts the attempt once.
- **Low false-positive signatures.** Patterns need attack-shaped context, not keywords: `/blog/union-station`
  or `?sort=select` do not trigger SQL injection rules. A benign-URL test set guards this.
- **Safe remediation.** Private, loopback, link-local and CGNAT addresses are never put on the
  suggested blocklist, so you do not lock out your own load balancer or VPN.
- **Honest output.** Findings say "check this", not "you were hacked", and an empty report says
  plainly that it is not a guarantee.

## Testing

```bash
pip install -e ".[dev]"
pytest
```

93 tests cover parsing edge cases (gzip, ISO and syslog timestamps, IPv6, broken and binary lines),
each detector with positive, negative and threshold-edge cases, redaction, HTML escaping, the CLI exit
codes, and a full end-to-end run on the demo logs that checks every planted attack is found and no
normal traffic is flagged.

The demo logs are produced by [`scripts/generate_demo_logs.py`](scripts/generate_demo_logs.py). All
addresses come from the documentation ranges reserved by RFC 5737 and all names use `example.com`,
so the sample data points at nobody real.

## Project layout

```text
src/logsentry/
  parsers.py          auth.log (syslog + ISO 8601) and access log (Common/Combined) parsers
  detectors/ssh.py    LS-SSH-* rules
  detectors/web.py    LS-WEB-* rules and signatures
  findings.py         finding model, severities, evidence redaction
  analysis.py         runs everything, per-address risk score, blocklist
  report.py           HTML, JSON and remediation output
  cli.py              command-line interface
scripts/              demo log generator
tests/                pytest suite
```

## Limitations

LogSentry reads logs; it does not scan or test the server. Detections are heuristics: a match means
"look here", not proof of compromise. Attacks that leave no trace in these two logs (or logs that were
rotated away or wiped) are invisible to it. Syslog timestamps have no time zone and are treated as UTC.
Review remediation output before applying it: one address can be shared by many people behind NAT,
VPNs or CDNs.

## About

Built by **İbrahim Çağrı Yalçın**, a purple team training graduate focused on web security and log
analysis. LogSentry turns what I practised on the blue team side, watching brute force, SQL injection
scans and directory fuzzing hit a live lab target, into a tool anyone can run on their own server.
Its counterpart on the offensive side is [PhantomScan](https://github.com/cagri-yalcin/phantomscan),
a scope-safe web security assessment tool.

[![LinkedIn](https://img.shields.io/badge/LinkedIn-%C3%87a%C4%9Fr%C4%B1%20Yal%C3%A7%C4%B1n-0A66C2?logo=linkedin&logoColor=white)](https://www.linkedin.com/in/ibrahim-%C3%A7a%C4%9Fr%C4%B1-yal%C3%A7%C4%B1n-5571b5420/)
[![Freelancer](https://img.shields.io/badge/Freelancer-cagriyalcin05-29B2FE?logo=freelancer&logoColor=white)](https://www.freelancer.com/u/cagriyalcin05)
[![GitHub](https://img.shields.io/badge/GitHub-cagri--yalcin-181717?logo=github)](https://github.com/cagri-yalcin)

**AI assistance:** this project was developed with the help of Claude (Anthropic), which wrote much of
the code and tests under my direction. I defined the scope from my blue team experience, ran and
reviewed every part, and checked the detections against the demo attack scenarios.

## License

[MIT](LICENSE)
