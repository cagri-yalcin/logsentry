"""Web detections over parsed access-log requests.

Signatures look at the decoded request target. They are deliberately
specific: a false positive in a security report costs the reader's trust,
so each pattern needs an attack-shaped context, not just a keyword.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import unquote_plus

from logsentry.config import Config
from logsentry.findings import Finding, Severity, span
from logsentry.models import HttpRequest


def decode(target: str) -> str:
    """URL-decode up to three times to see through double encoding."""
    prev = target
    for _ in range(3):
        cur = unquote_plus(prev)
        if cur == prev:
            break
        prev = cur
    return prev


# ------------------------------------------------------------- signatures


@dataclass(frozen=True)
class Signature:
    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    mitre: str
    recommendation: str
    label: str = ""      # short noun phrase used inside sentences


SIGNATURES: tuple[Signature, ...] = (
    Signature(
        "LS-WEB-002", "SQL injection attempts", Severity.HIGH,
        re.compile(
            r"(?i)(\bunion\b[\s/*+]+(all[\s/*+]+)?select\b"
            r"|'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+"
            r"|\b(or|and)\s+\d+\s*=\s*\d+\s*(--|#|/\*)"
            r"|\b(sleep|benchmark|pg_sleep)\s*\(\s*\d+"
            r"|\bwaitfor\s+delay\b"
            r"|\binformation_schema\b"
            r"|\b(extractvalue|updatexml)\s*\("
            r"|'\s*;\s*(drop|insert|update|delete|select)\b"
            r"|(%27|')\s*--\s*$)"
        ),
        "T1190 Exploit Public-Facing Application",
        "Use parameterised queries everywhere; put a WAF rule in front of the affected endpoints "
        "and check the database logs for the same time window.",
        label="SQL injection",
    ),
    Signature(
        "LS-WEB-003", "Cross-site scripting (XSS) attempts", Severity.MEDIUM,
        re.compile(
            r"(?i)(<\s*script\b|<\s*svg[^>]*\bon\w+\s*=|<\s*img[^>]*\bon\w+\s*=|\bjavascript\s*:"
            r"|\bon(error|load|mouseover|focus)\s*=\s*[\"']?[\w(]|\balert\s*\(|\bdocument\.cookie\b)"
        ),
        "T1189 Drive-by Compromise",
        "Encode output by context and send a Content-Security-Policy header. Check whether any of "
        "these payloads are stored and shown to other users.",
        label="XSS",
    ),
    Signature(
        "LS-WEB-004", "Path traversal / local file inclusion", Severity.HIGH,
        re.compile(
            r"(?i)(\.\./|\.\.\\|/etc/(passwd|shadow|hosts)\b|\bboot\.ini\b|\bwin\.ini\b"
            r"|\b(php|file|expect|zip|data)://|/proc/self/environ)"
        ),
        "T1083 File and Directory Discovery",
        "Never build file paths from user input; resolve the path and check it stays inside the "
        "allowed directory. Verify that no 2xx response returned file contents.",
        label="path traversal / LFI",
    ),
    Signature(
        "LS-WEB-005", "Command injection attempts", Severity.HIGH,
        re.compile(
            r"(?i)([;|`]\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh)\b"
            r"|\$\(\s*(id|whoami|curl|wget|cat)\b|/bin/(ba)?sh\b|\bcmd\.exe\b"
            r"|\bpowershell(\.exe)?\b.*-(enc|command)\b)"
        ),
        "T1059 Command and Scripting Interpreter",
        "Never pass request data to a shell. Use argument lists (no shell=True) and allow-lists.",
        label="command injection",
    ),
    Signature(
        "LS-WEB-006", "Probing for sensitive files", Severity.MEDIUM,
        re.compile(
            r"(?i)(/\.env(\.\w+)?(\?|$)|/\.git/(config|HEAD)|/\.svn/|/\.aws/|/\.ssh/|\bid_rsa\b"
            r"|/wp-config\.php(\.bak|~|\.old)?|/phpinfo\.php|/server-status\b|/\.DS_Store"
            r"|\.(bak|old|orig|swp|sql|sql\.gz|tar\.gz|zip)(\?|$)|/backup(s)?/|/config\.(json|yml|yaml)(\?|$))"
        ),
        "T1083 File and Directory Discovery",
        "Make sure none of these paths exist in the web root. Any 2xx response here is worth "
        "checking by hand: it may mean secrets were downloaded.",
        label="sensitive-file probing",
    ),
)

SCANNER_UA = re.compile(
    r"(?i)\b(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb|ffuf|fuzz faster u fool|"
    r"feroxbuster|wfuzz|wpscan|nuclei|acunetix|nessus|openvas|whatweb|hydra|jaeles|zmeu|httpx)\b"
)
_TOOL_ALIASES = {"fuzz faster u fool": "ffuf"}

LOGIN_PATH = re.compile(
    r"(?i)(/wp-login\.php|/xmlrpc\.php|/login\b|/signin\b|/sign-in\b|/user/login|/admin/login"
    r"|/rest/user/login|/api/(auth|login|session)\b|/auth/login)"
)


def detect_web(requests: list[HttpRequest], cfg: Config) -> list[Finding]:
    reqs = sorted((r for r in requests if not cfg.ignored(r.ip)), key=lambda r: r.ts)
    findings: list[Finding] = []
    findings += _signatures(reqs)
    findings += _scanners(reqs)
    findings += _bursts(reqs, cfg)
    findings += _login_bruteforce(reqs, cfg)
    return findings


def _signatures(reqs: list[HttpRequest]) -> list[Finding]:
    hits: dict[tuple[str, str], list[HttpRequest]] = defaultdict(list)
    by_id = {s.rule_id: s for s in SIGNATURES}
    for r in reqs:
        decoded = decode(r.target)
        for sig in SIGNATURES:
            if sig.pattern.search(decoded):
                hits[(sig.rule_id, r.ip)].append(r)

    findings = []
    for (rule_id, ip), rs in hits.items():
        sig = by_id[rule_id]
        ok = [r for r in rs if 200 <= r.status < 300]
        severity = sig.severity
        note = ""
        if ok:
            # A 2xx answer does not prove the attack worked (many apps return
            # 200 for everything), but it is where a human should look first.
            severity = Severity.CRITICAL if sig.severity is Severity.HIGH else Severity.HIGH
            note = (f" {len(ok)} of these got a 2xx response: check those by hand, "
                    "the attack may have worked.")
        first, last = span(r.ts for r in rs)
        evidence = [r.raw for r in (ok + [r for r in rs if r not in ok])[:3]]
        findings.append(Finding(
            rule_id=rule_id,
            title=sig.title,
            severity=severity,
            ip=ip,
            count=len(rs),
            first_seen=first,
            last_seen=last,
            description=f"{len(rs)} request(s) matched {sig.label} patterns.{note}",
            recommendation=sig.recommendation,
            mitre=sig.mitre,
            evidence=evidence,
            details={"status_codes": _status_counts(rs), "successful_2xx": len(ok)},
        ))
    return findings


def _scanners(reqs: list[HttpRequest]) -> list[Finding]:
    hits: dict[tuple[str, str], list[HttpRequest]] = defaultdict(list)
    for r in reqs:
        m = SCANNER_UA.search(r.user_agent)
        if m:
            tool = m.group(1).lower()
            hits[(_TOOL_ALIASES.get(tool, tool), r.ip)].append(r)
    findings = []
    for (tool, ip), rs in hits.items():
        first, last = span(r.ts for r in rs)
        findings.append(Finding(
            rule_id="LS-WEB-001",
            title=f"Security scanner detected ({tool})",
            severity=Severity.MEDIUM,
            ip=ip,
            count=len(rs),
            first_seen=first,
            last_seen=last,
            description=(f"{len(rs)} request(s) with a {tool} User-Agent. Unless this was your own "
                         "authorised test, someone is mapping the site for weaknesses."),
            recommendation=("Confirm it was not an authorised scan. Block the address, and review "
                            "what the scanner was able to reach (2xx responses)."),
            mitre="T1595 Active Scanning",
            evidence=[r.raw for r in rs[:3]],
            details={"tool": tool, "status_codes": _status_counts(rs)},
        ))
    return findings


def _bursts(reqs: list[HttpRequest], cfg: Config) -> list[Finding]:
    by_ip: dict[str, list[HttpRequest]] = defaultdict(list)
    for r in reqs:
        by_ip[r.ip].append(r)

    findings = []
    for ip, rs in by_ip.items():
        errors = [r for r in rs if r.status in (400, 401, 403, 404, 405)]
        peak, window = _peak(errors, cfg.web_404_window_s)
        if peak >= cfg.web_404_burst:
            findings.append(Finding(
                rule_id="LS-WEB-007",
                title="Content discovery (burst of 4xx errors)",
                severity=Severity.MEDIUM,
                ip=ip,
                count=peak,
                first_seen=window[0].ts,
                last_seen=window[-1].ts,
                description=(f"{peak} error responses within {cfg.web_404_window_s}s: typical of "
                             "directory brute forcing (ffuf, gobuster, dirb)."),
                recommendation=("Rate-limit or block the address (fail2ban nginx-botsearch). Check "
                                "which paths returned 2xx during the same period."),
                mitre="T1595.003 Wordlist Scanning",
                evidence=[r.raw for r in window[:3]],
                details={"distinct_paths": len({r.target for r in errors})},
            ))

        peak, window = _peak(rs, cfg.web_flood_window_s)
        if peak >= cfg.web_flood:
            findings.append(Finding(
                rule_id="LS-WEB-008",
                title="Request flood from a single address",
                severity=Severity.HIGH,
                ip=ip,
                count=peak,
                first_seen=window[0].ts,
                last_seen=window[-1].ts,
                description=f"{peak} requests within {cfg.web_flood_window_s}s from one address.",
                recommendation=("Add per-IP rate limiting (nginx limit_req) and, if it continues, "
                                "block at the firewall or CDN."),
                mitre="T1498 Network Denial of Service / T1499 Endpoint DoS",
                evidence=[r.raw for r in window[:3]],
            ))
    return findings


def _login_bruteforce(reqs: list[HttpRequest], cfg: Config) -> list[Finding]:
    by_ip: dict[str, list[HttpRequest]] = defaultdict(list)
    for r in reqs:
        if r.method == "POST" and LOGIN_PATH.search(r.target.split("?", 1)[0]):
            by_ip[r.ip].append(r)
    findings = []
    for ip, rs in by_ip.items():
        if len(rs) < cfg.web_login_bruteforce:
            continue
        first, last = span(r.ts for r in rs)
        findings.append(Finding(
            rule_id="LS-WEB-009",
            title="Login brute force over HTTP",
            severity=Severity.HIGH,
            ip=ip,
            count=len(rs),
            first_seen=first,
            last_seen=last,
            description=(f"{len(rs)} POST requests to login endpoints. Status codes alone cannot "
                         "prove a successful login: check the application log for this address."),
            recommendation=("Add rate limiting and account lockout or CAPTCHA on the login form, "
                            "enable MFA, and block the address."),
            mitre="T1110 Brute Force",
            evidence=[r.raw for r in rs[:3]],
            details={"endpoints": sorted({r.target.split('?', 1)[0] for r in rs})[:10],
                     "status_codes": _status_counts(rs)},
        ))
    return findings


def _peak(rs: list[HttpRequest], window_s: int) -> tuple[int, list[HttpRequest]]:
    """Largest number of requests inside any sliding window of window_s seconds."""
    limit = timedelta(seconds=window_s)
    start = best_start = best_end = 0
    best_len = 0
    for end, r in enumerate(rs):
        while r.ts - rs[start].ts > limit:
            start += 1
        if end - start + 1 > best_len:
            best_len, best_start, best_end = end - start + 1, start, end
    return best_len, rs[best_start:best_end + 1] if best_len else []


def _status_counts(rs: list[HttpRequest]) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for r in rs:
        out[str(r.status)] += 1
    return dict(sorted(out.items()))
