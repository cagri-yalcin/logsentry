"""SSH detections over parsed sshd events."""

from __future__ import annotations

from collections import defaultdict

from logsentry.config import Config
from logsentry.findings import Finding, Severity, span
from logsentry.models import AuthEvent, AuthKind

def attempts(evs: list[AuthEvent]) -> list[AuthEvent]:
    """Failed login attempts, counted once each.

    sshd usually writes two lines for one guess at a non-existent user:
    "Invalid user X from IP" and then "Failed password for invalid user X".
    Counting both would double the numbers, so FAILED lines are the unit.
    On key-only servers no FAILED line is written for unknown users; there
    the "Invalid user" notices are the only trace, so they are used instead.
    """
    failed = [e for e in evs if e.kind is AuthKind.FAILED]
    return failed if failed else [e for e in evs if e.kind is AuthKind.INVALID_USER]


def detect_ssh(events: list[AuthEvent], cfg: Config) -> list[Finding]:
    events = sorted((e for e in events if not cfg.ignored(e.ip)), key=lambda e: e.ts)
    by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in events:
        by_ip[e.ip].append(e)

    findings: list[Finding] = []
    for ip, evs in by_ip.items():
        findings += _bruteforce(ip, evs, cfg)
        findings += _success_after_failures(ip, evs, cfg)
        findings += _user_enumeration(ip, evs, cfg)
    findings += _distributed(events, cfg)
    findings += _root_and_password_logins(events)
    return findings


def _bruteforce(ip: str, evs: list[AuthEvent], cfg: Config) -> list[Finding]:
    fails = attempts(evs)
    if len(fails) < cfg.ssh_bruteforce:
        return []
    users = sorted({e.user for e in fails})
    first, last = span(e.ts for e in fails)
    return [Finding(
        rule_id="LS-SSH-001",
        title="SSH brute force",
        severity=Severity.HIGH,
        ip=ip,
        count=len(fails),
        first_seen=first,
        last_seen=last,
        description=(f"{len(fails)} failed SSH logins from this address against "
                     f"{len(users)} account(s)."),
        recommendation=("Block the address (fail2ban sshd jail or firewall), disable password "
                        "authentication (PasswordAuthentication no) and use SSH keys."),
        mitre="T1110 Brute Force",
        evidence=[e.raw for e in fails[:3]],
        details={"targeted_users": users[:20]},
    )]


def _success_after_failures(ip: str, evs: list[AuthEvent], cfg: Config) -> list[Finding]:
    """A login that succeeds after a run of failures from the same IP.

    This is the most important SSH signal: it may mean the password was
    guessed. It can also be an admin who mistyped, so it is reported as
    "verify", not as proof of compromise.
    """
    findings: list[Finding] = []
    counted = {id(e) for e in attempts(evs)}
    fails_before = 0
    for e in evs:
        if id(e) in counted:
            fails_before += 1
        elif e.kind is AuthKind.ACCEPTED and fails_before >= cfg.ssh_success_after:
            findings.append(Finding(
                rule_id="LS-SSH-002",
                title="Successful SSH login after repeated failures",
                severity=Severity.CRITICAL,
                ip=ip,
                count=fails_before,
                first_seen=e.ts,
                last_seen=e.ts,
                description=(f"'{e.user}' logged in via {e.method or 'unknown method'} after "
                             f"{fails_before} failed attempts from the same address. "
                             "The password may have been guessed."),
                recommendation=("Confirm with the account owner. If not legitimate: treat the host as "
                                "compromised, kill the session, rotate credentials and keys, review "
                                "~/.ssh/authorized_keys, cron jobs and new users."),
                mitre="T1110 Brute Force -> T1078 Valid Accounts",
                evidence=[e.raw],
                details={"user": e.user, "method": e.method},
            ))
            fails_before = 0
    return findings


def _user_enumeration(ip: str, evs: list[AuthEvent], cfg: Config) -> list[Finding]:
    invalid = [e for e in evs if e.invalid_user]
    names = sorted({e.user for e in invalid})
    if len(names) < cfg.ssh_enum_users:
        return []
    first, last = span(e.ts for e in invalid)
    return [Finding(
        rule_id="LS-SSH-003",
        title="SSH username enumeration",
        severity=Severity.MEDIUM,
        ip=ip,
        count=len(names),
        first_seen=first,
        last_seen=last,
        description=f"Tried {len(names)} usernames that do not exist on this host.",
        recommendation=("Expected background noise on internet-facing SSH. Restrict SSH with "
                        "AllowUsers/AllowGroups and, if possible, a firewall allow-list or VPN."),
        mitre="T1087 Account Discovery",
        evidence=[e.raw for e in invalid[:3]],
        details={"usernames": names[:30]},
    )]


def _distributed(events: list[AuthEvent], cfg: Config) -> list[Finding]:
    """Same account attacked from many addresses (botnet / password spraying)."""
    by_user: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in events:
        if e.kind is not AuthKind.ACCEPTED:
            by_user[e.user].append(e)
    findings = []
    for user, all_evs in by_user.items():
        evs = attempts(all_evs)
        ips = sorted({e.ip for e in all_evs})
        if len(ips) < cfg.ssh_distributed_ips:
            continue
        first, last = span(e.ts for e in evs)
        findings.append(Finding(
            rule_id="LS-SSH-004",
            title=f"Distributed attack on account '{user}'",
            severity=Severity.MEDIUM,
            ip=None,
            count=len(ips),
            first_seen=first,
            last_seen=last,
            description=(f"{len(evs)} failed logins for '{user}' from {len(ips)} different "
                         "addresses. Per-IP blocking alone will not stop this."),
            recommendation=("Disable password authentication for SSH, or protect the account with "
                            "MFA. If the account is unused, remove or lock it."),
            mitre="T1110.003 Password Spraying",
            evidence=[e.raw for e in evs[:3]],
            details={"source_ips": ips[:50]},
        ))
    return findings


def _root_and_password_logins(events: list[AuthEvent]) -> list[Finding]:
    accepted = [e for e in events if e.kind is AuthKind.ACCEPTED]
    findings = []
    root = [e for e in accepted if e.user == "root"]
    if root:
        first, last = span(e.ts for e in root)
        findings.append(Finding(
            rule_id="LS-SSH-005",
            title="Direct root login over SSH",
            severity=Severity.MEDIUM,
            ip=None,
            count=len(root),
            first_seen=first,
            last_seen=last,
            description=f"root logged in directly {len(root)} time(s) from "
                        f"{len({e.ip for e in root})} address(es).",
            recommendation="Set PermitRootLogin no (or prohibit-password) and use sudo from a named account.",
            mitre="T1078.003 Local Accounts",
            evidence=[e.raw for e in root[:3]],
            details={"source_ips": sorted({e.ip for e in root})[:20]},
        ))
    pw = [e for e in accepted if e.method == "password"]
    if pw:
        first, last = span(e.ts for e in pw)
        findings.append(Finding(
            rule_id="LS-SSH-006",
            title="Password authentication is accepted",
            severity=Severity.LOW,
            ip=None,
            count=len(pw),
            first_seen=first,
            last_seen=last,
            description=f"{len(pw)} successful login(s) used a password instead of a key.",
            recommendation="Move users to SSH keys, then set PasswordAuthentication no.",
            mitre="T1110 Brute Force (exposure)",
            evidence=[e.raw for e in pw[:3]],
            details={"users": sorted({e.user for e in pw})[:20]},
        ))
    return findings
