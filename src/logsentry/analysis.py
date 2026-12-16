"""Run parsers and detectors and build the per-IP picture."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from logsentry.config import Config
from logsentry.detectors import detect_ssh, detect_web
from logsentry.findings import Finding, Severity
from logsentry.models import AuthEvent, HttpRequest, ParseStats
from logsentry.parsers import parse_access, parse_auth


@dataclass
class Offender:
    ip: str
    score: int = 0
    worst: Severity = Severity.INFO
    rules: set[str] = field(default_factory=set)
    events: int = 0

    def to_dict(self) -> dict:
        return {"ip": self.ip, "score": self.score, "worst": self.worst.value,
                "rules": sorted(self.rules), "events": self.events}


@dataclass
class Analysis:
    findings: list[Finding]
    offenders: list[Offender]
    stats: list[ParseStats]
    auth_events: int
    http_requests: int

    def by_severity(self) -> dict[str, int]:
        out = {s.value: 0 for s in reversed(Severity)}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    def worst(self) -> Severity | None:
        return max((f.severity for f in self.findings), key=lambda s: s.rank, default=None)


def analyse(auth_files: list[str | Path], access_files: list[str | Path],
            cfg: Config | None = None, year: int | None = None) -> Analysis:
    cfg = cfg or Config()
    stats: list[ParseStats] = []
    auth: list[AuthEvent] = []
    http: list[HttpRequest] = []
    for path in auth_files:
        events, st = parse_auth(path, year=year)
        auth += events
        stats.append(st)
    for path in access_files:
        reqs, st = parse_access(path)
        http += reqs
        stats.append(st)

    findings = detect_ssh(auth, cfg) + detect_web(http, cfg)
    findings.sort(key=lambda f: f.sort_key)
    return Analysis(findings=findings, offenders=_offenders(findings, auth, http, cfg),
                    stats=stats, auth_events=len(auth), http_requests=len(http))


def _offenders(findings: list[Finding], auth: list[AuthEvent], http: list[HttpRequest],
               cfg: Config) -> list[Offender]:
    table: dict[str, Offender] = {}
    for f in findings:
        if not f.ip:
            continue
        o = table.setdefault(f.ip, Offender(ip=f.ip))
        o.score += f.severity.weight
        o.rules.add(f.rule_id)
        if f.severity.rank > o.worst.rank:
            o.worst = f.severity
    counts: dict[str, int] = defaultdict(int)
    for e in auth:
        counts[e.ip] += 1
    for r in http:
        counts[r.ip] += 1
    for ip, o in table.items():
        o.events = counts.get(ip, 0)
    return sorted(table.values(), key=lambda o: (-o.score, -o.events, o.ip))


def blocklist(analysis: Analysis, min_severity: Severity = Severity.HIGH) -> list[str]:
    """Public addresses whose worst finding is at least min_severity.

    Private, loopback and link-local addresses are never suggested: blocking
    them usually locks out your own load balancer, VPN or admins.
    """
    out = []
    for o in analysis.offenders:
        if o.worst.rank < min_severity.rank:
            continue
        if is_internal(o.ip):
            continue
        out.append(o.ip)
    return out


_INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",   # RFC 1918
    "100.64.0.0/10",                                    # carrier-grade NAT / Tailscale
    "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10",
)]


def is_internal(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr.version == n.version and addr in n for n in _INTERNAL)
