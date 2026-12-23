"""Parsers for sshd lines in auth.log/secure and for web access logs.

Both parsers are line-oriented generators that never raise on bad input:
a line that does not fit is counted in ParseStats and skipped.
"""

from __future__ import annotations

import gzip
import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from logsentry.models import AuthEvent, AuthKind, HttpRequest, ParseStats

# ---------------------------------------------------------------- file access


def open_lines(path: str | Path) -> Iterator[str]:
    """Yield lines from a plain or .gz log file, replacing undecodable bytes.

    Only a line feed ends a line. Python's default also accepts a lone carriage
    return, and a user name holding one could then forge a line of its own.
    """
    path = Path(path)
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace", newline="\n") as fh:
        for line in fh:
            yield line.rstrip("\r\n")


def valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------- auth.log

# Classic syslog prefix: "Dec 16 10:15:01 web01 sshd[1234]: message"
_SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s(?P<prog>[\w./-]+)(?:\[\d+\])?:\s(?P<msg>.*)$"
)
# RFC 3339 prefix used by newer rsyslog/journald exports:
# "2026-12-16T10:15:01.123456+03:00 web01 sshd[1234]: message"
_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s"
    r"(?P<host>\S+)\s(?P<prog>[\w./-]+)(?:\[\d+\])?:\s(?P<msg>.*)$"
)

_IP = r"(?P<ip>[0-9A-Fa-f:.]+)"
# The username is attacker-controlled. A name such as
# "x from 198.51.100.1 port 22" would make a lazy pattern pick up a fake
# source IP (the classic fail2ban log-injection trick), so every pattern is
# anchored to the END of the line, where sshd writes the real address.
_TAIL = r"(?: ssh2(?:: .*)?)?(?: \[preauth\])?\s*$"
_SSH_PATTERNS: list[tuple[AuthKind, re.Pattern[str]]] = [
    (AuthKind.ACCEPTED, re.compile(
        rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from {_IP} port \d+{_TAIL}")),
    (AuthKind.FAILED, re.compile(
        rf"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*) from {_IP} port \d+{_TAIL}")),
    (AuthKind.INVALID_USER, re.compile(
        rf"^Invalid user (?P<user>.*) from {_IP}(?: port \d+)?{_TAIL}")),
]

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def _parse_syslog_ts(mon: str, day: str, time_: str, year: int) -> datetime:
    hh, mm, ss = (int(x) for x in time_.split(":"))
    # Syslog lines carry no year or zone: the caller supplies the year, and
    # the time is treated as UTC (the report says so).
    return datetime(year, _MONTHS[mon], int(day), hh, mm, ss, tzinfo=timezone.utc)


def _parse_iso_ts(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    elif re.search(r"[+-]\d{4}$", value):          # +0300 -> +03:00 (Python 3.10)
        value = value[:-2] + ":" + value[-2:]
    if "." in value:                                 # 3.10 wants exactly 6 fraction digits
        head, frac_tz = value.split(".", 1)
        m = re.match(r"(\d+)(.*)$", frac_tz)
        if m:
            value = f"{head}.{m[1][:6].ljust(6, '0')}{m[2]}"
    ts = datetime.fromisoformat(value)
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def parse_auth(path: str | Path, year: int | None = None) -> tuple[list[AuthEvent], ParseStats]:
    """Extract sshd authentication events from an auth.log / secure file."""
    year = year or datetime.now(timezone.utc).year
    source = Path(path).name
    stats = ParseStats(source=source)
    events: list[AuthEvent] = []

    for line_no, line in enumerate(open_lines(path), start=1):
        stats.total_lines += 1
        m = _SYSLOG.match(line)
        if m:
            try:
                ts = _parse_syslog_ts(m["mon"], m["day"], m["time"], year)
            except (KeyError, ValueError):
                stats.malformed += 1
                continue
        else:
            m = _ISO.match(line)
            if not m:
                stats.malformed += 1
                continue
            try:
                ts = _parse_iso_ts(m["ts"])
            except ValueError:
                stats.malformed += 1
                continue

        if not m["prog"].startswith("sshd"):
            stats.ignored += 1
            continue

        event = _match_ssh(m["msg"])
        if event is None:
            stats.ignored += 1
            continue
        kind, user, ip, method, invalid = event
        events.append(AuthEvent(ts=ts, host=m["host"], kind=kind, user=user, ip=ip,
                                method=method, source=source, line_no=line_no, raw=line,
                                invalid_user=invalid))
        stats.parsed += 1
    return events, stats


def _match_ssh(msg: str) -> tuple[AuthKind, str, str, str, bool] | None:
    for kind, pattern in _SSH_PATTERNS:
        m = pattern.match(msg)
        if not m or not valid_ip(m["ip"]):
            continue
        groups = m.groupdict()
        invalid = kind is AuthKind.INVALID_USER or bool(groups.get("invalid"))
        return kind, groups["user"] or "", m["ip"], groups.get("method") or "", invalid
    return None


# ---------------------------------------------------------------- access log

# Common/Combined Log Format, as written by nginx and Apache by default.
_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)
_REQUEST = re.compile(r"^(?P<method>[A-Z]{3,10}) (?P<target>\S+)(?: (?P<proto>HTTP/[\d.]+))?$")


def parse_access(path: str | Path) -> tuple[list[HttpRequest], ParseStats]:
    """Parse an nginx/Apache access log in Common or Combined format."""
    source = Path(path).name
    stats = ParseStats(source=source)
    requests: list[HttpRequest] = []

    for line_no, line in enumerate(open_lines(path), start=1):
        stats.total_lines += 1
        if not line.strip():
            stats.ignored += 1
            continue
        m = _ACCESS.match(line)
        if not m or not valid_ip(m["ip"]):
            stats.malformed += 1
            continue
        try:
            ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            stats.malformed += 1
            continue

        req = _REQUEST.match(m["request"])
        if req:
            method, target, proto = req["method"], req["target"], req["proto"] or ""
        else:
            # Garbage requests (TLS handshakes on port 80, raw probes) are
            # still worth keeping: they show who is poking at the server.
            method, target, proto = "-", m["request"], ""

        requests.append(HttpRequest(
            ts=ts, ip=m["ip"], method=method, target=target, protocol=proto,
            status=int(m["status"]), size=0 if m["size"] == "-" else int(m["size"]),
            referrer=m["ref"] or "", user_agent=m["ua"] or "",
            source=source, line_no=line_no, raw=line,
        ))
        stats.parsed += 1
    return requests, stats
