"""Builders for synthetic log lines used across the tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from logsentry.models import AuthEvent, AuthKind, HttpRequest

T0 = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36"


def write(tmp_path: Path, name: str, lines: list[str]) -> Path:
    p = tmp_path / name
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def sshd(msg: str, ts: str = "Dec 15 10:00:00", host: str = "web01") -> str:
    return f"{ts} {host} sshd[1234]: {msg}"


def access(ip="203.0.113.5", target="/", status=200, method="GET", ua=BROWSER,
           ts="15/Dec/2026:10:00:00 +0000", size=512) -> str:
    return f'{ip} - - [{ts}] "{method} {target} HTTP/1.1" {status} {size} "-" "{ua}"'


def auth_event(kind: AuthKind, ip="203.0.113.5", user="root", seconds=0, method="password",
               invalid=False) -> AuthEvent:
    return AuthEvent(ts=T0 + timedelta(seconds=seconds), host="web01", kind=kind, user=user, ip=ip,
                     method=method, source="auth.log", line_no=1, raw=f"{kind.value} {user} {ip}",
                     invalid_user=invalid)


def failed(ip="203.0.113.5", user="root", seconds=0, invalid=False) -> AuthEvent:
    return auth_event(AuthKind.FAILED, ip, user, seconds, invalid=invalid)


def invalid_notice(ip="203.0.113.5", user="admin", seconds=0) -> AuthEvent:
    return auth_event(AuthKind.INVALID_USER, ip, user, seconds, method="", invalid=True)


def accepted(ip="203.0.113.5", user="root", seconds=0, method="password") -> AuthEvent:
    return auth_event(AuthKind.ACCEPTED, ip, user, seconds, method=method)


def req(ip="203.0.113.5", target="/", status=200, method="GET", ua=BROWSER, seconds=0.0) -> HttpRequest:
    return HttpRequest(ts=T0 + timedelta(seconds=seconds), ip=ip, method=method, target=target,
                       protocol="HTTP/1.1", status=status, size=100, referrer="", user_agent=ua,
                       source="access.log", line_no=1, raw=f'{ip} "{method} {target}" {status} "{ua}"')
