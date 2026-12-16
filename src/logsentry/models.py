"""Parsed log records. Parsers produce these; detectors consume them."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class AuthKind(str, Enum):
    FAILED = "failed"              # "Failed password for [invalid user] X" - one real attempt
    INVALID_USER = "invalid_user"  # "Invalid user X" - notice that usually precedes a FAILED line
    ACCEPTED = "accepted"          # successful login


@dataclass(frozen=True)
class AuthEvent:
    ts: datetime
    host: str
    kind: AuthKind
    user: str
    ip: str
    method: str          # password / publickey / keyboard-interactive / "" if unknown
    source: str          # file name
    line_no: int
    raw: str
    invalid_user: bool = False   # the username does not exist on the host


@dataclass(frozen=True)
class HttpRequest:
    ts: datetime
    ip: str
    method: str
    target: str          # raw request target as logged (path + query)
    protocol: str
    status: int
    size: int
    referrer: str
    user_agent: str
    source: str
    line_no: int
    raw: str

    @property
    def is_error(self) -> bool:
        return self.status >= 400


@dataclass
class ParseStats:
    """Counts kept per file so the report can say how much was actually read."""

    source: str
    total_lines: int = 0
    parsed: int = 0
    ignored: int = 0      # well-formed but irrelevant (e.g. cron lines in auth.log)
    malformed: int = 0    # could not be parsed at all
