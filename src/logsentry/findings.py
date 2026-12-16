"""Finding model, severity ordering and evidence redaction."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

MAX_EVIDENCE = 3
MAX_EVIDENCE_CHARS = 240


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @property
    def weight(self) -> int:
        """Points used for the per-IP risk score."""
        return _WEIGHT[self]


_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
_WEIGHT = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 3, Severity.HIGH: 7, Severity.CRITICAL: 15}

# Query parameters whose values must never end up in a report.
_SECRET_PARAM = re.compile(
    r"(?i)\b(pass(?:word|wd)?|pwd|token|access_token|api[_-]?key|key|secret|session(?:id)?|auth|sig(?:nature)?|code)=([^&\s\"]+)"
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def redact(text: str) -> str:
    """Mask secrets and e-mail addresses, strip control chars, cap length."""
    text = "".join(ch if ch.isprintable() else "�" for ch in text)
    text = _JWT.sub("[JWT]", text)
    text = _BEARER.sub(lambda m: f"{m.group(1)} [REDACTED]", text)
    text = _SECRET_PARAM.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    text = _EMAIL.sub("[EMAIL]", text)
    if len(text) > MAX_EVIDENCE_CHARS:
        text = text[: MAX_EVIDENCE_CHARS - 1] + "…"
    return text


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    ip: str | None
    count: int
    first_seen: datetime | None
    last_seen: datetime | None
    description: str
    recommendation: str
    mitre: str = ""
    evidence: list[str] = field(default_factory=list)
    details: dict[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.evidence = [redact(e) for e in self.evidence[:MAX_EVIDENCE]]

    @property
    def sort_key(self) -> tuple:
        return (-self.severity.rank, -self.count, self.rule_id, self.ip or "")

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "ip": self.ip,
            "count": self.count,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "description": self.description,
            "recommendation": self.recommendation,
            "mitre": self.mitre,
            "evidence": self.evidence,
            "details": self.details,
        }


def span(timestamps) -> tuple[datetime | None, datetime | None]:
    ts = sorted(timestamps)
    return (ts[0], ts[-1]) if ts else (None, None)
