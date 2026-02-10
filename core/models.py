from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class Rule:
    name: str
    indicator: str
    threshold: int
    window_seconds: int | None = None
    severity: str = "medium"


@dataclass(frozen=True)
class ParsedLog:
    event: str
    ip: str
    user: str | None
    timestamp: datetime | None
    raw: str


@dataclass(frozen=True)
class Alert:
    rule_name: str
    ip: str
    count: int
    first_seen: datetime | None
    last_seen: datetime | None
    severity: str
    event: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule_name,
            "ip": self.ip,
            "count": self.count,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "severity": self.severity,
            "event": self.event,
        }
