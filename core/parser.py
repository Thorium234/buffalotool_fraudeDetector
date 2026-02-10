from __future__ import annotations

from datetime import datetime
from typing import Optional

from core.exceptions import LogParseError
from core.models import ParsedLog


class LogParser:
    """Parse auth log lines in key=value format."""

    @staticmethod
    def parse(line: str) -> Optional[ParsedLog]:
        raw = line.rstrip("\n")
        if not raw.strip():
            return None
        parts = raw.split()
        if not parts:
            return None
        event = parts[0]
        kv = {}
        for token in parts[1:]:
            if "=" not in token:
                continue
            key, value = token.split("=", 1)
            kv[key.strip()] = value.strip()
        ip = kv.get("ip")
        if not ip:
            raise LogParseError(f"Missing ip in log line: {raw}")
        ts = kv.get("ts") or kv.get("timestamp")
        timestamp = LogParser._parse_timestamp(ts) if ts else None
        return ParsedLog(
            event=event,
            ip=ip,
            user=kv.get("user"),
            timestamp=timestamp,
            raw=raw,
        )

    @staticmethod
    def _parse_timestamp(value: str) -> datetime:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise LogParseError(f"Invalid timestamp: {value}") from exc
