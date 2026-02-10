from __future__ import annotations

from collections import Counter, deque
from datetime import datetime, timedelta
from typing import Iterable

from core.models import Alert, ParsedLog, Rule


class RuleEngine:
    """Evaluate parsed logs against rules with optional time windows."""

    def __init__(self, rules: Iterable[Rule]):
        self.rules = list(rules)

    def evaluate(self, logs: Iterable[ParsedLog]) -> list[Alert]:
        alerts: list[Alert] = []
        for rule in self.rules:
            if rule.window_seconds:
                alerts.extend(self._evaluate_window(rule, logs))
            else:
                alerts.extend(self._evaluate_simple(rule, logs))
        return alerts

    @staticmethod
    def _evaluate_simple(rule: Rule, logs: Iterable[ParsedLog]) -> list[Alert]:
        counter: Counter[str] = Counter()
        for entry in logs:
            if entry.event == rule.indicator:
                counter[entry.ip] += 1
        alerts: list[Alert] = []
        for ip, count in counter.items():
            if count >= rule.threshold:
                alerts.append(
                    Alert(
                        rule_name=rule.name,
                        ip=ip,
                        count=count,
                        first_seen=None,
                        last_seen=None,
                        severity=rule.severity,
                        event=rule.indicator,
                    )
                )
        return alerts

    @staticmethod
    def _evaluate_window(rule: Rule, logs: Iterable[ParsedLog]) -> list[Alert]:
        window = timedelta(seconds=rule.window_seconds or 0)
        buckets: dict[str, deque[datetime]] = {}
        alerts: list[Alert] = []
        for entry in logs:
            if entry.event != rule.indicator or entry.timestamp is None:
                continue
            bucket = buckets.setdefault(entry.ip, deque())
            bucket.append(entry.timestamp)
            cutoff = entry.timestamp - window
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= rule.threshold:
                alerts.append(
                    Alert(
                        rule_name=rule.name,
                        ip=entry.ip,
                        count=len(bucket),
                        first_seen=bucket[0],
                        last_seen=bucket[-1],
                        severity=rule.severity,
                        event=rule.indicator,
                    )
                )
                bucket.clear()
        return alerts
