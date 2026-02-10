from __future__ import annotations

import logging
from typing import Iterable

from core.models import Alert, ParsedLog, Rule
from core.rule_engine import RuleEngine

logger = logging.getLogger("buffalo.detector")


class Detector:
    """Coordinate log evaluation against configured rules."""

    def __init__(self, rules: Iterable[Rule]):
        self.engine = RuleEngine(rules)

    def detect(self, logs: Iterable[ParsedLog]) -> list[Alert]:
        logger.debug("Evaluating logs against rules")
        return self.engine.evaluate(logs)
