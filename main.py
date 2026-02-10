from __future__ import annotations

import json
import logging
from pathlib import Path

from core.alerts import raise_alert
from core.config import RuleLoader
from core.detector import Detector
from core.exceptions import LogParseError
from core.log_loader import LogLoader
from core.parser import LogParser

def banner():
    print("""
    ===============================
        BUFFALO TOOL 🦬
    Blue Team | Fraud | Defense
    ===============================
    """)

def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    banner()

    base_dir = Path(__file__).resolve().parent
    loader = LogLoader(base_dir)
    rules = RuleLoader(base_dir).load("configs/rules.json")

    detector = Detector(rules)
    parsed_logs = []
    for line in loader.load("logs/sample_auth.log"):
        try:
            parsed = LogParser.parse(line)
        except LogParseError as exc:
            logging.getLogger("buffalo.parser").warning("%s", exc)
            continue
        if parsed:
            parsed_logs.append(parsed)

    alerts = detector.detect(parsed_logs)
    json_alerts = [alert.to_dict() for alert in alerts]
    for payload in json_alerts:
        raise_alert(payload)
    print(json.dumps(json_alerts, indent=2))

if __name__ == "__main__":
    main()
