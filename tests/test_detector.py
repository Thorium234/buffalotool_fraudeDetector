import unittest
from datetime import datetime

from core.detector import Detector
from core.models import ParsedLog, Rule


class DetectorTests(unittest.TestCase):
    def test_empty_logs(self):
        rules = [Rule(name="bf", indicator="FAILED_LOGIN", threshold=2)]
        detector = Detector(rules)
        alerts = detector.detect([])
        self.assertEqual(alerts, [])

    def test_malformed_line_ignored_by_parser(self):
        rules = [Rule(name="bf", indicator="FAILED_LOGIN", threshold=1)]
        detector = Detector(rules)
        logs = [
            ParsedLog(
                event="FAILED_LOGIN",
                ip="10.0.0.1",
                user=None,
                timestamp=None,
                raw="FAILED_LOGIN ip=10.0.0.1",
            )
        ]
        alerts = detector.detect(logs)
        self.assertEqual(len(alerts), 1)

    def test_threshold_boundary(self):
        rules = [Rule(name="bf", indicator="FAILED_LOGIN", threshold=2)]
        detector = Detector(rules)
        logs = [
            ParsedLog("FAILED_LOGIN", "1.2.3.4", None, None, "a"),
            ParsedLog("FAILED_LOGIN", "1.2.3.4", None, None, "b"),
        ]
        alerts = detector.detect(logs)
        self.assertEqual(alerts[0].count, 2)

    def test_time_window_threshold(self):
        rules = [
            Rule(
                name="bf_window",
                indicator="FAILED_LOGIN",
                threshold=3,
                window_seconds=300,
            )
        ]
        detector = Detector(rules)
        base = datetime.fromisoformat("2026-02-10T10:00:00+00:00")
        logs = [
            ParsedLog("FAILED_LOGIN", "1.1.1.1", None, base, "a"),
            ParsedLog("FAILED_LOGIN", "1.1.1.1", None, base, "b"),
            ParsedLog("FAILED_LOGIN", "1.1.1.1", None, base, "c"),
        ]
        alerts = detector.detect(logs)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].count, 3)
