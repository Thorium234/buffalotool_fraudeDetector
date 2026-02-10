import unittest

from core.exceptions import LogParseError
from core.parser import LogParser


class ParserTests(unittest.TestCase):
    def test_parse_valid_line(self):
        line = "FAILED_LOGIN user=admin ip=10.0.0.1 ts=2026-02-10T10:00:00Z"
        parsed = LogParser.parse(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.event, "FAILED_LOGIN")
        self.assertEqual(parsed.ip, "10.0.0.1")
        self.assertEqual(parsed.user, "admin")

    def test_parse_empty_line(self):
        self.assertIsNone(LogParser.parse(""))

    def test_parse_missing_ip(self):
        with self.assertRaises(LogParseError):
            LogParser.parse("FAILED_LOGIN user=admin")

    def test_parse_invalid_timestamp(self):
        with self.assertRaises(LogParseError):
            LogParser.parse("FAILED_LOGIN user=admin ip=1.2.3.4 ts=bad")
