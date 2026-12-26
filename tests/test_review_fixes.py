"""Regression tests for findings from the second tool review.

Gemini and Groq reviewed the code live. Each verified real finding got
a fix and a test here. Flags that did not survive checking against the
code are recorded in RESULTS.md with the reason.
"""

import unittest
from datetime import datetime, timedelta, timezone

from shieldproof.dependencies import typosquat_suspect
from shieldproof.errors import ParseError
from shieldproof.ingest import clean_int, parse_timestamp
from shieldproof.models import Event
from shieldproof.rules import sliding_windows
from shieldproof.secrets import redact_value

BASE = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)


class ReviewFixTests(unittest.TestCase):
    def test_sliding_windows_empty_and_greedy(self):
        self.assertEqual(sliding_windows([], timedelta(minutes=10)), [])
        events = [
            Event(
                timestamp=BASE + timedelta(minutes=minute),
                actor="a.demo",
                action="login",
                outcome="failure",
            )
            for minute in (0, 1, 2, 3, 4, 11, 12, 13, 14, 15)
        ]
        bursts = sliding_windows(events, timedelta(minutes=10))
        self.assertEqual([len(burst) for burst in bursts], [5, 5])

    def test_epoch_nanoseconds_and_bounds(self):
        seconds = int(BASE.timestamp())
        self.assertEqual(parse_timestamp(seconds * 1_000_000_000), BASE)
        self.assertEqual(parse_timestamp(str(seconds * 1_000_000_000)), BASE)
        with self.assertRaises(ParseError):
            parse_timestamp(-5)
        with self.assertRaises(ParseError):
            parse_timestamp(999_999_999_999_999_999_999)

    def test_clean_int_decimal_and_bool(self):
        self.assertEqual(clean_int("10KB"), 10240)
        self.assertEqual(clean_int("1.5MB"), 1572864)
        self.assertEqual(clean_int(True), 0)
        self.assertEqual(clean_int("not a number"), 0)

    def test_short_secret_fully_redacted(self):
        self.assertEqual(redact_value("shortsecret"), "[redacted]")
        preview = redact_value("a much longer secret value here")
        self.assertIn("[redacted]", preview)

    def test_typosquat_long_name_short_circuits(self):
        self.assertEqual(typosquat_suspect("x" * 200), "")
        self.assertEqual(typosquat_suspect("reqeusts"), "requests")
        self.assertEqual(typosquat_suspect("requests"), "")


if __name__ == "__main__":
    unittest.main()
