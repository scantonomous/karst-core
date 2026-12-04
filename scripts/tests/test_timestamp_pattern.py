"""karst-base's Timestamp schema pattern accepts exactly the real dates and times it parses.

The pattern is published in the JSON Schema, where other languages validate with it, so it must
agree with `Timestamp::from_str`: every calendar date from 1970 to 9999, leap years included,
and nothing else. Python's `re.search` is how JSON Schema validators apply a `pattern`.
"""

from __future__ import annotations

import calendar
import re
import unittest
from pathlib import Path

TIME_RS = Path(__file__).resolve().parents[2] / "crates" / "karst-base" / "src" / "time.rs"


def schema_pattern() -> str:
    source = TIME_RS.read_text(encoding="utf-8")
    body = source.split("const SCHEMA_PATTERN: &str = concat!(", 1)[1].split("\n);", 1)[0]
    parts = []
    for line in body.splitlines():
        line = line.strip()
        if line.startswith("//"):
            continue
        for raw, text in re.findall(r'(r?)"((?:[^"\\]|\\.)*)"', line):
            parts.append(text if raw else text.encode().decode("unicode_escape"))
    return "".join(parts)


class TimestampPattern(unittest.TestCase):
    def setUp(self):
        self.pattern = re.compile(schema_pattern())

    def accepts(self, text: str) -> bool:
        return self.pattern.search(text) is not None

    def test_every_year_s_month_ends(self):
        for year in range(1970, 10000):
            for month, day in [(1, 31), (2, 28), (2, 29), (2, 30), (4, 30), (4, 31), (12, 31)]:
                real = day <= calendar.monthrange(year, month)[1]
                text = f"{year:04d}-{month:02d}-{day:02d}T00:00:00Z"
                self.assertEqual(self.accepts(text), real, text)

    def test_times_and_edges(self):
        self.assertTrue(self.accepts("2026-11-10T23:59:59Z"))
        for text in [
            "1969-12-31T23:59:59Z",
            "2026-11-10T24:00:00Z",
            "2026-11-10T23:60:00Z",
            "2026-11-10T23:59:60Z",
            "2026-11-10T23:59:59Z\n",
            "2026-11-10T23:59:59z",
            "2026-11-10 23:59:59Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
        ]:
            self.assertFalse(self.accepts(text), repr(text))


if __name__ == "__main__":
    unittest.main()
