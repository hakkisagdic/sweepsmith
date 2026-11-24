"""Tests for sweepsmith.report.format_bytes."""

from __future__ import annotations

import unittest

from sweepsmith.report import format_bytes


class TestFormatBytes(unittest.TestCase):
    def test_unit_promotion_from_rounded_value(self) -> None:
        self.assertEqual(format_bytes(1048575), "1.00 MiB")
        self.assertEqual(format_bytes(1073741823), "1.00 GiB")
        self.assertEqual(format_bytes(1024**4 - 1), "1.00 TiB")

    def test_standard_values_and_boundaries(self) -> None:
        self.assertEqual(format_bytes(0), "0 B")
        self.assertEqual(format_bytes(1023), "1023 B")
        self.assertEqual(format_bytes(1024), "1.00 KiB")
        self.assertEqual(format_bytes(1536), "1.50 KiB")
        self.assertEqual(format_bytes(10**15), "909.49 TiB")

    def test_negative_inputs(self) -> None:
        self.assertEqual(format_bytes(-2048), "-2.00 KiB")
        self.assertEqual(format_bytes(-512), "-512 B")
        self.assertEqual(format_bytes(-1048575), "-1.00 MiB")


if __name__ == "__main__":
    unittest.main()
