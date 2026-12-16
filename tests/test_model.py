import unittest

from epubscan.limits import Limits
from epubscan.model import Finding, Level, Report


class ModelTests(unittest.TestCase):
    def test_verdict_green_when_empty(self):
        self.assertEqual(Report("a.epub", "zip", []).verdict, Level.GREEN)

    def test_verdict_is_max(self):
        r = Report("a.epub", "zip", [])
        r.add(Level.YELLOW, "A", "uno")
        r.add(Level.RED, "B", "dos", "x/y")
        r.add(Level.YELLOW, "C", "tres")
        self.assertEqual(r.verdict, Level.RED)
        self.assertEqual(r.findings[1], Finding(Level.RED, "B", "dos", "x/y"))

    def test_labels(self):
        self.assertEqual(Level.RED.label, "NO ABRIR")
        self.assertEqual(Level.YELLOW.label, "Revisar")
        self.assertEqual(Level.GREEN.label, "Sin señales de peligro")
        self.assertEqual(Level.RED.emoji, "🔴")
        self.assertEqual(Level.YELLOW.emoji, "🟡")
        self.assertEqual(Level.GREEN.emoji, "🟢")

    def test_origin_default_not_shared(self):
        a, b = Report("a", "zip", []), Report("b", "zip", [])
        a.origin.append("x")
        self.assertEqual(b.origin, [])

    def test_limits_defaults(self):
        l = Limits()
        self.assertEqual(l.max_entry_bytes, 200 * 2**20)
        self.assertEqual(l.max_total_bytes, 2**30)
        self.assertEqual(l.max_ratio, 100)
        self.assertEqual(l.ratio_min_bytes, 10 * 2**20)
        self.assertEqual(l.max_entries, 20_000)
        self.assertEqual(l.timeout_s, 30)
        self.assertEqual(l.chunk, 64 * 2**10)


if __name__ == "__main__":
    unittest.main()
