import unittest
from quality import summarize, TARGET


class InventoryTests(unittest.TestCase):
    def test_repeated_and_excluded(self):
        totals = summarize([dict(ioc_type=t, stored="10", distinct_values="4")
                            for t in ("domain", "md5", "cve", "unknown")])
        self.assertEqual(totals["stored_rows"], 40)
        self.assertEqual(totals["distinct_candidates"], 8)
        self.assertEqual(totals["candidate_gap"], TARGET - 8)

    def test_empty(self):
        self.assertEqual(summarize([])["candidate_gap"], TARGET)

    def test_above_target(self):
        self.assertEqual(summarize([dict(ioc_type="url", stored=TARGET+1,
                                         distinct_values=TARGET+1)])["candidate_gap"], 0)
