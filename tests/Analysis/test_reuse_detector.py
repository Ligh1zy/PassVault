import unittest

from analysis.reuse_detector import ReuseDetector
from tests.helpers import FakeEntry


class ReuseDetectorTests(unittest.TestCase):
    def setUp(self):
        self.detector = ReuseDetector()

    def test_groups_identical_passwords(self):
        entries = [
            FakeEntry("gmail", "Password123!"),
            FakeEntry("instagram", "Password123!"),
            FakeEntry("discord", "PurpleSky2026!"),
            FakeEntry("spotify", "Password123!"),
            FakeEntry("github", "CoffeeBeans#42")
        ]

        results = self.detector.detect_reuse(entries)

        self.assertEqual(len(results), 5)
        for entry_id in ("gmail", "instagram", "spotify"):
            self.assertTrue(results[entry_id]["is_reused"])
            self.assertEqual(results[entry_id]["reuse_count"], 3)
            self.assertEqual(results[entry_id]["group_id"], results["gmail"]["group_id"])

        self.assertFalse(results["discord"]["is_reused"])
        self.assertIsNone(results["discord"]["group_id"])
        self.assertEqual(results["discord"]["reuse_count"], 0)

        self.assertFalse(results["github"]["is_reused"])
        self.assertIsNone(results["github"]["group_id"])

    def test_two_distinct_reuse_groups_get_distinct_ids(self):
        entries = [
            FakeEntry("a", "same-one"),
            FakeEntry("b", "same-one"),
            FakeEntry("c", "same-two"),
            FakeEntry("d", "same-two")
        ]
        results = self.detector.detect_reuse(entries)

        self.assertNotEqual(results["a"]["group_id"], results["c"]["group_id"])
        self.assertEqual(results["a"]["reuse_count"], 2)
        self.assertEqual(results["c"]["reuse_count"], 2)

    def test_empty_entries_returns_empty_dictionary(self):
        self.assertEqual(self.detector.detect_reuse([]), {})

    def test_unique_password_has_zero_reuse_count(self):
        results = self.detector.detect_reuse([FakeEntry("only", "unique-pass")])
        self.assertEqual(results["only"], {
            "is_reused": False,
            "group_id": None,
            "reuse_count": 0
        })

    def test_results_do_not_expose_passwords_or_fingerprints(self):
        results = self.detector.detect_reuse([
            FakeEntry("a", "secret-value"),
            FakeEntry("b", "secret-value")
        ])
        self.assertNotIn("secret-value", repr(results))
        for item in results.values():
            self.assertEqual(set(item), {"is_reused", "group_id", "reuse_count"})


if __name__ == "__main__":
    unittest.main()
