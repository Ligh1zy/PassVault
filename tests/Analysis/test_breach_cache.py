import unittest

from analysis.breach_cache import BreachCache


class BreachCacheTests(unittest.TestCase):
    def test_missing_prefix_returns_none(self):
        cache = BreachCache()
        self.assertIsNone(cache.get("ABCDE"))

    def test_put_and_get_response(self):
        cache = BreachCache()
        cache.put("ABCDE", "suffix:3")
        self.assertEqual(cache.get("ABCDE"), "suffix:3")

    def test_clear_removes_cached_responses(self):
        cache = BreachCache()
        cache.put("ABCDE", "suffix:3")
        cache.clear()
        self.assertIsNone(cache.get("ABCDE"))


if __name__ == "__main__":
    unittest.main()
