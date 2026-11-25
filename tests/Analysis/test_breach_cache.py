
"""
    |-----------------------------------------------------------------------|
    |----->  ANALYSIS MODULE                                                |
    |        Group 9 | Dev2: Jairon J. Carrasco Cortés                      |
    |        COEN3410 Software Design and Construction | Prof. Daniel Cruz  |
    |---------------------------------------------------------------------- |
"""

from analysis.breach_cache import BreachCache


class TestBreachCache:

    def test_cache_initializes_empty(self):
        cache = BreachCache()

        assert cache._responses == {}

    def test_get_returns_none_for_missing_prefix(self):
        cache = BreachCache()

        result = cache.get("ABCDE")

        assert result is None

    def test_put_stores_response(self):
        cache = BreachCache()

        cache.put("ABCDE", "1234567890:5")

        assert cache.get("ABCDE") == "1234567890:5"

    def test_get_returns_stored_response(self):
        cache = BreachCache()
        response = "1234567890:5"

        cache.put("ABCDE", response)

        assert cache.get("ABCDE") == response

    def test_multiple_entries_can_be_stored(self):
        cache = BreachCache()

        cache.put("ABCDE", "response_1")
        cache.put("FGHIJ", "response_2")
        cache.put("KLMNO", "response_3")

        assert cache.get("ABCDE") == "response_1"
        assert cache.get("FGHIJ") == "response_2"
        assert cache.get("KLMNO") == "response_3"

    def test_put_overwrites_existing_prefix(self):
        cache = BreachCache()

        cache.put("ABCDE", "old_response")
        cache.put("ABCDE", "new_response")

        assert cache.get("ABCDE") == "new_response"

    def test_overwriting_entry_does_not_create_duplicate_key(self):
        cache = BreachCache()

        cache.put("ABCDE", "old_response")
        cache.put("ABCDE", "new_response")

        assert len(cache._responses) == 1

    def test_clear_removes_all_entries(self):
        cache = BreachCache()

        cache.put("ABCDE", "response_1")
        cache.put("FGHIJ", "response_2")

        cache.clear()

        assert cache._responses == {}

    def test_get_returns_none_after_clear(self):
        cache = BreachCache()

        cache.put("ABCDE", "response_1")
        cache.clear()

        assert cache.get("ABCDE") is None

    def test_cache_can_be_reused_after_clear(self):
        cache = BreachCache()

        cache.put("ABCDE", "old_response")
        cache.clear()
        cache.put("FGHIJ", "new_response")

        assert cache.get("ABCDE") is None
        assert cache.get("FGHIJ") == "new_response"

    def test_stored_empty_string_is_retrieved(self):
        cache = BreachCache()

        cache.put("ABCDE", "")

        assert cache.get("ABCDE") == ""

    def test_stored_none_value_is_retrieved(self):
        cache = BreachCache()

        cache.put("ABCDE", None)

        assert "ABCDE" in cache._responses
        assert cache.get("ABCDE") is None
