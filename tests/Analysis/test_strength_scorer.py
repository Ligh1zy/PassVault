import sys
import types
import unittest
from unittest.mock import patch

from analysis.strength_scorer import StrengthScorer


def fake_zxcvbn_module(score=2):
    module = types.ModuleType("zxcvbn")

    def analyze(password, user_inputs=None):
        return {
            "score": score,
            "feedback": {
                "warning": "Test warning" if score <= 1 else None,
                "suggestions": ["Test suggestion"]
            },
            "guesses_log10": 3.0,
            "guesses": 1000,
            "crack_times_display": {"offline_slow_hashing_1e4_per_second": "1 second"}
        }

    module.zxcvbn = analyze
    return module


class StrengthScorerTests(unittest.TestCase):
    def setUp(self):
        self.scorer = StrengthScorer()

    def test_returns_expected_result_fields(self):
        with patch.dict(sys.modules, {"zxcvbn": fake_zxcvbn_module(3)}):
            result = self.scorer.analyze("a test password")

        expected = {
            "score", "label", "entropy", "weaknesses", "zxcvbn_score",
            "guesses", "guess_entropy_bits", "crack_times"
        }
        self.assertEqual(set(result), expected)
        self.assertEqual(result["zxcvbn_score"], 3)
        self.assertEqual(result["score"], 75)
        self.assertEqual(result["label"], "Strong")
        self.assertGreater(result["entropy"], 0)
        self.assertIn("Test suggestion", result["weaknesses"])

    def test_common_password_is_flagged_by_passvault_list(self):
        with patch.dict(sys.modules, {"zxcvbn": fake_zxcvbn_module(4)}):
            result = self.scorer.analyze("password")

        self.assertEqual(result["score"], 0)
        self.assertEqual(result["label"], "Very Weak")
        self.assertTrue(any("common-password list" in item for item in result["weaknesses"]))

    def test_user_inputs_are_forwarded_to_zxcvbn(self):
        received = {}
        module = types.ModuleType("zxcvbn")

        def analyze(password, user_inputs=None):
            received["password"] = password
            received["user_inputs"] = user_inputs
            return {
                "score": 2,
                "feedback": {"warning": None, "suggestions": []},
                "guesses_log10": 2.0,
                "guesses": 100,
                "crack_times_display": {}
            }

        module.zxcvbn = analyze
        with patch.dict(sys.modules, {"zxcvbn": module}):
            self.scorer.analyze("some password phrase", user_inputs=["sample-user"])

        self.assertEqual(received["password"], "some password phrase")
        self.assertEqual(received["user_inputs"], ["sample-user"])

    def test_password_must_be_string(self):
        with self.assertRaises(TypeError):
            self.scorer.analyze(12345)

    def test_user_inputs_must_be_list(self):
        with self.assertRaises(TypeError):
            self.scorer.analyze("some password", user_inputs="sample-user")

    def test_user_inputs_elements_must_be_strings(self):
        with self.assertRaises(TypeError):
            self.scorer.analyze("some password", user_inputs=["valid", 123])

    def test_invalid_zxcvbn_score_is_rejected(self):
        with patch.dict(sys.modules, {"zxcvbn": fake_zxcvbn_module(5)}):
            with self.assertRaises(ValueError):
                self.scorer.analyze("some password")


if __name__ == "__main__":
    unittest.main()
