
"""
Unit Tests: StrengthScorer
PassVault - Analysis Module

Tests the password strength analysis functionality,
including score conversion, entropy, feedback,
common-password detection, and input validation.
"""

import unittest
import math
from unittest.mock import patch

from analysis.strength_scorer import StrengthScorer



class TestStrengthScorer(unittest.TestCase):

    def setUp(self):
        self.scorer = StrengthScorer()

    # ---------------------------------------------------------
    # Helper method
    # ---------------------------------------------------------

    def mock_zxcvbn_result(self, score=3, warning=None, suggestions=None):

        return {
            "score": score,
            "feedback": {
                "warning": warning,
                "suggestions": suggestions or []
            },
            "guesses_log10": 3.0,
            "guesses": 1000,
            "crack_times_display": {
                "online_throttling_100_per_hour": "10 hours",
                "offline_fast_hashing_1e10_per_second": "less than a second"
            }
        }

    # ---------------------------------------------------------
    # 1. Input validation tests
    # ---------------------------------------------------------

    def test_password_must_be_string(self):

        with self.assertRaises(TypeError):
            self.scorer.analyze(12345)

    def test_user_inputs_must_be_list(self):

        with self.assertRaises(TypeError):
            self.scorer.analyze("SecurePassword123!", "username")

    def test_user_inputs_elements_must_be_strings(self):

        with self.assertRaises(TypeError):
            self.scorer.analyze("SecurePassword123!", ["username", 123])

    def test_none_user_inputs_is_accepted(self):

        result = self.mock_zxcvbn_result()

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result) as mock:

            self.scorer.analyze("SecurePassword123!")

            mock.assert_called_once_with(
                "SecurePassword123!",
                user_inputs=[]
            )

    def test_user_inputs_are_passed_to_zxcvbn(self):

        result = self.mock_zxcvbn_result()

        user_inputs = ["Jairon", "PassVault"]

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result) as mock:

            self.scorer.analyze(
                "SecurePassword123!",
                user_inputs
            )

            mock.assert_called_once_with(
                "SecurePassword123!",
                user_inputs=user_inputs
            )

    # ---------------------------------------------------------
    # 2. Score conversion and label tests
    # ---------------------------------------------------------

    def test_score_conversion_and_labels(self):

        expected_values = {
            0: (0, "Very Weak"),
            1: (25, "Weak"),
            2: (50, "Fair"),
            3: (75, "Strong"),
            4: (100, "Very Strong")
        }

        for original_score, expected in expected_values.items():

            with self.subTest(score=original_score):

                result = self.mock_zxcvbn_result(
                    score=original_score
                )

                with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

                    analysis = self.scorer.analyze(
                        "UniquePassword!928"
                    )

                self.assertEqual(
                    analysis["score"],
                    expected[0]
                )

                self.assertEqual(
                    analysis["label"],
                    expected[1]
                )

                self.assertEqual(
                    analysis["zxcvbn_score"],
                    original_score
                )

    # ---------------------------------------------------------
    # 3. Common-password detection tests
    # ---------------------------------------------------------

    def test_common_password_forces_zero_score(self):

        result = self.mock_zxcvbn_result(score=4)

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("password")

        self.assertEqual(analysis["score"], 0)
        self.assertEqual(analysis["label"], "Very Weak")

    def test_common_password_detection_is_case_insensitive(self):

        result = self.mock_zxcvbn_result(score=4)

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("PASSWORD")

        self.assertEqual(analysis["score"], 0)
        self.assertEqual(analysis["label"], "Very Weak")

    def test_common_password_warning_is_added(self):

        result = self.mock_zxcvbn_result(score=4)

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("password")

        expected_warning = (
            "This password appears in PassVault's common-password list."
        )

        self.assertIn(
            expected_warning,
            analysis["weaknesses"]
        )

    def test_common_password_warning_is_not_duplicated(self):

        warning = (
            "This password appears in PassVault's common-password list."
        )

        result = self.mock_zxcvbn_result(
            score=4,
            warning=warning
        )

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("password")

        self.assertEqual(
            analysis["weaknesses"].count(warning),
            1
        )

    # ---------------------------------------------------------
    # 4. Feedback and weaknesses tests
    # ---------------------------------------------------------

    def test_warning_is_added_to_weaknesses(self):

        warning = "This is a weak password."

        result = self.mock_zxcvbn_result(
            warning=warning
        )

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("MyPassword123")

        self.assertIn(
            warning,
            analysis["weaknesses"]
        )

    def test_suggestions_are_added_to_weaknesses(self):

        suggestions = [
            "Add more characters.",
            "Avoid common patterns."
        ]

        result = self.mock_zxcvbn_result(
            suggestions=suggestions
        )

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("MyPassword123")

        self.assertEqual(
            analysis["weaknesses"],
            suggestions
        )

    def test_missing_suggestions_returns_empty_list(self):

        result = self.mock_zxcvbn_result()

        del result["feedback"]["suggestions"]

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("MyPassword123")

        self.assertEqual(analysis["weaknesses"], [])

    def test_no_feedback_returns_empty_weaknesses(self):

        result = self.mock_zxcvbn_result()

        result["feedback"] = {
            "warning": None,
            "suggestions": []
        }

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("MyPassword123")

        self.assertEqual(analysis["weaknesses"], [])

    # ---------------------------------------------------------
    # 5. Entropy calculation tests
    # ---------------------------------------------------------

    def test_entropy_calculation(self):

        guesses_log10 = 3.0

        result = self.mock_zxcvbn_result()

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("MyPassword123")

        expected_entropy = guesses_log10 * math.log2(10)

        self.assertAlmostEqual(
            analysis["entropy"],
            expected_entropy
        )

        self.assertAlmostEqual(
            analysis["guess_entropy_bits"],
            expected_entropy
        )

    def test_entropy_fields_have_same_value(self):

        result = self.mock_zxcvbn_result()

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("MyPassword123")

        self.assertEqual(
            analysis["entropy"],
            analysis["guess_entropy_bits"]
        )

    # ---------------------------------------------------------
    # 6. Return structure tests
    # ---------------------------------------------------------

    def test_return_dictionary_contains_all_expected_keys(self):

        result = self.mock_zxcvbn_result()

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("MyPassword123")

        expected_keys = {
            "score",
            "label",
            "entropy",
            "weaknesses",
            "zxcvbn_score",
            "guesses",
            "guess_entropy_bits",
            "crack_times"
        }

        self.assertEqual(
            set(analysis.keys()),
            expected_keys
        )

    def test_guesses_are_returned_correctly(self):

        result = self.mock_zxcvbn_result()

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("MyPassword123")

        self.assertEqual(analysis["guesses"], 1000)

    def test_crack_times_are_returned_correctly(self):

        result = self.mock_zxcvbn_result()

        with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

            analysis = self.scorer.analyze("MyPassword123")

        self.assertEqual(
            analysis["crack_times"],
            result["crack_times_display"]
        )

    # ---------------------------------------------------------
    # 7. Invalid zxcvbn score tests
    # ---------------------------------------------------------

    def test_invalid_score_outside_range_raises_value_error(self):

        invalid_scores = [-1, 5, 10]

        for invalid_score in invalid_scores:

            with self.subTest(score=invalid_score):

                result = self.mock_zxcvbn_result(
                    score=invalid_score
                )

                with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

                    with self.assertRaises(ValueError):

                        self.scorer.analyze("MyPassword123")

    def test_non_integer_score_raises_value_error(self):

        invalid_scores = [1.5, "3", None]

        for invalid_score in invalid_scores:

            with self.subTest(score=invalid_score):

                result = self.mock_zxcvbn_result(
                    score=invalid_score
                )

                with patch("analysis.strength_scorer.zxcvbn_analyze", return_value=result):

                    with self.assertRaises(ValueError):

                        self.scorer.analyze("MyPassword123")


if __name__ == "__main__":
    unittest.main()
