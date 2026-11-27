
"""
Unit Tests: ReuseDetector
PassVault - Analysis Module

Tests password reuse detection, including:
- Empty vaults
- Unique passwords
- Repeated passwords
- Multiple reuse groups
- Reuse counts
- Group identification
- Salt generation
- Fingerprint privacy
"""

import unittest
from unittest.mock import patch
from types import SimpleNamespace

from analysis.reuse_detector import ReuseDetector


class TestReuseDetector(unittest.TestCase):

    def setUp(self):
        self.detector = ReuseDetector()

    # ---------------------------------------------------------
    # Helper method
    # ---------------------------------------------------------

    def create_entry(self, entry_id, password):

        return SimpleNamespace(
            id=entry_id,
            password=password
        )

    # ---------------------------------------------------------
    # 1. Empty and single-entry tests
    # ---------------------------------------------------------

    def test_empty_entries_returns_empty_dictionary(self):

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            return_value=b"0123456789abcdef"
        ):

            result = self.detector.detect_reuse([])

        self.assertEqual(result, {})

    def test_single_entry_is_not_reused(self):

        entries = [
            self.create_entry(1, "UniquePassword123!")
        ]

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            return_value=b"0123456789abcdef"
        ):

            result = self.detector.detect_reuse(entries)

        self.assertEqual(
            result[1],
            {
                "is_reused": False,
                "group_id": None,
                "reuse_count": 0
            }
        )

    # ---------------------------------------------------------
    # 2. Unique password tests
    # ---------------------------------------------------------

    def test_different_passwords_are_not_reused(self):

        entries = [
            self.create_entry(1, "PasswordOne123!"),
            self.create_entry(2, "PasswordTwo456!"),
            self.create_entry(3, "PasswordThree789!")
        ]

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            return_value=b"0123456789abcdef"
        ):

            result = self.detector.detect_reuse(entries)

        for entry in entries:

            with self.subTest(entry_id=entry.id):

                self.assertFalse(
                    result[entry.id]["is_reused"]
                )

                self.assertIsNone(
                    result[entry.id]["group_id"]
                )

                self.assertEqual(
                    result[entry.id]["reuse_count"],
                    0
                )

    # ---------------------------------------------------------
    # 3. Password reuse detection tests
    # ---------------------------------------------------------

    def test_identical_passwords_are_detected(self):

        entries = [
            self.create_entry(1, "SharedPassword123!"),
            self.create_entry(2, "SharedPassword123!")
        ]

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            return_value=b"0123456789abcdef"
        ):

            result = self.detector.detect_reuse(entries)

        self.assertTrue(result[1]["is_reused"])
        self.assertTrue(result[2]["is_reused"])

    def test_reused_entries_share_same_group_id(self):

        entries = [
            self.create_entry(1, "SharedPassword123!"),
            self.create_entry(2, "SharedPassword123!")
        ]

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            return_value=b"0123456789abcdef"
        ):

            result = self.detector.detect_reuse(entries)

        self.assertEqual(
            result[1]["group_id"],
            result[2]["group_id"]
        )

    def test_reuse_count_is_correct(self):

        entries = [
            self.create_entry(1, "SharedPassword123!"),
            self.create_entry(2, "SharedPassword123!"),
            self.create_entry(3, "SharedPassword123!")
        ]

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            return_value=b"0123456789abcdef"
        ):

            result = self.detector.detect_reuse(entries)

        for entry in entries:

            self.assertEqual(
                result[entry.id]["reuse_count"],
                3
            )

    # ---------------------------------------------------------
    # 4. Multiple reuse groups tests
    # ---------------------------------------------------------

    def test_multiple_reuse_groups_are_identified(self):

        entries = [
            self.create_entry(1, "PasswordGroupA"),
            self.create_entry(2, "PasswordGroupA"),
            self.create_entry(3, "PasswordGroupB"),
            self.create_entry(4, "PasswordGroupB")
        ]

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            return_value=b"0123456789abcdef"
        ):

            result = self.detector.detect_reuse(entries)

        self.assertEqual(
            result[1]["group_id"],
            result[2]["group_id"]
        )

        self.assertEqual(
            result[3]["group_id"],
            result[4]["group_id"]
        )

        self.assertNotEqual(
            result[1]["group_id"],
            result[3]["group_id"]
        )

    def test_unique_password_does_not_receive_reuse_group(self):

        entries = [
            self.create_entry(1, "PasswordGroupA"),
            self.create_entry(2, "PasswordGroupA"),
            self.create_entry(3, "UniquePassword123!")
        ]

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            return_value=b"0123456789abcdef"
        ):

            result = self.detector.detect_reuse(entries)

        self.assertIsNone(result[3]["group_id"])
        self.assertFalse(result[3]["is_reused"])
        self.assertEqual(result[3]["reuse_count"], 0)

    # ---------------------------------------------------------
    # 5. Entry coverage tests
    # ---------------------------------------------------------

    def test_every_entry_is_included_in_results(self):

        entries = [
            self.create_entry(1, "PasswordA"),
            self.create_entry(2, "PasswordA"),
            self.create_entry(3, "PasswordB"),
            self.create_entry(4, "PasswordC")
        ]

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            return_value=b"0123456789abcdef"
        ):

            result = self.detector.detect_reuse(entries)

        self.assertEqual(
            set(result.keys()),
            {1, 2, 3, 4}
        )

    def test_reuse_detection_does_not_modify_entries(self):

        entries = [
            self.create_entry(1, "SharedPassword"),
            self.create_entry(2, "SharedPassword")
        ]

        original_passwords = [
            entry.password for entry in entries
        ]

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            return_value=b"0123456789abcdef"
        ):

            self.detector.detect_reuse(entries)

        self.assertEqual(
            [entry.password for entry in entries],
            original_passwords
        )

    # ---------------------------------------------------------
    # 6. Security and salt tests
    # ---------------------------------------------------------

    @patch(
        "analysis.reuse_detector.secrets.token_bytes",
        return_value=b"0123456789abcdef"
    )
    def test_random_salt_is_16_bytes(self, mock_token_bytes):

        entries = [
            self.create_entry(1, "Password123!")
        ]

        self.detector.detect_reuse(entries)

        mock_token_bytes.assert_called_once_with(16)

    def test_fingerprints_are_not_exposed_in_results(self):

        entries = [
            self.create_entry(1, "SharedPassword"),
            self.create_entry(2, "SharedPassword")
        ]

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            return_value=b"0123456789abcdef"
        ):

            result = self.detector.detect_reuse(entries)

        for entry_result in result.values():

            self.assertEqual(
                set(entry_result.keys()),
                {
                    "is_reused",
                    "group_id",
                    "reuse_count"
                }
            )

    def test_different_salts_produce_same_reuse_results(self):

        entries = [
            self.create_entry(1, "SharedPassword"),
            self.create_entry(2, "SharedPassword"),
            self.create_entry(3, "UniquePassword")
        ]

        with patch(
            "analysis.reuse_detector.secrets.token_bytes",
            side_effect=[
                b"0123456789abcdef",
                b"fedcba9876543210"
            ]
        ):

            first_result = self.detector.detect_reuse(entries)
            second_result = self.detector.detect_reuse(entries)

        self.assertEqual(first_result, second_result)


if __name__ == "__main__":
    unittest.main()

