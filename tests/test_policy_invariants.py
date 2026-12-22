import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from policy.evaluate import load_policy, POLICY_PATH


class TestPolicyInvariants(unittest.TestCase):

    def setUp(self):
        self.policy = json.loads(POLICY_PATH.read_text())

    def load_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps(self.policy))

            with patch("policy.evaluate.POLICY_PATH", path):
                return load_policy()

    def test_valid_policy(self):
        self.assertEqual(self.load_candidate(), self.policy)

    def test_critical_fixable_downgrade(self):
        self.policy["rules"]["CRITICAL"]["fix_available"] = "REVIEW"

        with self.assertRaisesRegex(ValueError, "mandatory security"):
            self.load_candidate()

    def test_critical_unfixable_downgrade(self):
        self.policy["rules"]["CRITICAL"]["fix_unavailable"] = "REVIEW"

        with self.assertRaisesRegex(ValueError, "mandatory security"):
            self.load_candidate()

    def test_fixable_high_downgrade(self):
        self.policy["rules"]["HIGH"]["fix_available"] = "REVIEW"

        with self.assertRaisesRegex(ValueError, "mandatory security"):
            self.load_candidate()

    def test_unfixable_high_bypass(self):
        self.policy["rules"]["HIGH"]["fix_unavailable"] = "PASS"

        with self.assertRaisesRegex(ValueError, "mandatory security"):
            self.load_candidate()

    def test_invalid_report_bypass(self):
        self.policy["invalid_report"] = "PASS"

        with self.assertRaisesRegex(ValueError, "Invalid reports"):
            self.load_candidate()

    def test_exit_code_bypass(self):
        self.policy["exit_codes"]["BLOCK"] = 0

        with self.assertRaisesRegex(ValueError, "Invalid exit code"):
            self.load_candidate()


if __name__ == "__main__":
    unittest.main()
