import unittest
from unittest.mock import patch

from policy.evaluate import evaluate, load_policy


class TestEvaluatorInvariants(unittest.TestCase):

    def setUp(self):
        self.policy = load_policy()

    def assert_policy_rejected(self):
        with patch("policy.evaluate.validate_report") as validator:
            with self.assertRaisesRegex(
                ValueError, "mandatory security"
            ):
                evaluate({}, self.policy)

            validator.assert_not_called()

    def test_direct_critical_fixable_downgrade(self):
        self.policy["rules"]["CRITICAL"]["fix_available"] = "REVIEW"
        self.assert_policy_rejected()

    def test_direct_critical_unfixable_downgrade(self):
        self.policy["rules"]["CRITICAL"]["fix_unavailable"] = "REVIEW"
        self.assert_policy_rejected()

    def test_direct_fixable_high_downgrade(self):
        self.policy["rules"]["HIGH"]["fix_available"] = "REVIEW"
        self.assert_policy_rejected()

    def test_direct_unfixable_high_bypass(self):
        self.policy["rules"]["HIGH"]["fix_unavailable"] = "PASS"
        self.assert_policy_rejected()

    def test_direct_invalid_policy_type(self):
        with self.assertRaisesRegex(
            ValueError, "Policy must be a JSON object"
        ):
            evaluate({}, None)


if __name__ == "__main__":
    unittest.main()
