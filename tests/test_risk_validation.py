import unittest
from datetime import datetime, timezone

from risk.validate import validate_exception


class TestRiskValidation(unittest.TestCase):

    def setUp(self):
        self.now = datetime(
            2026, 12, 22, 12, 0, tzinfo=timezone.utc
        )

        self.document = {
            "schema_version": "1.0.0",
            "exception_id": "RISK-2026-0001",
            "vulnerability_id": "CVE-2026-999999",
            "package": "synthetic-package",
            "installed_version": "1.0.0",
            "target": "synthetic-target",
            "image_id": "sha256:" + "a" * 64,
            "severity": "HIGH",
            "justification": (
                "Synthetic risk exception for automated testing only."
            ),
            "compensating_controls": [
                "Read-only root filesystem",
                "All Linux capabilities dropped"
            ],
            "requested_by": "test-developer",
            "approved_by": "test-security-reviewer",
            "approved_at": "2026-12-21T12:00:00Z",
            "expires_at": "2027-01-10T12:00:00Z",
            "policy_version": "1.0.0",
            "signing_key_id": "test-key"
        }

    def assert_rejected(self, message):
        with self.assertRaisesRegex(ValueError, message):
            validate_exception(self.document, self.now)

    def test_valid_exception_structure(self):
        self.assertEqual(
            validate_exception(self.document, self.now),
            self.document
        )

    def test_missing_required_field(self):
        del self.document["approved_by"]
        self.assert_rejected("Missing fields")

    def test_unknown_field(self):
        self.document["override_policy"] = True
        self.assert_rejected("Unknown fields")

    def test_invalid_cve(self):
        self.document["vulnerability_id"] = "CVE-*"
        self.assert_rejected("Invalid format")

    def test_invalid_image_identity(self):
        self.document["image_id"] = "latest"
        self.assert_rejected("Invalid format")

    def test_critical_exception_rejected(self):
        self.document["severity"] = "CRITICAL"
        self.assert_rejected("Only HIGH")

    def test_insufficient_justification(self):
        self.document["justification"] = "Ignore it"
        self.assert_rejected("Insufficient")

    def test_missing_compensating_controls(self):
        self.document["compensating_controls"] = []
        self.assert_rejected("Compensating controls required")

    def test_duplicate_controls(self):
        self.document["compensating_controls"] = [
            "Read-only filesystem",
            "Read-only filesystem"
        ]
        self.assert_rejected("Duplicate")

    def test_self_approval(self):
        self.document["approved_by"] = "test-developer"
        self.assert_rejected("Self-approval")

    def test_case_insensitive_self_approval(self):
        self.document["approved_by"] = "TEST-DEVELOPER"
        self.assert_rejected("Self-approval")

    def test_expired_exception(self):
        self.document["expires_at"] = "2026-12-22T11:00:00Z"
        self.assert_rejected("expired")

    def test_expiration_boundary(self):
        self.document["expires_at"] = "2026-12-22T12:00:00Z"
        self.assert_rejected("expired")

    def test_future_approval(self):
        self.document["approved_at"] = "2026-12-23T12:00:00Z"
        self.assert_rejected("future")

    def test_excessive_lifetime(self):
        self.document["expires_at"] = "2027-03-01T12:00:00Z"
        self.assert_rejected("maximum lifetime")

    def test_missing_timezone(self):
        self.document["approved_at"] = "2026-12-21T12:00:00"
        self.assert_rejected("timestamp")

    def test_unsupported_policy_version(self):
        self.document["policy_version"] = "0.1.0"
        self.assert_rejected("Unsupported policy version")

    def test_invalid_exception_lifetime(self):
        self.document["expires_at"] = "2026-12-20T12:00:00Z"
        self.assert_rejected("Invalid exception lifetime")


if __name__ == "__main__":
    unittest.main()
