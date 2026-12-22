import unittest

from risk.trust_registry import (
    validate_registry,
    resolve_approver,
)


class TestTrustRegistry(unittest.TestCase):

    def setUp(self):
        self.approver = {
            "approver_id": "test-security-reviewer",
            "role": "risk-approver",
            "key_id": "test-key",
            "algorithm": "Ed25519",
            "public_key_sha256": "a" * 64,
            "status": "active",
        }

        self.registry = {
            "schema_version": "1.0.0",
            "trust_domain": "devsecops-portfolio-lab",
            "approvers": [self.approver],
            "revoked_keys": [],
            "revoked_exceptions": [],
        }

        self.exception = {
            "exception_id": "RISK-2026-0001",
            "signing_key_id": "test-key",
            "approved_by": "test-security-reviewer",
        }

    def assert_rejected(self, message):
        with self.assertRaisesRegex(ValueError, message):
            resolve_approver(
                self.registry,
                self.exception,
            )

    def test_valid_registry(self):
        self.assertEqual(
            validate_registry(self.registry),
            self.registry,
        )

    def test_authorized_approver_lookup(self):
        self.assertEqual(
            resolve_approver(
                self.registry,
                self.exception,
            ),
            self.approver,
        )

    def test_empty_registry_default_deny(self):
        self.registry["approvers"] = []
        self.assert_rejected("Unknown signing key")

    def test_unknown_signing_key(self):
        self.exception["signing_key_id"] = "attacker-key"
        self.assert_rejected("Unknown signing key")

    def test_disabled_approver(self):
        self.approver["status"] = "disabled"
        self.assert_rejected("Approver is disabled")

    def test_revoked_signing_key(self):
        self.registry["revoked_keys"] = ["test-key"]
        self.assert_rejected("Signing key has been revoked")

    def test_revoked_exception(self):
        self.registry["revoked_exceptions"] = [
            "RISK-2026-0001"
        ]
        self.assert_rejected("Exception has been revoked")

    def test_approver_identity_mismatch(self):
        self.exception["approved_by"] = "attacker"
        self.assert_rejected("Approver identity mismatch")

    def test_unauthorized_role(self):
        self.approver["role"] = "developer"
        self.assert_rejected("Unauthorized approver role")

    def test_unauthorized_algorithm(self):
        self.approver["algorithm"] = "RSA"
        self.assert_rejected("Unauthorized key algorithm")

    def test_invalid_fingerprint(self):
        self.approver["public_key_sha256"] = "invalid"
        self.assert_rejected("Invalid key fingerprint")

    def test_duplicate_key_id(self):
        duplicate = self.approver.copy()
        duplicate["public_key_sha256"] = "b" * 64
        self.registry["approvers"].append(duplicate)
        self.assert_rejected("Duplicate key identifier")

    def test_duplicate_key_fingerprint(self):
        duplicate = self.approver.copy()
        duplicate["key_id"] = "another-key"
        duplicate["approver_id"] = "another-reviewer"
        self.registry["approvers"].append(duplicate)
        self.assert_rejected("Duplicate key fingerprint")

    def test_invalid_trust_domain(self):
        self.registry["trust_domain"] = "attacker-domain"
        self.assert_rejected("Invalid trust domain")

    def test_unsupported_registry_version(self):
        self.registry["schema_version"] = "0.1.0"
        self.assert_rejected("Unsupported registry version")

    def test_duplicate_revocations(self):
        self.registry["revoked_keys"] = [
            "test-key", "test-key"
        ]
        self.assert_rejected("Duplicate revocation identifier")

    def test_unknown_registry_field(self):
        self.registry["allow_all"] = True
        self.assert_rejected("Invalid registry fields")

    def test_missing_approver_field(self):
        del self.approver["role"]
        self.assert_rejected("Invalid approver fields")

    def test_invalid_approver_status(self):
        self.approver["status"] = "administrator"
        self.assert_rejected("Invalid approver status")

    def test_invalid_revocation_identifier(self):
        self.registry["revoked_keys"] = ["*"]
        self.assert_rejected("Invalid revocation identifier")


if __name__ == "__main__":
    unittest.main()
