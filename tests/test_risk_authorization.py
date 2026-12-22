import hashlib
import json
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from risk.authorize import verify_lab_exception


class TestRiskAuthorization(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

        self.now = datetime(
            2026, 12, 22, 12, 0, tzinfo=timezone.utc
        )

        self.private_key, self.public_key = (
            self.generate_key("trusted")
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
                "Synthetic exception for integration testing only."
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
            "signing_key_id": "trusted-key",
        }

        self.registry = {
            "schema_version": "1.0.0",
            "trust_domain": "devsecops-portfolio-lab",
            "approvers": [
                {
                    "approver_id": "test-security-reviewer",
                    "role": "risk-approver",
                    "key_id": "trusted-key",
                    "algorithm": "Ed25519",
                    "public_key_sha256": self.fingerprint(
                        self.public_key
                    ),
                    "status": "active",
                }
            ],
            "revoked_keys": [],
            "revoked_exceptions": [],
        }

    def generate_key(self, name):
        private = self.directory / f"{name}-private.pem"
        public = self.directory / f"{name}-public.pem"

        subprocess.run(
            [
                "openssl", "genpkey",
                "-algorithm", "ED25519",
                "-out", str(private),
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )

        subprocess.run(
            [
                "openssl", "pkey",
                "-in", str(private),
                "-pubout",
                "-out", str(public),
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )

        return private, public

    def fingerprint(self, public_key):
        result = subprocess.run(
            [
                "openssl", "pkey",
                "-pubin",
                "-in", str(public_key),
                "-pubout",
                "-outform", "DER",
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )

        return hashlib.sha256(result.stdout).hexdigest()

    def sign(self, raw, private_key):
        document_path = self.directory / "document.json"
        signature_path = self.directory / "document.sig"

        document_path.write_bytes(raw)

        subprocess.run(
            [
                "openssl", "pkeyutl",
                "-sign",
                "-inkey", str(private_key),
                "-rawin",
                "-in", str(document_path),
                "-out", str(signature_path),
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )

        return signature_path.read_bytes()

    def verify(self, raw=None, signature=None, public_key=None):
        if raw is None:
            raw = json.dumps(self.document).encode()

        if signature is None:
            signature = self.sign(raw, self.private_key)

        if public_key is None:
            public_key = self.public_key

        return verify_lab_exception(
            raw,
            signature,
            json.dumps(self.registry).encode(),
            public_key,
            now=self.now,
        )

    def assert_rejected(self, message):
        with self.assertRaisesRegex(ValueError, message):
            self.verify()

    def test_valid_signed_exception(self):
        result = self.verify()

        self.assertEqual(
            result["verification_status"],
            "VERIFIED_LAB_EXCEPTION",
        )

        self.assertIs(result["release_authorized"], False)

    def test_evidence_hashes(self):
        raw = json.dumps(self.document).encode()
        result = self.verify(raw=raw)

        self.assertEqual(
            result["document_sha256"],
            hashlib.sha256(raw).hexdigest(),
        )

        self.assertEqual(
            result["registry_sha256"],
            hashlib.sha256(
                json.dumps(self.registry).encode()
            ).hexdigest(),
        )

    def test_tampered_signed_document(self):
        raw = json.dumps(self.document).encode()
        signature = self.sign(raw, self.private_key)

        with self.assertRaisesRegex(
            ValueError, "Signature verification failed"
        ):
            self.verify(
                raw=raw + b" ",
                signature=signature,
            )

    def test_attacker_key_substitution(self):
        private, public = self.generate_key("attacker")
        raw = json.dumps(self.document).encode()
        signature = self.sign(raw, private)

        with self.assertRaisesRegex(
            ValueError, "Public key fingerprint mismatch"
        ):
            self.verify(
                raw=raw,
                signature=signature,
                public_key=public,
            )

    def test_unknown_key(self):
        self.document["signing_key_id"] = "unknown-key"
        self.assert_rejected("Unknown signing key")

    def test_revoked_key(self):
        self.registry["revoked_keys"] = ["trusted-key"]
        self.assert_rejected("Signing key has been revoked")

    def test_revoked_exception(self):
        self.registry["revoked_exceptions"] = [
            "RISK-2026-0001"
        ]
        self.assert_rejected("Exception has been revoked")

    def test_disabled_approver(self):
        self.registry["approvers"][0]["status"] = "disabled"
        self.assert_rejected("Approver is disabled")

    def test_expired_signed_exception(self):
        self.document["expires_at"] = "2026-12-22T11:00:00Z"
        self.assert_rejected("Exception has expired")

    def test_signed_critical_exception(self):
        self.document["severity"] = "CRITICAL"
        self.assert_rejected("Only HIGH")

    def test_signed_self_approval(self):
        self.document["requested_by"] = (
            self.document["approved_by"]
        )
        self.assert_rejected("Self-approval")

    def test_signed_duplicate_json_key(self):
        raw = json.dumps(self.document).encode()

        raw = (
            raw[:-1]
            + b',"approved_by":"attacker"}'
        )

        with self.assertRaisesRegex(
            ValueError, "Duplicate JSON key"
        ):
            self.verify(raw=raw)

    def test_empty_registry(self):
        self.registry["approvers"] = []
        self.assert_rejected("Unknown signing key")

    def test_untrusted_registry_cannot_authorize_release(self):
        private, public = self.generate_key("attacker")

        self.registry["approvers"][0][
            "public_key_sha256"
        ] = self.fingerprint(public)

        raw = json.dumps(self.document).encode()
        signature = self.sign(raw, private)

        result = self.verify(
            raw=raw,
            signature=signature,
            public_key=public,
        )

        self.assertIs(result["release_authorized"], False)


if __name__ == "__main__":
    unittest.main()
