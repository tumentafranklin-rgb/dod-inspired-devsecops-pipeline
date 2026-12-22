import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from risk.signature import verify_signature


class TestRiskFingerprint(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

        self.document = b'{"exception_id":"SYNTHETIC-TEST"}'

        self.trusted_key, self.trusted_signature = (
            self.generate_signer("trusted")
        )

        self.attacker_key, self.attacker_signature = (
            self.generate_signer("attacker")
        )

        self.trusted_fingerprint = self.fingerprint(
            self.trusted_key
        )

    def generate_signer(self, name):
        private_key = self.directory / f"{name}-private.pem"
        public_key = self.directory / f"{name}-public.pem"
        document_path = self.directory / f"{name}.json"
        signature_path = self.directory / f"{name}.sig"

        document_path.write_bytes(self.document)

        subprocess.run(
            [
                "openssl", "genpkey",
                "-algorithm", "ED25519",
                "-out", str(private_key),
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )

        subprocess.run(
            [
                "openssl", "pkey",
                "-in", str(private_key),
                "-pubout",
                "-out", str(public_key),
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )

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

        return public_key, signature_path.read_bytes()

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

    def test_trusted_fingerprint_accepted(self):
        self.assertTrue(
            verify_signature(
                self.document,
                self.trusted_signature,
                self.trusted_key,
                expected_fingerprint=self.trusted_fingerprint,
            )
        )

    def test_attacker_valid_signature_rejected(self):
        # Prove the attacker's signature is mathematically valid.
        self.assertTrue(
            verify_signature(
                self.document,
                self.attacker_signature,
                self.attacker_key,
            )
        )

        # Prove that it fails the trusted fingerprint check.
        with self.assertRaisesRegex(
            ValueError, "Public key fingerprint mismatch"
        ):
            verify_signature(
                self.document,
                self.attacker_signature,
                self.attacker_key,
                expected_fingerprint=self.trusted_fingerprint,
            )

    def test_incorrect_fingerprint_rejected(self):
        with self.assertRaisesRegex(
            ValueError, "Public key fingerprint mismatch"
        ):
            verify_signature(
                self.document,
                self.trusted_signature,
                self.trusted_key,
                expected_fingerprint="0" * 64,
            )

    def test_malformed_fingerprint_rejected(self):
        with self.assertRaisesRegex(
            ValueError, "Invalid expected key fingerprint"
        ):
            verify_signature(
                self.document,
                self.trusted_signature,
                self.trusted_key,
                expected_fingerprint="invalid",
            )

    def test_empty_fingerprint_rejected(self):
        with self.assertRaisesRegex(
            ValueError, "Invalid expected key fingerprint"
        ):
            verify_signature(
                self.document,
                self.trusted_signature,
                self.trusted_key,
                expected_fingerprint="",
            )

    def test_trusted_key_with_wrong_signature_rejected(self):
        with self.assertRaisesRegex(
            ValueError, "Signature verification failed"
        ):
            verify_signature(
                self.document,
                self.attacker_signature,
                self.trusted_key,
                expected_fingerprint=self.trusted_fingerprint,
            )


if __name__ == "__main__":
    unittest.main()
