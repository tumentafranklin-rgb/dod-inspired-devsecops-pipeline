import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from risk.signature import verify_signature


class TestRiskSignature(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.directory = Path(self.temp.name)
        self.private_key = self.directory / "private.pem"
        self.public_key = self.directory / "public.pem"

        subprocess.run(
            [
                "openssl", "genpkey",
                "-algorithm", "ED25519",
                "-out", str(self.private_key),
            ],
            check=True,
            capture_output=True,
        )

        subprocess.run(
            [
                "openssl", "pkey",
                "-in", str(self.private_key),
                "-pubout",
                "-out", str(self.public_key),
            ],
            check=True,
            capture_output=True,
        )

        self.document = b'{"exception_id":"SYNTHETIC-TEST"}'

        document_path = self.directory / "document.json"
        signature_path = self.directory / "document.sig"

        document_path.write_bytes(self.document)

        subprocess.run(
            [
                "openssl", "pkeyutl",
                "-sign",
                "-inkey", str(self.private_key),
                "-rawin",
                "-in", str(document_path),
                "-out", str(signature_path),
            ],
            check=True,
            capture_output=True,
        )

        self.signature = signature_path.read_bytes()

    def test_valid_signature(self):
        self.assertTrue(
            verify_signature(
                self.document,
                self.signature,
                self.public_key,
            )
        )

    def test_tampered_document(self):
        with self.assertRaisesRegex(
            ValueError, "Signature verification failed"
        ):
            verify_signature(
                self.document + b" ",
                self.signature,
                self.public_key,
            )

    def test_tampered_signature(self):
        modified = bytes(
            [self.signature[0] ^ 1]
        ) + self.signature[1:]

        with self.assertRaisesRegex(
            ValueError, "Signature verification failed"
        ):
            verify_signature(
                self.document,
                modified,
                self.public_key,
            )

    def test_invalid_signature_length(self):
        with self.assertRaisesRegex(
            ValueError, "Invalid Ed25519 signature length"
        ):
            verify_signature(
                self.document,
                b"invalid",
                self.public_key,
            )

    def test_missing_public_key(self):
        with self.assertRaisesRegex(
            ValueError, "Trusted public key not found"
        ):
            verify_signature(
                self.document,
                self.signature,
                self.directory / "missing.pem",
            )

    def test_wrong_public_key(self):
        other_private = self.directory / "other-private.pem"
        other_public = self.directory / "other-public.pem"

        subprocess.run(
            [
                "openssl", "genpkey",
                "-algorithm", "ED25519",
                "-out", str(other_private),
            ],
            check=True,
            capture_output=True,
        )

        subprocess.run(
            [
                "openssl", "pkey",
                "-in", str(other_private),
                "-pubout",
                "-out", str(other_public),
            ],
            check=True,
            capture_output=True,
        )

        with self.assertRaisesRegex(
            ValueError, "Signature verification failed"
        ):
            verify_signature(
                self.document,
                self.signature,
                other_public,
            )

    def test_empty_document(self):
        with self.assertRaisesRegex(
            ValueError, "Invalid exception document bytes"
        ):
            verify_signature(
                b"",
                self.signature,
                self.public_key,
            )

    def test_openssl_unavailable(self):
        with patch(
            "risk.signature.subprocess.run",
            side_effect=FileNotFoundError,
        ):
            with self.assertRaisesRegex(
                ValueError, "Signature verification unavailable"
            ):
                verify_signature(
                    self.document,
                    self.signature,
                    self.public_key,
                )

    def test_verification_timeout(self):
        with patch(
            "risk.signature.subprocess.run",
            side_effect=subprocess.TimeoutExpired(
                cmd="openssl", timeout=10
            ),
        ):
            with self.assertRaisesRegex(
                ValueError, "Signature verification unavailable"
            ):
                verify_signature(
                    self.document,
                    self.signature,
                    self.public_key,
                )


if __name__ == "__main__":
    unittest.main()
