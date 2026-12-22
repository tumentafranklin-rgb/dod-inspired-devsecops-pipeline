import subprocess
import tempfile
import unittest
from pathlib import Path

from risk.signature import verify_signature


class TestRiskAlgorithm(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def generate_public_key(self, algorithm, options=None):
        private_key = self.directory / "private.pem"
        public_key = self.directory / "public.pem"

        command = [
            "openssl", "genpkey",
            "-algorithm", algorithm,
        ]

        command.extend(options or [])
        command.extend(["-out", str(private_key)])

        subprocess.run(
            command,
            check=True,
            capture_output=True,
            timeout=30,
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

        return public_key

    def assert_algorithm_rejected(self, public_key):
        with self.assertRaisesRegex(
            ValueError, "Only Ed25519 keys are permitted"
        ):
            verify_signature(
                b'{"exception_id":"SYNTHETIC-TEST"}',
                b"\x00" * 64,
                public_key,
            )

    def test_rsa_key_rejected(self):
        key = self.generate_public_key(
            "RSA",
            ["-pkeyopt", "rsa_keygen_bits:2048"],
        )
        self.assert_algorithm_rejected(key)

    def test_ecdsa_key_rejected(self):
        key = self.generate_public_key(
            "EC",
            ["-pkeyopt", "ec_paramgen_curve:prime256v1"],
        )
        self.assert_algorithm_rejected(key)

    def test_x25519_key_rejected(self):
        key = self.generate_public_key("X25519")
        self.assert_algorithm_rejected(key)

    def test_malformed_public_key_rejected(self):
        key = self.directory / "invalid.pem"
        key.write_text("not a valid public key")

        with self.assertRaisesRegex(
            ValueError, "Invalid public key"
        ):
            verify_signature(
                b'{"exception_id":"SYNTHETIC-TEST"}',
                b"\x00" * 64,
                key,
            )


if __name__ == "__main__":
    unittest.main()
