import hashlib
import hmac
import re
import subprocess
import tempfile
from pathlib import Path


def verify_signature(
    document_bytes,
    signature_bytes,
    public_key,
    expected_fingerprint=None,
):
    if expected_fingerprint is not None:
        if (
            not isinstance(expected_fingerprint, str)
            or not re.fullmatch(
                r"[a-f0-9]{64}", expected_fingerprint
            )
        ):
            raise ValueError("Invalid expected key fingerprint")

    if not isinstance(document_bytes, bytes) or not document_bytes:
        raise ValueError("Invalid exception document bytes")

    if not isinstance(signature_bytes, bytes):
        raise ValueError("Invalid signature type")

    if len(signature_bytes) != 64:
        raise ValueError("Invalid Ed25519 signature length")

    public_key = Path(public_key)

    if not public_key.is_file():
        raise ValueError("Trusted public key not found")

    try:
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)

            document_path = directory / "exception.json"
            signature_path = directory / "exception.sig"

            document_path.write_bytes(document_bytes)
            signature_path.write_bytes(signature_bytes)

            key_result = subprocess.run(
                [
                    "openssl", "pkey",
                    "-pubin",
                    "-in", str(public_key.resolve()),
                    "-pubout",
                    "-outform", "DER",
                ],
                capture_output=True,
                timeout=10,
                check=False,
            )

            if key_result.returncode != 0:
                raise ValueError("Invalid public key")

            key_der = key_result.stdout
            ed25519_prefix = bytes.fromhex(
                "302a300506032b6570032100"
            )

            if (
                len(key_der) != 44
                or not key_der.startswith(ed25519_prefix)
            ):
                raise ValueError("Only Ed25519 keys are permitted")

            actual_fingerprint = hashlib.sha256(
                key_der
            ).hexdigest()

            if expected_fingerprint is not None:
                if not hmac.compare_digest(
                    actual_fingerprint,
                    expected_fingerprint,
                ):
                    raise ValueError("Public key fingerprint mismatch")

            verified_key = directory / "verified-key.der"
            verified_key.write_bytes(key_der)

            result = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey", str(verified_key),
                    "-keyform", "DER",
                    "-rawin",
                    "-in", str(document_path),
                    "-sigfile", str(signature_path),
                ],
                capture_output=True,
                timeout=10,
                check=False,
            )

    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError(
            "Signature verification unavailable"
        ) from error

    if result.returncode != 0:
        raise ValueError("Signature verification failed")

    return True
