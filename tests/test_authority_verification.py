import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from governance.verify_authority import verify_authority


class TestAuthorityVerification(unittest.TestCase):

    def setUp(self):
        source = os.environ.get("AUTHORITY_TEST_DIR")

        if not source:
            self.fail("AUTHORITY_TEST_DIR is required")

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name) / "authority"

        shutil.copytree(
            source,
            self.root,
            symlinks=True,
        )

    def test_valid_authority(self):
        result = verify_authority(self.root)

        self.assertEqual(
            result["verification_status"],
            "VERIFIED_LAB_AUTHORITY",
        )

        self.assertEqual(result["verified_components"], 15)
        self.assertFalse(result["release_authorized"])
        self.assertFalse(
            result["production_authorization_enabled"]
        )

    def test_modified_policy(self):
        path = self.root / "policy/evaluate.py"

        with path.open("a") as file:
            file.write("\n# Unauthorized modification\n")

        with self.assertRaisesRegex(
            ValueError, "Component integrity failure"
        ):
            verify_authority(self.root)

    def test_unexpected_component(self):
        path = self.root / "policy/unauthorized.py"
        path.write_text("# Unauthorized module\n")

        with self.assertRaisesRegex(
            ValueError, "component inventory mismatch"
        ):
            verify_authority(self.root)

    def test_missing_component(self):
        (self.root / "risk/signature.py").unlink()

        with self.assertRaisesRegex(
            ValueError, "component inventory mismatch"
        ):
            verify_authority(self.root)

    def test_modified_trust_registry(self):
        path = self.root / "trust/approvers.json"
        path.write_text('{"approvers": ["unauthorized"]}')

        with self.assertRaisesRegex(
            ValueError, "Component integrity failure"
        ):
            verify_authority(self.root)

    def test_symbolic_link_substitution(self):
        path = self.root / "policy/evaluate.py"

        path.unlink()
        path.symlink_to("validate.py")

        with self.assertRaisesRegex(
            ValueError, "Symbolic link prohibited"
        ):
            verify_authority(self.root)

    def test_wrong_commit(self):
        subprocess.run(
            [
                "git", "-C", str(self.root),
                "checkout", "--detach", "HEAD^1"
            ],
            check=True,
            capture_output=True,
        )

        with self.assertRaisesRegex(
            ValueError, "Authority commit mismatch"
        ):
            verify_authority(self.root)

    def test_missing_authority_directory(self):
        with self.assertRaises(FileNotFoundError):
            verify_authority(self.root / "nonexistent")


if __name__ == "__main__":
    unittest.main()
