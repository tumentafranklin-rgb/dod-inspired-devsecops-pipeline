import unittest

from policy.validate import validate_report
from policy.evaluate import evaluate, load_policy
from tests.test_release_policy import report


class EvidenceValidationTests(unittest.TestCase):

    def setUp(self):
        self.data = report()
        self.policy = load_policy()
        self.image_id = "sha256:" + "a" * 64

    def test_valid_report(self):
        result = validate_report(self.data)
        self.assertEqual(result["schema_version"], 2)

    def test_missing_schema_version(self):
        del self.data["SchemaVersion"]
        with self.assertRaisesRegex(
            ValueError, "schema version"
        ):
            validate_report(self.data)

    def test_unsupported_schema_version(self):
        self.data["SchemaVersion"] = 99
        with self.assertRaisesRegex(
            ValueError, "schema version"
        ):
            validate_report(self.data)

    def test_missing_metadata(self):
        del self.data["Metadata"]
        with self.assertRaisesRegex(
            ValueError, "Missing artifact metadata"
        ):
            validate_report(self.data)

    def test_invalid_image_id(self):
        self.data["Metadata"]["ImageID"] = "invalid"
        with self.assertRaisesRegex(
            ValueError, "Invalid or missing image ID"
        ):
            validate_report(self.data)

    def test_image_identity_mismatch(self):
        wrong_id = "sha256:" + "b" * 64
        with self.assertRaisesRegex(
            ValueError, "Scanned image identity mismatch"
        ):
            evaluate(self.data, self.policy, wrong_id)

    def test_matching_image_identity(self):
        result = evaluate(
            self.data, self.policy, self.image_id
        )
        self.assertEqual(result["decision"], "PASS")
        self.assertTrue(
            result["artifact"]["image_identity_verified"]
        )

    def test_unverified_image_identity(self):
        result = validate_report(self.data)
        self.assertFalse(
            result["image_identity_verified"]
        )

    def test_missing_os_scan(self):
        self.data["Results"][0]["Class"] = "lang-pkgs"
        with self.assertRaisesRegex(
            ValueError, "Missing operating system scan result"
        ):
            validate_report(self.data)

    def test_invalid_timestamp(self):
        self.data["CreatedAt"] = "invalid-date"
        with self.assertRaisesRegex(
            ValueError, "Invalid scan timestamp"
        ):
            validate_report(self.data)

    def test_missing_timezone(self):
        self.data["CreatedAt"] = "2026-12-21T12:00:00"
        with self.assertRaisesRegex(
            ValueError, "Invalid scan timestamp"
        ):
            validate_report(self.data)

    def test_missing_result_metadata(self):
        del self.data["Results"][0]["Class"]
        with self.assertRaisesRegex(
            ValueError, "Incomplete scan result metadata"
        ):
            validate_report(self.data)

    def test_invalid_artifact_type(self):
        self.data["ArtifactType"] = "filesystem"
        with self.assertRaisesRegex(
            ValueError, "Invalid artifact type"
        ):
            validate_report(self.data)

    def test_original_bypass_rejected(self):
        incomplete = {
            "Results": [{"Target": "fake-image"}]
        }

        with self.assertRaisesRegex(
            ValueError, "schema version"
        ):
            evaluate(incomplete, self.policy)


if __name__ == "__main__":
    unittest.main()
