import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from provenance.generate import generate
from provenance.validate_runtime import EXPECTED_ASSERTIONS
from governance.run_external_policy import run_external_policy


class TestProvenance(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)
        self.authority = Path(os.environ["AUTHORITY_TEST_DIR"])
        self.image_id = "sha256:" + "a" * 64
        self.source_commit = "b" * 40
        self.run_id = "123456789"

        self.report = {
            "SchemaVersion": 2,
            "ArtifactName": self.image_id,
            "ArtifactType": "container_image",
            "CreatedAt": "2026-12-22T12:00:00Z",
            "Metadata": {
                "ImageID": self.image_id
            },
            "Results": [
                {
                    "Target": "debian",
                    "Class": "os-pkgs",
                    "Type": "debian",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-12345",
                            "PkgName": "example-package",
                            "InstalledVersion": "1.0",
                            "FixedVersion": "",
                            "Severity": "HIGH"
                        }
                    ]
                }
            ]
        }

        self.report_path = self.root / "trivy.json"
        self.decision_path = self.root / "policy-decision.json"
        self.runtime_path = self.root / "runtime-security.txt"

        self.report_path.write_text(
            json.dumps(self.report)
        )

        result = run_external_policy(
            self.authority,
            self.report_path,
            self.image_id,
            self.decision_path,
        )

        self.assertEqual(result, 2)

        self.runtime_path.write_text(
            "\n".join(EXPECTED_ASSERTIONS) + "\n"
        )

    def generate_manifest(self):
        return generate(
            self.root,
            self.source_commit,
            self.run_id,
            self.authority,
        )

    def modify_decision(self, **changes):
        decision = json.loads(
            self.decision_path.read_text()
        )

        decision.update(changes)

        self.decision_path.write_text(
            json.dumps(decision)
        )

    def test_valid_evidence(self):
        manifest = self.generate_manifest()

        self.assertEqual(
            manifest["policy"]["decision"], "REVIEW"
        )

        self.assertFalse(
            manifest["security"]["release_authorized"]
        )

        self.assertFalse(
            manifest["security"]["provenance_authenticated"]
        )

    def test_report_tampering(self):
        with self.report_path.open("ab") as report:
            report.write(b"\n")

        with self.assertRaisesRegex(
            ValueError, "Report integrity mismatch"
        ):
            self.generate_manifest()

    def test_image_substitution(self):
        decision = json.loads(
            self.decision_path.read_text()
        )

        decision["artifact"]["image_id"] = (
            "sha256:" + "0" * 64
        )

        self.decision_path.write_text(
            json.dumps(decision)
        )

        with self.assertRaisesRegex(
            ValueError, "Artifact identity mismatch"
        ):
            self.generate_manifest()

    def test_exit_code_manipulation(self):
        self.modify_decision(exit_code=0)

        with self.assertRaisesRegex(
            ValueError, "Policy exit code mismatch"
        ):
            self.generate_manifest()

    def test_policy_version_manipulation(self):
        self.modify_decision(policy_version="0.0.1")

        with self.assertRaisesRegex(
            ValueError, "Policy version mismatch"
        ):
            self.generate_manifest()

    def test_missing_runtime_evidence(self):
        self.runtime_path.unlink()

        with self.assertRaises(FileNotFoundError):
            self.generate_manifest()

    def test_fabricated_pass(self):
        self.modify_decision(
            decision="PASS",
            exit_code=0,
        )

        with self.assertRaisesRegex(
            ValueError, "Policy recomputation mismatch"
        ):
            self.generate_manifest()

    def test_failed_runtime_evidence(self):
        self.runtime_path.write_text(
            "FAIL: Runtime security assertions\n"
        )

        with self.assertRaisesRegex(
            ValueError, "Runtime security evidence validation failed"
        ):
            self.generate_manifest()

    def test_empty_runtime_evidence(self):
        self.runtime_path.write_bytes(b"")

        with self.assertRaises(ValueError):
            self.generate_manifest()

    def test_manipulated_counts(self):
        self.modify_decision(
            counts={
                "CRITICAL": 0,
                "HIGH": 0,
                "fixable": 0,
                "unfixable": 0,
            }
        )

        with self.assertRaisesRegex(
            ValueError, "Policy recomputation mismatch"
        ):
            self.generate_manifest()

    def test_manipulated_findings(self):
        self.modify_decision(findings=[])

        with self.assertRaisesRegex(
            ValueError, "Policy recomputation mismatch"
        ):
            self.generate_manifest()

    def test_report_hash_recorded(self):
        manifest = self.generate_manifest()

        expected = hashlib.sha256(
            self.report_path.read_bytes()
        ).hexdigest()

        self.assertEqual(
            manifest["evidence"]["trivy.json"]["sha256"],
            expected,
        )


if __name__ == "__main__":
    unittest.main()
