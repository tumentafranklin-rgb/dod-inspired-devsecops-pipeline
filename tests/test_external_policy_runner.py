import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from governance.run_external_policy import run_external_policy


class TestExternalPolicyRunner(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)
        self.authority = self.root / "authority"

        shutil.copytree(
            os.environ["AUTHORITY_TEST_DIR"],
            self.authority,
            symlinks=True,
        )

        self.image_id = "sha256:" + "a" * 64
        self.report = self.root / "trivy.json"
        self.output = self.root / "decision.json"

        self.document = {
            "SchemaVersion": 2,
            "ArtifactName": "test-image",
            "ArtifactType": "container_image",
            "CreatedAt": "2026-12-21T12:00:00Z",
            "Metadata": {
                "ImageID": self.image_id
            },
            "Results": [{
                "Target": "test-image (debian)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": []
            }]
        }

    def execute_policy(self):
        self.report.write_text(json.dumps(self.document))

        return run_external_policy(
            self.authority,
            self.report,
            self.image_id,
            self.output,
        )

    def add_finding(self, severity, fixed_version=""):
        self.document["Results"][0]["Vulnerabilities"].append({
            "VulnerabilityID": "CVE-2026-12345",
            "PkgName": "test-package",
            "InstalledVersion": "1.0.0",
            "FixedVersion": fixed_version,
            "Severity": severity,
        })

    def assert_decision(self, expected, code):
        self.assertEqual(self.execute_policy(), code)

        decision = json.loads(self.output.read_text())

        self.assertEqual(decision["decision"], expected)
        self.assertEqual(decision["exit_code"], code)

    def test_clean_report_passes(self):
        self.assert_decision("PASS", 0)

    def test_unfixable_high_requires_review(self):
        self.add_finding("HIGH")
        self.assert_decision("REVIEW", 2)

    def test_fixable_high_blocks(self):
        self.add_finding("HIGH", "1.0.1")
        self.assert_decision("BLOCK", 1)

    def test_critical_blocks(self):
        self.add_finding("CRITICAL")
        self.assert_decision("BLOCK", 1)

    def test_wrong_image_identity_blocks(self):
        self.document["Metadata"]["ImageID"] = (
            "sha256:" + "b" * 64
        )
        self.assert_decision("BLOCK", 1)

    def test_invalid_report_blocks(self):
        del self.document["Metadata"]
        self.assert_decision("BLOCK", 1)

    def test_missing_authority_removes_stale_pass(self):
        self.output.write_text(
            '{"decision":"PASS","exit_code":0}'
        )

        self.authority = self.root / "missing"

        with self.assertRaises(FileNotFoundError):
            self.execute_policy()

        self.assertFalse(self.output.exists())

    def test_tampered_authority_rejected(self):
        path = self.authority / "policy/evaluate.py"

        with path.open("a") as file:
            file.write("\n# Unauthorized modification\n")

        with self.assertRaisesRegex(
            ValueError, "Component integrity failure"
        ):
            self.execute_policy()

        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
