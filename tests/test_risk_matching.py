import hashlib
import json
import unittest

from risk.match import verify_and_match_lab_exception
from tests import test_risk_authorization as fixtures


class TestRiskMatching(unittest.TestCase):

    def setUp(self):
        self.fixture = fixtures.TestRiskAuthorization()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

        self.document = self.fixture.document
        self.image_id = self.document["image_id"]

        self.vulnerability = {
            "VulnerabilityID": self.document["vulnerability_id"],
            "PkgName": self.document["package"],
            "InstalledVersion": self.document["installed_version"],
            "FixedVersion": "",
            "Severity": "HIGH",
        }

        self.report = {
            "SchemaVersion": 2,
            "CreatedAt": "2026-12-22T10:00:00Z",
            "ArtifactName": self.image_id,
            "ArtifactType": "container_image",
            "Metadata": {
                "ImageID": self.image_id,
                "OS": {
                    "Family": "debian",
                    "Name": "13.8",
                },
            },
            "Results": [
                {
                    "Target": self.document["target"],
                    "Class": "os-pkgs",
                    "Type": "debian",
                    "Vulnerabilities": [
                        self.vulnerability
                    ],
                }
            ],
        }

    def verify(self):
        raw = json.dumps(self.document).encode()

        signature = self.fixture.sign(
            raw,
            self.fixture.private_key,
        )

        return verify_and_match_lab_exception(
            raw,
            signature,
            json.dumps(self.fixture.registry).encode(),
            self.fixture.public_key,
            json.dumps(self.report).encode(),
            self.image_id,
            now=self.fixture.now,
        )

    def assert_rejected(self, message):
        with self.assertRaisesRegex(ValueError, message):
            self.verify()

    def test_exact_match(self):
        result = self.verify()

        self.assertEqual(
            result["verification_status"],
            "VERIFIED_LAB_MATCH",
        )

        self.assertIs(result["release_authorized"], False)
        self.assertEqual(result["matched_findings"], 1)
        self.assertEqual(result["other_findings"], 0)

    def test_report_hash(self):
        result = self.verify()

        self.assertEqual(
            result["report_sha256"],
            hashlib.sha256(
                json.dumps(self.report).encode()
            ).hexdigest(),
        )

    def test_wrong_cve(self):
        self.document["vulnerability_id"] = "CVE-2026-888888"
        self.assert_rejected("No exact vulnerability match")

    def test_wrong_package(self):
        self.document["package"] = "different-package"
        self.assert_rejected("No exact vulnerability match")

    def test_wrong_installed_version(self):
        self.document["installed_version"] = "2.0.0"
        self.assert_rejected("No exact vulnerability match")

    def test_wrong_target(self):
        self.document["target"] = "different-target"
        self.assert_rejected("No exact vulnerability match")

    def test_wrong_exception_image(self):
        self.document["image_id"] = "sha256:" + "b" * 64
        self.assert_rejected("Exception image identity mismatch")

    def test_critical_finding(self):
        self.vulnerability["Severity"] = "CRITICAL"
        self.assert_rejected("Blocking vulnerabilities present")

    def test_fixable_high_finding(self):
        self.vulnerability["FixedVersion"] = "2.0.0"
        self.assert_rejected("Blocking vulnerabilities present")

    def test_medium_finding(self):
        self.vulnerability["Severity"] = "MEDIUM"
        self.assert_rejected("Report is not eligible for review")

    def test_duplicate_finding(self):
        self.report["Results"][0]["Vulnerabilities"].append(
            self.vulnerability.copy()
        )
        self.assert_rejected("Ambiguous vulnerability match")

    def test_empty_findings(self):
        self.report["Results"][0]["Vulnerabilities"] = []
        self.assert_rejected("Report is not eligible for review")

    def test_unrelated_critical_finding(self):
        other = self.vulnerability.copy()
        other["VulnerabilityID"] = "CVE-2026-888888"
        other["Severity"] = "CRITICAL"

        self.report["Results"][0]["Vulnerabilities"].append(other)

        self.assert_rejected("Blocking vulnerabilities present")

    def test_exception_does_not_cover_other_findings(self):
        other = self.vulnerability.copy()
        other["VulnerabilityID"] = "CVE-2026-888888"

        self.report["Results"][0]["Vulnerabilities"].append(other)

        result = self.verify()

        self.assertEqual(result["matched_findings"], 1)
        self.assertEqual(result["other_findings"], 1)
        self.assertEqual(result["total_report_findings"], 2)
        self.assertIs(result["release_authorized"], False)

    def test_revoked_exception(self):
        self.fixture.registry["revoked_exceptions"] = [
            self.document["exception_id"]
        ]

        self.assert_rejected("Exception has been revoked")


if __name__ == "__main__":
    unittest.main()
