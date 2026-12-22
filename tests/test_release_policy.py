import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from policy.evaluate import evaluate, load_policy


def vulnerability(
    severity="HIGH",
    fixed_version="",
    vuln_id="CVE-TEST-0001",
    package="test-package",
):
    return {
        "VulnerabilityID": vuln_id,
        "PkgName": package,
        "InstalledVersion": "1.0.0",
        "FixedVersion": fixed_version,
        "Severity": severity,
    }


def report(*vulnerabilities):
    return {
        "SchemaVersion": 2,
        "CreatedAt": "2026-12-21T12:00:00+00:00",
        "ArtifactName": "test-image:1.0.0",
        "ArtifactType": "container_image",
        "Metadata": {
            "ImageID": "sha256:" + "a" * 64,
            "OS": {
                "Family": "debian",
                "Name": "13.8"
            }
        },
        "Results": [
            {
                "Target": "test-image:1.0.0",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": list(vulnerabilities)
            }
        ]
    }


class ReleasePolicyTests(unittest.TestCase):

    def setUp(self):
        self.policy = load_policy()

    def check_decision(self, data, expected, exit_code):
        result = evaluate(data, self.policy)

        self.assertEqual(result["decision"], expected)
        self.assertEqual(result["exit_code"], exit_code)

        return result

    def test_clean_scan_passes(self):
        self.check_decision(report(), "PASS", 0)

    def test_high_with_fix_blocks(self):
        self.check_decision(
            report(vulnerability("HIGH", "2.0.0")),
            "BLOCK",
            1,
        )

    def test_high_without_fix_requires_review(self):
        self.check_decision(
            report(vulnerability("HIGH")),
            "REVIEW",
            2,
        )

    def test_critical_with_fix_blocks(self):
        self.check_decision(
            report(vulnerability("CRITICAL", "2.0.0")),
            "BLOCK",
            1,
        )

    def test_critical_without_fix_blocks(self):
        self.check_decision(
            report(vulnerability("CRITICAL")),
            "BLOCK",
            1,
        )

    def test_block_overrides_review(self):
        self.check_decision(
            report(
                vulnerability("HIGH"),
                vulnerability("CRITICAL"),
            ),
            "BLOCK",
            1,
        )

    def test_duplicate_vulnerability_counting(self):
        result = self.check_decision(
            report(
                vulnerability(package="package-a"),
                vulnerability(package="package-b"),
            ),
            "REVIEW",
            2,
        )

        self.assertEqual(result["total_findings"], 2)
        self.assertEqual(result["unique_vulnerability_ids"], 1)

    def test_missing_results_rejected(self):
        with self.assertRaises(ValueError):
            evaluate({}, self.policy)

    def test_empty_results_rejected(self):
        with self.assertRaises(ValueError):
            evaluate({"Results": []}, self.policy)

    def test_invalid_severity_rejected(self):
        with self.assertRaises(ValueError):
            evaluate(
                report(vulnerability("INVALID")),
                self.policy,
            )

    def test_malformed_vulnerability_rejected(self):
        with self.assertRaises(ValueError):
            evaluate(report({"Severity": "HIGH"}), self.policy)

    def test_missing_report_blocks(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "missing.json"
            output = Path(directory) / "decision.json"

            process = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "policy.evaluate",
                    str(source),
                    "--output",
                    str(output),
                ],
                capture_output=True,
                text=True,
            )

            self.assertEqual(process.returncode, 1)

            evidence = json.loads(output.read_text())
            self.assertEqual(evidence["decision"], "BLOCK")

    def test_invalid_json_blocks(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "invalid.json"
            output = Path(directory) / "decision.json"

            source.write_text("invalid JSON")

            process = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "policy.evaluate",
                    str(source),
                    "--output",
                    str(output),
                ],
                capture_output=True,
                text=True,
            )

            self.assertEqual(process.returncode, 1)

            evidence = json.loads(output.read_text())
            self.assertEqual(evidence["decision"], "BLOCK")


if __name__ == "__main__":
    unittest.main()
