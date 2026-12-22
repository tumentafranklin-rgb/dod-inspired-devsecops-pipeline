import argparse
import hashlib
import json
import sys
from pathlib import Path

from policy.validate import validate_report

POLICY_PATH = Path(__file__).with_name("release_policy.json")

EXIT_CODES = {
    "PASS": 0,
    "BLOCK": 1,
    "REVIEW": 2,
}

PRIORITY = {
    "PASS": 0,
    "REVIEW": 1,
    "BLOCK": 2,
}


def validate_policy(policy):
    if not isinstance(policy, dict):
        raise ValueError("Policy must be a JSON object")

    mandatory_rules = {
        "CRITICAL": {
            "fix_available": "BLOCK",
            "fix_unavailable": "BLOCK",
        },
        "HIGH": {
            "fix_available": "BLOCK",
            "fix_unavailable": "REVIEW",
        },
    }

    if policy["rules"] != mandatory_rules:
        raise ValueError(
            "Policy violates mandatory security invariants"
        )

    if policy["invalid_report"] != "BLOCK":
        raise ValueError("Invalid reports must be blocked")

    if policy["exit_codes"] != EXIT_CODES:
        raise ValueError("Invalid exit code configuration")

    return policy


def load_policy():
    policy = json.loads(POLICY_PATH.read_text())
    return validate_policy(policy)


def evaluate(report, policy, expected_image_id=None):
    validate_policy(policy)
    metadata = validate_report(report, expected_image_id)

    if not isinstance(report, dict):
        raise ValueError("Report must be a JSON object")

    results = report.get("Results")

    if not isinstance(results, list) or not results:
        raise ValueError("Missing or empty scan results")

    findings = []
    decision = "PASS"

    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "fixable": 0,
        "unfixable": 0,
    }

    for result in results:
        if not isinstance(result, dict):
            raise ValueError("Invalid scan result")

        target = result.get("Target")

        if not isinstance(target, str) or not target.strip():
            raise ValueError("Missing scan target")

        vulnerabilities = result.get("Vulnerabilities")

        if vulnerabilities is None:
            vulnerabilities = []

        if not isinstance(vulnerabilities, list):
            raise ValueError("Invalid vulnerability list")

        for vuln in vulnerabilities:
            if not isinstance(vuln, dict):
                raise ValueError("Invalid vulnerability record")

            for field in (
                "VulnerabilityID",
                "PkgName",
                "InstalledVersion",
                "Severity",
            ):
                value = vuln.get(field)

                if not isinstance(value, str) or not value.strip():
                    raise ValueError(f"Missing or invalid {field}")

            severity = vuln["Severity"]

            if severity not in (
                "UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"
            ):
                raise ValueError(f"Invalid severity: {severity}")

            if severity not in ("HIGH", "CRITICAL"):
                continue

            fixed_version = vuln.get("FixedVersion")

            if fixed_version is None:
                fixed_version = ""

            if not isinstance(fixed_version, str):
                raise ValueError("Invalid fixed version")

            fixed_version = fixed_version.strip()
            fix_available = bool(fixed_version)

            condition = (
                "fix_available"
                if fix_available
                else "fix_unavailable"
            )

            finding_decision = policy["rules"][severity][condition]

            counts[severity] += 1

            if fix_available:
                counts["fixable"] += 1
            else:
                counts["unfixable"] += 1

            if PRIORITY[finding_decision] > PRIORITY[decision]:
                decision = finding_decision

            findings.append({
                "id": vuln["VulnerabilityID"],
                "package": vuln["PkgName"],
                "installed_version": vuln["InstalledVersion"],
                "fixed_version": fixed_version,
                "severity": severity,
                "target": target,
                "decision": finding_decision,
            })

    return {
        "artifact": metadata,
        "policy_name": policy["policy_name"],
        "policy_version": policy["policy_version"],
        "decision": decision,
        "exit_code": EXIT_CODES[decision],
        "counts": counts,
        "total_findings": len(findings),
        "unique_vulnerability_ids": len({
            finding["id"] for finding in findings
        }),
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate container release security policy"
    )

    parser.add_argument("report", type=Path)

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports/policy-decision.json"),
    )

    parser.add_argument("--expected-image-id")

    args = parser.parse_args()

    try:
        policy = load_policy()

        report_bytes = args.report.read_bytes()
        report = json.loads(report_bytes)

        result = evaluate(
            report, policy, args.expected_image_id
        )

        result["source_report"] = str(args.report)
        result["report_sha256"] = hashlib.sha256(
            report_bytes
        ).hexdigest()

    except (OSError, ValueError, KeyError, TypeError) as error:
        result = {
            "decision": "BLOCK",
            "exit_code": EXIT_CODES["BLOCK"],
            "source_report": str(args.report),
            "error": str(error),
        }

    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)

        args.output.write_text(
            json.dumps(result, indent=2) + "\n"
        )

    except OSError as error:
        print(f"BLOCK: Cannot write policy evidence: {error}",
              file=sys.stderr)
        return EXIT_CODES["BLOCK"]

    print(json.dumps({
        "decision": result["decision"],
        "exit_code": result["exit_code"],
        "counts": result.get("counts", {}),
        "unique_vulnerability_ids": result.get(
            "unique_vulnerability_ids"
        ),
        "evidence": str(args.output),
        "error": result.get("error"),
    }, indent=2))

    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
