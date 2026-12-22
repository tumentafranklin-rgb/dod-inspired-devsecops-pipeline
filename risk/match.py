import hashlib

from policy.evaluate import evaluate, load_policy
from risk.authorize import verify_lab_exception
from risk.strict_json import parse_json_document


def verify_and_match_lab_exception(
    document_bytes,
    signature_bytes,
    registry_bytes,
    public_key,
    report_bytes,
    expected_image_id,
    now=None,
):
    verified = verify_lab_exception(
        document_bytes,
        signature_bytes,
        registry_bytes,
        public_key,
        now=now,
    )

    if (
        not isinstance(expected_image_id, str)
        or not expected_image_id
    ):
        raise ValueError("Expected image identity required")

    if verified["image_id"] != expected_image_id:
        raise ValueError("Exception image identity mismatch")

    report = parse_json_document(report_bytes)

    decision = evaluate(
        report,
        load_policy(),
        expected_image_id=expected_image_id,
    )

    if decision["artifact"]["image_identity_verified"] is not True:
        raise ValueError("Image identity not verified")

    if decision["policy_version"] != verified["policy_version"]:
        raise ValueError("Exception policy version mismatch")

    if decision["decision"] == "BLOCK":
        raise ValueError("Blocking vulnerabilities present")

    if decision["decision"] != "REVIEW":
        raise ValueError("Report is not eligible for review")

    scope = {
        "id": verified["vulnerability_id"],
        "package": verified["package"],
        "installed_version": verified["installed_version"],
        "target": verified["target"],
    }

    matches = [
        finding
        for finding in decision["findings"]
        if all(
            finding.get(field) == value
            for field, value in scope.items()
        )
    ]

    if not matches:
        raise ValueError("No exact vulnerability match")

    if len(matches) != 1:
        raise ValueError("Ambiguous vulnerability match")

    finding = matches[0]

    if finding["severity"] != "HIGH":
        raise ValueError("Finding severity is not eligible")

    if finding["fixed_version"] != "":
        raise ValueError("Finding has an available fix")

    if finding["decision"] != "REVIEW":
        raise ValueError("Finding is not eligible for review")

    return {
        **verified,
        "verification_status": "VERIFIED_LAB_MATCH",
        "release_authorized": False,
        "original_policy_decision": decision["decision"],
        "report_sha256": hashlib.sha256(
            report_bytes
        ).hexdigest(),
        "matched_finding": finding,
        "total_report_findings": decision["total_findings"],
        "matched_findings": 1,
        "other_findings": decision["total_findings"] - 1,
    }
