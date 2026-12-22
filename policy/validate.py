import re
from datetime import datetime


def validate_report(report, expected_image_id=None):
    if not isinstance(report, dict):
        raise ValueError("Report must be a JSON object")

    if report.get("SchemaVersion") != 2:
        raise ValueError("Unsupported or missing schema version")

    if report.get("ArtifactType") != "container_image":
        raise ValueError("Invalid artifact type")

    name = report.get("ArtifactName")

    if not isinstance(name, str) or not name.strip():
        raise ValueError("Missing artifact name")

    created_at = report.get("CreatedAt")

    if not isinstance(created_at, str):
        raise ValueError("Missing scan timestamp")

    try:
        timestamp = datetime.fromisoformat(created_at)

        if timestamp.utcoffset() is None:
            raise ValueError("Missing timezone")

    except ValueError as error:
        raise ValueError("Invalid scan timestamp") from error

    metadata = report.get("Metadata")

    if not isinstance(metadata, dict):
        raise ValueError("Missing artifact metadata")

    image_id = metadata.get("ImageID")

    if not isinstance(image_id, str) or not re.fullmatch(
        r"sha256:[a-f0-9]{64}", image_id
    ):
        raise ValueError("Invalid or missing image ID")

    if expected_image_id is not None:
        if image_id != expected_image_id:
            raise ValueError("Scanned image identity mismatch")

    results = report.get("Results")

    if not isinstance(results, list) or not results:
        raise ValueError("Missing scan results")

    os_result_found = False

    for result in results:
        if not isinstance(result, dict):
            raise ValueError("Invalid scan result")

        target = result.get("Target")
        classification = result.get("Class")
        result_type = result.get("Type")

        for field in (target, classification, result_type):
            if not isinstance(field, str) or not field.strip():
                raise ValueError("Incomplete scan result metadata")

        if classification not in ("os-pkgs", "lang-pkgs"):
            raise ValueError("Unsupported scan classification")

        if classification == "os-pkgs":
            os_result_found = True

    if not os_result_found:
        raise ValueError("Missing operating system scan result")

    return {
        "artifact_name": name,
        "image_id": image_id,
        "scan_created_at": created_at,
        "schema_version": report["SchemaVersion"],
        "image_identity_verified": expected_image_id is not None,
    }
