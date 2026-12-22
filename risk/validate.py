import re
from datetime import datetime, timedelta, timezone


MAX_EXCEPTION_DAYS = 30

REQUIRED_FIELDS = {
    "schema_version",
    "exception_id",
    "vulnerability_id",
    "package",
    "installed_version",
    "target",
    "image_id",
    "severity",
    "justification",
    "compensating_controls",
    "requested_by",
    "approved_by",
    "approved_at",
    "expires_at",
    "policy_version",
    "signing_key_id",
}


def parse_timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")

    if not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
        r"(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})",
        value,
    ):
        raise ValueError("Invalid timestamp format")

    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError as error:
        raise ValueError("Invalid timestamp") from error

    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include timezone")

    return parsed.astimezone(timezone.utc)


def validate_exception(document, now=None):
    if not isinstance(document, dict):
        raise ValueError("Exception must be a JSON object")

    missing = REQUIRED_FIELDS - document.keys()
    unknown = document.keys() - REQUIRED_FIELDS

    if missing:
        raise ValueError(f"Missing fields: {sorted(missing)}")

    if unknown:
        raise ValueError(f"Unknown fields: {sorted(unknown)}")

    for field in REQUIRED_FIELDS - {"compensating_controls"}:
        value = document[field]

        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Invalid field: {field}")

        if value != value.strip():
            raise ValueError(f"Unexpected whitespace: {field}")

    if document["schema_version"] != "1.0.0":
        raise ValueError("Unsupported schema version")

    if document["policy_version"] != "1.0.0":
        raise ValueError("Unsupported policy version")

    patterns = {
        "exception_id": r"RISK-[0-9]{4}-[0-9]{4}",
        "vulnerability_id": r"CVE-[0-9]{4}-[0-9]{4,}",
        "image_id": r"sha256:[a-f0-9]{64}",
        "signing_key_id": r"[a-zA-Z0-9_-]{1,64}",
    }

    for field, pattern in patterns.items():
        if not re.fullmatch(pattern, document[field]):
            raise ValueError(f"Invalid format: {field}")

    if document["severity"] != "HIGH":
        raise ValueError("Only HIGH findings are eligible")

    if len(document["justification"]) < 30:
        raise ValueError("Insufficient risk justification")

    controls = document["compensating_controls"]

    if not isinstance(controls, list) or not controls:
        raise ValueError("Compensating controls required")

    for control in controls:
        if (
            not isinstance(control, str)
            or len(control.strip()) < 10
        ):
            raise ValueError("Invalid compensating control")

    if len(set(controls)) != len(controls):
        raise ValueError("Duplicate compensating controls")

    if (
        document["requested_by"].casefold()
        == document["approved_by"].casefold()
    ):
        raise ValueError("Self-approval is prohibited")

    approved_at = parse_timestamp(document["approved_at"])
    expires_at = parse_timestamp(document["expires_at"])

    if now is None:
        now = datetime.now(timezone.utc)

    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("Evaluation time must include timezone")

    if approved_at > now:
        raise ValueError("Approval is in the future")

    if expires_at <= approved_at:
        raise ValueError("Invalid exception lifetime")

    if expires_at <= now:
        raise ValueError("Exception has expired")

    if expires_at - approved_at > timedelta(
        days=MAX_EXCEPTION_DAYS
    ):
        raise ValueError("Exception exceeds maximum lifetime")

    return document
