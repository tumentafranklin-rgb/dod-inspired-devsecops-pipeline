import re


REGISTRY_FIELDS = {
    "schema_version",
    "trust_domain",
    "approvers",
    "revoked_keys",
    "revoked_exceptions",
}

APPROVER_FIELDS = {
    "approver_id",
    "role",
    "key_id",
    "algorithm",
    "public_key_sha256",
    "status",
}

KEY_PATTERN = r"[a-zA-Z0-9_-]{1,64}"
EXCEPTION_PATTERN = r"RISK-[0-9]{4}-[0-9]{4}"
FINGERPRINT_PATTERN = r"[a-f0-9]{64}"


def validate_identifier(value, pattern):
    return (
        isinstance(value, str)
        and re.fullmatch(pattern, value) is not None
    )


def validate_revocations(values, pattern):
    if not isinstance(values, list):
        raise ValueError("Invalid revocation list")

    for value in values:
        if not validate_identifier(value, pattern):
            raise ValueError("Invalid revocation identifier")

    if len(values) != len(set(values)):
        raise ValueError("Duplicate revocation identifier")


def validate_registry(registry):
    if not isinstance(registry, dict):
        raise ValueError("Registry must be an object")

    if set(registry) != REGISTRY_FIELDS:
        raise ValueError("Invalid registry fields")

    if registry["schema_version"] != "1.0.0":
        raise ValueError("Unsupported registry version")

    if registry["trust_domain"] != "devsecops-portfolio-lab":
        raise ValueError("Invalid trust domain")

    validate_revocations(
        registry["revoked_keys"], KEY_PATTERN
    )

    validate_revocations(
        registry["revoked_exceptions"], EXCEPTION_PATTERN
    )

    approvers = registry["approvers"]

    if not isinstance(approvers, list):
        raise ValueError("Invalid approver list")

    key_ids = set()
    fingerprints = set()

    for approver in approvers:
        if not isinstance(approver, dict):
            raise ValueError("Invalid approver record")

        if set(approver) != APPROVER_FIELDS:
            raise ValueError("Invalid approver fields")

        identity = approver["approver_id"]

        if (
            not isinstance(identity, str)
            or not identity.strip()
            or identity != identity.strip()
        ):
            raise ValueError("Invalid approver identity")

        if approver["role"] != "risk-approver":
            raise ValueError("Unauthorized approver role")

        if approver["algorithm"] != "Ed25519":
            raise ValueError("Unauthorized key algorithm")

        if approver["status"] not in ("active", "disabled"):
            raise ValueError("Invalid approver status")

        key_id = approver["key_id"]
        fingerprint = approver["public_key_sha256"]

        if not validate_identifier(key_id, KEY_PATTERN):
            raise ValueError("Invalid key identifier")

        if not validate_identifier(
            fingerprint, FINGERPRINT_PATTERN
        ):
            raise ValueError("Invalid key fingerprint")

        if key_id in key_ids:
            raise ValueError("Duplicate key identifier")

        if fingerprint in fingerprints:
            raise ValueError("Duplicate key fingerprint")

        key_ids.add(key_id)
        fingerprints.add(fingerprint)

    return registry


def resolve_approver(registry, exception):
    validate_registry(registry)

    key_id = exception["signing_key_id"]
    exception_id = exception["exception_id"]

    if exception_id in registry["revoked_exceptions"]:
        raise ValueError("Exception has been revoked")

    if key_id in registry["revoked_keys"]:
        raise ValueError("Signing key has been revoked")

    for approver in registry["approvers"]:
        if approver["key_id"] != key_id:
            continue

        if approver["status"] != "active":
            raise ValueError("Approver is disabled")

        if approver["approver_id"] != exception["approved_by"]:
            raise ValueError("Approver identity mismatch")

        return approver.copy()

    raise ValueError("Unknown signing key")
