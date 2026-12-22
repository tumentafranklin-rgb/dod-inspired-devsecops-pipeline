import hashlib

from risk.strict_json import parse_json_document
from risk.validate import validate_exception
from risk.trust_registry import resolve_approver
from risk.signature import verify_signature


def verify_lab_exception(
    document_bytes,
    signature_bytes,
    registry_bytes,
    public_key,
    now=None,
):
    document = parse_json_document(document_bytes)
    registry = parse_json_document(registry_bytes)

    # These unverified claims are used only for key lookup.
    for field in (
        "signing_key_id",
        "exception_id",
        "approved_by",
    ):
        value = document.get(field)

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Invalid authorization field: {field}"
            )

    approver = resolve_approver(registry, document)

    # Fingerprint verification is mandatory here.
    verify_signature(
        document_bytes,
        signature_bytes,
        public_key,
        expected_fingerprint=approver["public_key_sha256"],
    )

    # Validate the signed claims after authentication.
    validate_exception(document, now)

    return {
        "verification_status": "VERIFIED_LAB_EXCEPTION",
        "release_authorized": False,
        "trust_domain": registry["trust_domain"],
        "exception_id": document["exception_id"],
        "vulnerability_id": document["vulnerability_id"],
        "package": document["package"],
        "installed_version": document["installed_version"],
        "target": document["target"],
        "image_id": document["image_id"],
        "severity": document["severity"],
        "policy_version": document["policy_version"],
        "approved_by": approver["approver_id"],
        "signing_key_id": approver["key_id"],
        "public_key_sha256": approver["public_key_sha256"],
        "document_sha256": hashlib.sha256(
            document_bytes
        ).hexdigest(),
        "registry_sha256": hashlib.sha256(
            registry_bytes
        ).hexdigest(),
        "approved_at": document["approved_at"],
        "expires_at": document["expires_at"],
    }
