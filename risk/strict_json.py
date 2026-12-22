import json


MAX_DOCUMENT_BYTES = 1024 * 1024


def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")

        result[key] = value

    return result


def reject_invalid_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


def parse_json_document(raw):
    if not isinstance(raw, bytes):
        raise ValueError("JSON document must contain bytes")

    if not raw:
        raise ValueError("Empty JSON document")

    if len(raw) > MAX_DOCUMENT_BYTES:
        raise ValueError("JSON document exceeds size limit")

    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_invalid_constant,
        )
    except UnicodeDecodeError as error:
        raise ValueError("Invalid UTF-8 encoding") from error
    except json.JSONDecodeError as error:
        raise ValueError("Malformed JSON document") from error
    except RecursionError as error:
        raise ValueError("Excessive JSON nesting") from error

    if not isinstance(document, dict):
        raise ValueError("JSON root must be an object")

    return document
