import unittest

from risk.strict_json import (
    parse_json_document,
    MAX_DOCUMENT_BYTES,
)


class TestStrictJSON(unittest.TestCase):

    def assert_rejected(self, document, message):
        with self.assertRaisesRegex(ValueError, message):
            parse_json_document(document)

    def test_valid_document(self):
        self.assertEqual(
            parse_json_document(b'{"status":"active"}'),
            {"status": "active"},
        )

    def test_duplicate_root_key(self):
        self.assert_rejected(
            b'{"approved_by":"reviewer","approved_by":"attacker"}',
            "Duplicate JSON key",
        )

    def test_duplicate_nested_key(self):
        self.assert_rejected(
            b'{"approver":{"role":"reviewer","role":"admin"}}',
            "Duplicate JSON key",
        )

    def test_duplicate_escaped_key(self):
        self.assert_rejected(
            b'{"role":"reviewer","\\u0072ole":"admin"}',
            "Duplicate JSON key",
        )

    def test_malformed_json(self):
        self.assert_rejected(
            b'{"status":}',
            "Malformed JSON document",
        )

    def test_invalid_utf8(self):
        self.assert_rejected(
            b'{"name":"\xff"}',
            "Invalid UTF-8 encoding",
        )

    def test_nan_constant(self):
        self.assert_rejected(
            b'{"value":NaN}',
            "Invalid JSON constant",
        )

    def test_infinity_constant(self):
        self.assert_rejected(
            b'{"value":Infinity}',
            "Invalid JSON constant",
        )

    def test_negative_infinity_constant(self):
        self.assert_rejected(
            b'{"value":-Infinity}',
            "Invalid JSON constant",
        )

    def test_empty_document(self):
        self.assert_rejected(
            b"",
            "Empty JSON document",
        )

    def test_non_bytes_input(self):
        self.assert_rejected(
            '{"status":"active"}',
            "JSON document must contain bytes",
        )

    def test_oversized_document(self):
        self.assert_rejected(
            b" " * (MAX_DOCUMENT_BYTES + 1),
            "JSON document exceeds size limit",
        )

    def test_array_root_rejected(self):
        self.assert_rejected(
            b'["active"]',
            "JSON root must be an object",
        )

    def test_null_root_rejected(self):
        self.assert_rejected(
            b"null",
            "JSON root must be an object",
        )

    def test_trailing_json_rejected(self):
        self.assert_rejected(
            b'{"role":"reviewer"}{"role":"admin"}',
            "Malformed JSON document",
        )


if __name__ == "__main__":
    unittest.main()
