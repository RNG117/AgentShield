import unittest

from security.dlp import scan_and_redact_object


class StructuredPayloadDLPTests(unittest.TestCase):

    def test_redacts_nested_tool_arguments(self):
        payload = {
            "to": "customer@example.com",
            "subject": "Account update",
            "body": "Password: SecretPass123",
            "metadata": {
                "api_key": "sk-example123456789",
                "notes": ["Phone: 9876543210", "Normal text"],
            },
        }

        result = scan_and_redact_object(payload)
        safe = result["redacted_value"]

        self.assertTrue(result["contains_sensitive_data"])
        self.assertNotIn("customer@example.com", str(safe))
        self.assertNotIn("SecretPass123", str(safe))
        self.assertNotIn("sk-example123456789", str(safe))
        self.assertNotIn("9876543210", str(safe))

    def test_preserves_benign_nested_data(self):
        payload = {
            "subject": "Project meeting",
            "attendees": ["Alice", "Bob"],
            "details": {"time": "11:00 AM"},
        }

        result = scan_and_redact_object(payload)

        self.assertFalse(result["contains_sensitive_data"])
        self.assertEqual(result["redacted_value"], payload)

    def test_aggregates_findings(self):
        payload = {
            "first": "Email: first@example.com",
            "second": "Email: second@example.com",
        }

        result = scan_and_redact_object(payload)

        findings = {
            finding["type"]: finding["count"]
            for finding in result["findings"]
        }

        self.assertEqual(findings["EMAIL"], 2)

    def test_rejects_excessive_nesting(self):
        payload = {"a": {"b": {"c": {"d": "Normal text"}}}}

        with self.assertRaises(ValueError):
            scan_and_redact_object(payload, max_depth=2)

    def test_rejects_unsupported_values(self):
        with self.assertRaises(TypeError):
            scan_and_redact_object({"bad": object()})


if __name__ == "__main__":
    unittest.main(verbosity=2)
