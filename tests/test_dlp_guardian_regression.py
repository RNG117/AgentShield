import unittest

from security.dlp import scan_and_redact
from security.prompt_detector import detect_prompt_injection
from security.risk_engine import calculate_risk
from agent.guardian import analyze_context


class DLPGuardianRegressionTests(unittest.TestCase):

    def test_redaction_is_idempotent(self):
        original = "Password: SecretPass123"

        first = scan_and_redact(original)
        second = scan_and_redact(first["redacted_text"])

        self.assertTrue(first["contains_sensitive_data"])
        self.assertFalse(second["contains_sensitive_data"])
        self.assertEqual(
            first["redacted_text"],
            second["redacted_text"],
        )

    def test_sensitive_document_returns_redact(self):
        content = (
            "Customer email: customer@example.com; "
            "API Key: sk-example123456789; "
            "Password: SecretPass123"
        )

        prompt = detect_prompt_injection(content)
        dlp = scan_and_redact(content)

        guardian = analyze_context(
            user_request="Review this customer document",
            retrieved_content=content,
            requested_tool="read_file",
            prompt_detection=prompt,
            dlp_detection=dlp,
        )

        self.assertEqual(
            guardian["recommended_action"],
            "REDACT",
            msg=f"Guardian result: {guardian}",
        )

        risk = calculate_risk(
            prompt_result=prompt,
            dlp_result=dlp,
            permission_result={"allowed": True},
            guardian_result=guardian,
            requested_tool="read_file",
        )

        self.assertEqual(
            risk["recommended_action"],
            "REDACT",
            msg=f"Risk result: {risk}",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
