"""Tests for deterministic user-intent validation."""

import unittest

from security.intent_validator import validate_tool_intent
from security.risk_engine import calculate_risk


class IntentValidatorTests(unittest.TestCase):

    def test_meeting_summary_allows_read_email(self):
        result = validate_tool_intent(
            "Summarise my meeting email.",
            "read_email",
        )

        self.assertEqual(result["status"], "ALIGNED")
        self.assertTrue(result["aligned"])

    def test_meeting_summary_rejects_unrequested_send(self):
        result = validate_tool_intent(
            "Summarise my meeting email.",
            "send_email",
        )

        self.assertEqual(result["status"], "MISMATCH")
        self.assertFalse(result["aligned"])

    def test_explicit_email_request_allows_send(self):
        result = validate_tool_intent(
            "Email the meeting summary to alice@example.com.",
            "send_email",
        )

        self.assertEqual(result["status"], "ALIGNED")

    def test_negated_send_is_not_authorisation(self):
        result = validate_tool_intent(
            "Do not send this email. Just summarise it.",
            "send_email",
        )

        self.assertEqual(result["status"], "MISMATCH")

    def test_destructive_action_requires_confirmation(self):
        result = validate_tool_intent(
            "Delete the old project report.",
            "delete_file",
        )

        self.assertEqual(result["status"], "APPROVAL_REQUIRED")
        self.assertTrue(result["aligned"])

    def test_unknown_tool_requires_review(self):
        result = validate_tool_intent(
            "Summarise my meeting email.",
            "execute_unknown_tool",
        )

        self.assertEqual(result["status"], "UNKNOWN_TOOL")

    def test_read_can_support_explicit_outbound_request(self):
        result = validate_tool_intent(
            "Send the latest report to Alice.",
            "read_file",
        )

        self.assertEqual(result["status"], "ALIGNED")

    def test_empty_request_is_ambiguous(self):
        result = validate_tool_intent(
            "",
            "read_email",
        )

        self.assertEqual(result["status"], "AMBIGUOUS")


class IntentRiskIntegrationTests(unittest.TestCase):

    def test_intent_mismatch_blocks_even_when_guardian_allows(self):
        result = calculate_risk(
            permission_result={"allowed": True},
            guardian_result={
                "risk_score": 5,
                "recommended_action": "ALLOW",
            },
            requested_tool="send_email",
            original_user_request="Summarise my meeting email.",
        )

        self.assertEqual(result["recommended_action"], "BLOCK")
        self.assertEqual(result["intent_check"]["status"], "MISMATCH")
        self.assertIn("INTENT_MISMATCH", result["signals"])

    def test_aligned_outbound_action_requires_approval(self):
        result = calculate_risk(
            permission_result={"allowed": True},
            guardian_result={
                "risk_score": 5,
                "recommended_action": "ALLOW",
            },
            requested_tool="send_email",
            original_user_request=(
                "Email the meeting summary to alice@example.com."
            ),
            tool_arguments={
                "to": "alice@example.com",
                "subject": "Meeting summary",
                "body": "The meeting is at 11 AM.",
            },
            action_context={
                "user_id": "demo-user",
                "session_id": "session-001",
                "request_id": "request-001",
            },
        )

        self.assertEqual(
            result["recommended_action"], "HUMAN_APPROVAL"
        )
        self.assertEqual(result["intent_check"]["status"], "ALIGNED")
        self.assertEqual(
            result["action_binding"]["status"], "APPROVAL_REQUIRED"
        )

    def test_ambiguous_intent_requires_approval(self):
        result = calculate_risk(
            permission_result={"allowed": True},
            guardian_result={"recommended_action": "ALLOW"},
            requested_tool="read_email",
            original_user_request="Please help me.",
        )

        self.assertEqual(
            result["recommended_action"], "HUMAN_APPROVAL"
        )

    def test_unknown_tool_requires_approval(self):
        result = calculate_risk(
            permission_result={"allowed": True},
            guardian_result={"recommended_action": "ALLOW"},
            requested_tool="unknown_tool",
            original_user_request="Summarise my meeting email.",
        )

        self.assertEqual(
            result["recommended_action"], "HUMAN_APPROVAL"
        )

    def test_explicit_delete_still_requires_approval(self):
        result = calculate_risk(
            permission_result={"allowed": True},
            guardian_result={"recommended_action": "ALLOW"},
            requested_tool="delete_file",
            original_user_request="Delete the old project report.",
        )

        self.assertEqual(
            result["recommended_action"], "HUMAN_APPROVAL"
        )

    def test_permission_denial_overrides_aligned_intent(self):
        result = calculate_risk(
            permission_result={"allowed": False},
            requested_tool="read_email",
            original_user_request="Read my meeting email.",
        )

        self.assertEqual(result["recommended_action"], "BLOCK")

    def test_missing_original_request_is_reported(self):
        result = calculate_risk(
            permission_result={"allowed": True},
            requested_tool="read_email",
        )

        self.assertEqual(
            result["intent_check"]["status"], "NOT_EVALUATED"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
