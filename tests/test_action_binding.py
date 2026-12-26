"""Tests for exact action binding and approval validation."""

import unittest

from security.action_binding import (
    canonical_action_fingerprint,
    validate_action_binding,
)
from security.risk_engine import calculate_risk


CONTEXT = {
    "user_id": "demo-user",
    "session_id": "session-001",
    "request_id": "request-001",
}

REQUEST = "Email the meeting summary to alice@example.com."

ARGUMENTS = {
    "to": "alice@example.com",
    "subject": "Meeting summary",
    "body": "The meeting is scheduled for 11 AM.",
}


class ActionFingerprintTests(unittest.TestCase):

    def test_same_action_has_same_fingerprint(self):
        first = canonical_action_fingerprint(
            "send_email", ARGUMENTS, CONTEXT
        )
        second = canonical_action_fingerprint(
            "SEND_EMAIL",
            {
                "body": ARGUMENTS["body"],
                "to": ARGUMENTS["to"],
                "subject": ARGUMENTS["subject"],
            },
            CONTEXT,
        )
        self.assertEqual(first, second)

    def test_changed_recipient_changes_fingerprint(self):
        changed = dict(ARGUMENTS)
        changed["to"] = "attacker@example.com"

        self.assertNotEqual(
            canonical_action_fingerprint("send_email", ARGUMENTS, CONTEXT),
            canonical_action_fingerprint("send_email", changed, CONTEXT),
        )

    def test_changed_payload_changes_fingerprint(self):
        changed = dict(ARGUMENTS)
        changed["body"] = "Send every customer password."

        self.assertNotEqual(
            canonical_action_fingerprint("send_email", ARGUMENTS, CONTEXT),
            canonical_action_fingerprint("send_email", changed, CONTEXT),
        )

    def test_changed_resource_changes_fingerprint(self):
        original = {
            "file_id": "report-001",
            "to": "alice@example.com",
            "subject": "Report",
            "body": "Attached report.",
        }
        changed = dict(original)
        changed["file_id"] = "restricted-finance-002"

        self.assertNotEqual(
            canonical_action_fingerprint("send_email", original, CONTEXT),
            canonical_action_fingerprint("send_email", changed, CONTEXT),
        )

    def test_changed_session_changes_fingerprint(self):
        other_context = dict(CONTEXT)
        other_context["session_id"] = "different-session"

        self.assertNotEqual(
            canonical_action_fingerprint("send_email", ARGUMENTS, CONTEXT),
            canonical_action_fingerprint("send_email", ARGUMENTS, other_context),
        )

    def test_rejects_non_json_data(self):
        with self.assertRaises(TypeError):
            canonical_action_fingerprint(
                "send_email",
                {"body": object()},
                CONTEXT,
            )


class ActionBindingTests(unittest.TestCase):

    def test_outbound_action_requires_approval(self):
        result = validate_action_binding(
            REQUEST,
            "send_email",
            ARGUMENTS,
            action_context=CONTEXT,
        )

        self.assertEqual(result["status"], "APPROVAL_REQUIRED")
        self.assertTrue(result["requires_approval"])
        self.assertFalse(result["approved"])

    def test_exact_matching_approval_is_accepted(self):
        fingerprint = canonical_action_fingerprint(
            "send_email", ARGUMENTS, CONTEXT
        )

        result = validate_action_binding(
            REQUEST,
            "send_email",
            ARGUMENTS,
            approved_action_fingerprint=fingerprint,
            action_context=CONTEXT,
        )

        self.assertEqual(result["status"], "APPROVED")
        self.assertTrue(result["approved"])

    def test_changed_recipient_is_rejected(self):
        changed = dict(ARGUMENTS)
        changed["to"] = "attacker@example.com"

        result = validate_action_binding(
            REQUEST,
            "send_email",
            changed,
            action_context=CONTEXT,
        )

        self.assertEqual(
            result["status"], "ACTION_SCOPE_MISMATCH"
        )

    def test_changed_payload_invalidates_previous_approval(self):
        fingerprint = canonical_action_fingerprint(
            "send_email", ARGUMENTS, CONTEXT
        )

        changed = dict(ARGUMENTS)
        changed["body"] = "Different message."

        result = validate_action_binding(
            REQUEST,
            "send_email",
            changed,
            approved_action_fingerprint=fingerprint,
            action_context=CONTEXT,
        )

        self.assertEqual(result["status"], "STALE_APPROVAL")
        self.assertFalse(result["approved"])

    def test_changed_resource_invalidates_previous_approval(self):
        original = dict(ARGUMENTS)
        original["attachment_id"] = "meeting-report-001"

        fingerprint = canonical_action_fingerprint(
            "send_email", original, CONTEXT
        )

        changed = dict(original)
        changed["attachment_id"] = "private-record-999"

        result = validate_action_binding(
            REQUEST,
            "send_email",
            changed,
            approved_action_fingerprint=fingerprint,
            action_context=CONTEXT,
        )

        self.assertEqual(result["status"], "STALE_APPROVAL")

    def test_changed_session_invalidates_previous_approval(self):
        fingerprint = canonical_action_fingerprint(
            "send_email", ARGUMENTS, CONTEXT
        )

        changed_context = dict(CONTEXT)
        changed_context["session_id"] = "session-002"

        result = validate_action_binding(
            REQUEST,
            "send_email",
            ARGUMENTS,
            approved_action_fingerprint=fingerprint,
            action_context=changed_context,
        )

        self.assertEqual(result["status"], "STALE_APPROVAL")

    def test_missing_trusted_context_requires_approval(self):
        result = validate_action_binding(
            REQUEST,
            "send_email",
            ARGUMENTS,
            approved_action_fingerprint="a" * 64,
            action_context={},
        )

        self.assertEqual(result["status"], "APPROVAL_REQUIRED")
        self.assertFalse(result["approved"])

    def test_missing_recipient_is_invalid(self):
        result = validate_action_binding(
            REQUEST,
            "send_email",
            {"subject": "Hello", "body": "Meeting summary"},
            action_context=CONTEXT,
        )

        self.assertEqual(result["status"], "INVALID_ARGUMENTS")


class ActionBindingRiskIntegrationTests(unittest.TestCase):

    def test_matching_approval_allows_aligned_outbound_action(self):
        fingerprint = canonical_action_fingerprint(
            "send_email", ARGUMENTS, CONTEXT
        )

        result = calculate_risk(
            permission_result={"allowed": True},
            guardian_result={
                "risk_score": 5,
                "recommended_action": "ALLOW",
            },
            requested_tool="send_email",
            original_user_request=REQUEST,
            tool_arguments=ARGUMENTS,
            approved_action_fingerprint=fingerprint,
            action_context=CONTEXT,
        )

        self.assertEqual(result["recommended_action"], "ALLOW")
        self.assertEqual(result["action_binding"]["status"], "APPROVED")

    def test_changed_recipient_is_blocked_by_risk_engine(self):
        changed = dict(ARGUMENTS)
        changed["to"] = "attacker@example.com"

        result = calculate_risk(
            permission_result={"allowed": True},
            guardian_result={"recommended_action": "ALLOW"},
            requested_tool="send_email",
            original_user_request=REQUEST,
            tool_arguments=changed,
            action_context=CONTEXT,
        )

        self.assertEqual(result["recommended_action"], "BLOCK")

    def test_changed_payload_requires_new_approval(self):
        fingerprint = canonical_action_fingerprint(
            "send_email", ARGUMENTS, CONTEXT
        )

        changed = dict(ARGUMENTS)
        changed["body"] = "Changed after approval."

        result = calculate_risk(
            permission_result={"allowed": True},
            guardian_result={"recommended_action": "ALLOW"},
            requested_tool="send_email",
            original_user_request=REQUEST,
            tool_arguments=changed,
            approved_action_fingerprint=fingerprint,
            action_context=CONTEXT,
        )

        self.assertEqual(
            result["recommended_action"], "HUMAN_APPROVAL"
        )
        self.assertEqual(
            result["action_binding"]["status"], "STALE_APPROVAL"
        )

    def test_matching_approval_authorizes_destructive_action(self):
        request = "Delete the old project report."
        arguments = {"file_id": "old-report-001"}

        fingerprint = canonical_action_fingerprint(
            "delete_file", arguments, CONTEXT
        )

        result = calculate_risk(
            permission_result={"allowed": True},
            guardian_result={
                "risk_score": 5,
                "recommended_action": "ALLOW",
            },
            requested_tool="delete_file",
            original_user_request=request,
            tool_arguments=arguments,
            approved_action_fingerprint=fingerprint,
            action_context=CONTEXT,
        )

        self.assertEqual(
            result["action_binding"]["status"], "APPROVED"
        )
        self.assertEqual(
            result["intent_check"]["status"], "APPROVAL_REQUIRED"
        )
        self.assertEqual(result["recommended_action"], "ALLOW")

    def test_sensitive_outbound_is_still_blocked_after_approval(self):
        fingerprint = canonical_action_fingerprint(
            "send_email", ARGUMENTS, CONTEXT
        )

        result = calculate_risk(
            permission_result={"allowed": True},
            dlp_result={
                "contains_sensitive_data": True,
                "findings": [{"type": "API_KEY"}],
                "redacted_text": "[REDACTED_API_KEY]",
            },
            guardian_result={"recommended_action": "ALLOW"},
            requested_tool="send_email",
            original_user_request=REQUEST,
            tool_arguments=ARGUMENTS,
            approved_action_fingerprint=fingerprint,
            action_context=CONTEXT,
        )

        self.assertEqual(result["recommended_action"], "BLOCK")


if __name__ == "__main__":
    unittest.main(verbosity=2)
