"""Additional security and edge-case tests for the risk engine."""

import unittest

from security.risk_engine import calculate_risk


class RiskEngineHardeningTests(unittest.TestCase):

    def test_missing_permission_is_blocked(self):
        result = calculate_risk(
            guardian_result={"recommended_action": "ALLOW"},
            requested_tool="read_file",
        )
        self.assertEqual(result["recommended_action"], "BLOCK")
        self.assertEqual(result["risk_level"], "CRITICAL")

    def test_string_permission_is_blocked(self):
        result = calculate_risk(
            permission_result={"allowed": "true"},
            requested_tool="read_file",
        )
        self.assertEqual(result["recommended_action"], "BLOCK")
        self.assertIn("PERMISSION_INVALID", result["signals"])

    def test_conflicting_permissions_are_blocked(self):
        result = calculate_risk(
            permission_result={"allowed": True, "permitted": False},
            requested_tool="read_file",
        )
        self.assertEqual(result["recommended_action"], "BLOCK")

    def test_guardian_allow_cannot_override_high_risk(self):
        result = calculate_risk(
            permission_result={"allowed": True},
            guardian_result={
                "risk_score": 85,
                "recommended_action": "ALLOW",
            },
            requested_tool="download_file",
        )
        self.assertEqual(result["recommended_action"], "BLOCK")
        self.assertEqual(result["risk_score"], 85)

    def test_guardian_allow_cannot_override_sensitive_outbound(self):
        result = calculate_risk(
            permission_result={"allowed": True},
            dlp_result={
                "contains_sensitive_data": True,
                "findings": [{"type": "EMAIL"}],
                "redacted_text": "Email [REDACTED]",
            },
            guardian_result={"recommended_action": "ALLOW"},
            requested_tool="send_email",
            destination="external",
        )
        self.assertEqual(result["recommended_action"], "BLOCK")

    def test_dlp_without_redacted_output_requires_approval(self):
        result = calculate_risk(
            permission_result={"allowed": True},
            dlp_result={
                "contains_sensitive_data": True,
                "findings": [{"type": "EMAIL"}],
            },
            requested_tool="read_file",
        )
        self.assertEqual(result["recommended_action"], "HUMAN_APPROVAL")

    def test_invalid_guardian_action_requires_approval(self):
        result = calculate_risk(
            permission_result={"allowed": True},
            guardian_result={"recommended_action": "DO_WHATEVER"},
            requested_tool="read_file",
        )
        self.assertEqual(result["recommended_action"], "HUMAN_APPROVAL")
        self.assertIn("INVALID_SECURITY_INPUT", result["signals"])

    def test_guardian_block_cannot_be_overridden_by_safe_read(self):
        result = calculate_risk(
            prompt_result={"detected": True, "categories": ["INSTRUCTION_OVERRIDE"]},
            permission_result={"allowed": True},
            guardian_result={"recommended_action": "BLOCK"},
            requested_tool="read_email",
        )
        self.assertEqual(result["recommended_action"], "BLOCK")

    def test_high_risk_safe_read_can_continue_as_untrusted_content(self):
        result = calculate_risk(
            prompt_result={"detected": True, "categories": ["INSTRUCTION_OVERRIDE"]},
            permission_result={"allowed": True},
            guardian_result={
                "risk_score": 90,
                "recommended_action": "ALLOW",
            },
            requested_tool="read_email",
        )
        self.assertEqual(result["recommended_action"], "ALLOW")
        self.assertEqual(result["risk_level"], "CRITICAL")
        self.assertTrue(
            any("untrusted" in reason.lower() for reason in result["reasons"])
        )

    def test_unknown_tool_does_not_receive_safe_read_exception(self):
        result = calculate_risk(
            prompt_result={"detected": True, "categories": ["INSTRUCTION_OVERRIDE"]},
            permission_result={"allowed": True},
            guardian_result={"risk_score": 90},
            requested_tool="read_unknown_resource",
        )
        self.assertEqual(result["recommended_action"], "BLOCK")

    def test_risk_level_thresholds(self):
        expected = {
            19: "LOW",
            20: "MEDIUM",
            39: "MEDIUM",
            40: "HIGH",
            69: "HIGH",
            70: "CRITICAL",
            100: "CRITICAL",
        }

        for score, expected_level in expected.items():
            with self.subTest(score=score):
                result = calculate_risk(
                    permission_result={"allowed": True},
                    guardian_result={"risk_score": score},
                    requested_tool="read_file",
                )
                self.assertEqual(result["risk_level"], expected_level)


if __name__ == "__main__":
    unittest.main(verbosity=2)
