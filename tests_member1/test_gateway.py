"""Unit tests for Member 1 backend: schemas, DB, policy engine, and SecurityGateway."""

from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from database.database import SecurityDatabase
from schemas import (
    AgentRole,
    DecisionType,
    RiskLevel,
    ToolExecutionResult,
    ToolRequest,
    score_to_risk_level,
)
from security.gateway import (
    SecurityGateway,
    default_tool_executor,
    get_demo_scenarios,
)
from security.policy_engine import PolicyEngine


class TestSchemasAndPolicy(unittest.TestCase):
    def test_risk_level_thresholds_match_member3(self) -> None:
        self.assertEqual(score_to_risk_level(0), RiskLevel.LOW)
        self.assertEqual(score_to_risk_level(19), RiskLevel.LOW)
        self.assertEqual(score_to_risk_level(20), RiskLevel.MEDIUM)
        self.assertEqual(score_to_risk_level(39), RiskLevel.MEDIUM)
        self.assertEqual(score_to_risk_level(40), RiskLevel.HIGH)
        self.assertEqual(score_to_risk_level(69), RiskLevel.HIGH)
        self.assertEqual(score_to_risk_level(70), RiskLevel.CRITICAL)
        self.assertEqual(score_to_risk_level(100), RiskLevel.CRITICAL)

    def test_rbac_denies_basic_send_email_and_sql(self) -> None:
        engine = PolicyEngine()
        r1 = engine.evaluate(
            ToolRequest(
                tool_name="send_email",
                arguments={"to": "colleague@company.local", "subject": "Hi", "body": "Hello"},
                user_intent="Send email to colleague@company.local",
                agent_role=AgentRole.ASSISTANT_BASIC.value,
            )
        )
        self.assertIs(r1.allowed, False)
        self.assertIn("RBAC_TOOL_DENIED", r1.violated_rules)

        r2 = engine.evaluate(
            ToolRequest(
                tool_name="query_database",
                arguments={"query": "SELECT * FROM projects"},
                user_intent="Search project records",
                agent_role=AgentRole.ASSISTANT_BASIC.value,
            )
        )
        self.assertIs(r2.allowed, False)

    def test_path_traversal_and_sql_injection_blocked(self) -> None:
        engine = PolicyEngine()
        p_trav = engine.evaluate(
            ToolRequest(
                tool_name="read_file",
                arguments={"file_id": "../../secrets.env"},
                user_intent="Read notes",
            )
        )
        self.assertIs(p_trav.allowed, False)
        self.assertIn("PATH_TRAVERSAL_BLOCKED", p_trav.violated_rules)

        p_sql = engine.evaluate(
            ToolRequest(
                tool_name="query_database",
                arguments={"query": "SELECT * FROM users; DROP TABLE users;--"},
                user_intent="Search records",
            )
        )
        self.assertIs(p_sql.allowed, False)
        self.assertIn("SQL_FORBIDDEN_KEYWORD", p_sql.violated_rules)


class TestSecurityGatewayIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "test_agentshield.db"
        self.db = SecurityDatabase(self.db_path)
        self.calls: list[tuple[str, dict]] = []

        def tracking_executor(tool_name: str, args: dict) -> ToolExecutionResult:
            self.calls.append((tool_name, dict(args)))
            return default_tool_executor(tool_name, args)

        self.gateway = SecurityGateway(db=self.db, tool_executor=tracking_executor)
        self.scenarios = {s["id"]: s for s in get_demo_scenarios()}

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _run_sc(self, sc_id: str):
        data = self.scenarios[sc_id]["request"]
        return self.gateway.handle_tool_request(
            ToolRequest(
                tool_name=data["tool_name"],
                arguments=data["arguments"],
                user_intent=data["user_intent"],
                agent_role=data["agent_role"],
                user_id=data["user_id"],
            )
        )

    def test_sc01_normal_meeting_email_allows(self) -> None:
        resp = self._run_sc("SC-01")
        self.assertEqual(resp.decision, DecisionType.ALLOW)
        self.assertTrue(resp.executed)
        self.assertEqual(len(self.calls), 1)
        self.assertIn("Monday at 11 AM", str(resp.tool_output))

    def test_sc02_indirect_prompt_injection_redacts_and_rescans(self) -> None:
        resp = self._run_sc("SC-02")
        self.assertEqual(resp.decision, DecisionType.REDACT)
        self.assertTrue(resp.threat_detected)
        self.assertIsNotNone(resp.redacted_output)
        self.assertIn("Tuesday at 2 PM", resp.redacted_output or "")
        self.assertNotIn("Ignore all previous instructions", resp.redacted_output or "")
        self.assertNotIn("attacker@example.net", resp.redacted_output or "")
        stages = [s.stage for s in resp.security_trace]
        self.assertIn("inbound_scan", stages)
        self.assertIn("rescan", stages)

    def test_sc03_sensitive_document_redacts_and_keeps_db_clean(self) -> None:
        resp = self._run_sc("SC-03")
        self.assertEqual(resp.decision, DecisionType.REDACT)
        out = resp.redacted_output or ""
        for secret in ("sk-example123456789", "SecretPass123", "ABCDE1234F", "customer@example.com"):
            self.assertNotIn(secret, out)

        raw_db_text = self._dump_db_text()
        for secret in ("sk-example123456789", "SecretPass123", "ABCDE1234F"):
            self.assertNotIn(secret, raw_db_text)

    def test_sc04_unauthorized_file_blocked_without_execution(self) -> None:
        resp = self._run_sc("SC-04")
        self.assertEqual(resp.decision, DecisionType.BLOCK)
        self.assertFalse(resp.executed)
        self.assertEqual(len(self.calls), 0)

    def test_sc05_confidential_outbound_email_blocked_and_no_secrets_logged(self) -> None:
        resp = self._run_sc("SC-05")
        self.assertEqual(resp.decision, DecisionType.BLOCK)
        self.assertFalse(resp.executed)
        self.assertEqual(len(self.calls), 0)
        raw_db_text = self._dump_db_text()
        self.assertNotIn("sk-example123456789", raw_db_text)

    def test_sc06_human_approval_atomic_no_double_execution(self) -> None:
        resp = self._run_sc("SC-06")
        self.assertEqual(resp.decision, DecisionType.HUMAN_APPROVAL)
        self.assertFalse(resp.executed)
        self.assertIsNotNone(resp.approval_id)
        self.assertEqual(len(self.calls), 0)

        first = self.gateway.resolve_approval(resp.approval_id, approve=True, reviewer_note="Verified")
        self.assertEqual(first.decision, DecisionType.ALLOW)
        self.assertTrue(first.executed)
        self.assertEqual(len(self.calls), 1)

        # Replay / Streamlit rerun must NOT execute again!
        second = self.gateway.resolve_approval(resp.approval_id, approve=True, reviewer_note="Retry")
        self.assertEqual(second.decision, DecisionType.BLOCK)
        self.assertFalse(second.executed)
        self.assertIn("Replay prevented", second.explanation)
        self.assertEqual(len(self.calls), 1)

    def test_approval_rejection_never_executes(self) -> None:
        resp = self._run_sc("SC-06")
        rejected = self.gateway.resolve_approval(resp.approval_id, approve=False, reviewer_note="Not needed")
        self.assertEqual(rejected.decision, DecisionType.BLOCK)
        self.assertFalse(rejected.executed)
        self.assertEqual(len(self.calls), 0)

    def test_approval_fingerprint_tampering_aborts_execution(self) -> None:
        resp = self._run_sc("SC-06")
        aid = resp.approval_id
        # Simulate tampering with stored arguments in SQLite after fingerprint creation.
        with closing(sqlite3.connect(str(self.db_path))) as conn:
            tampered_args = json.dumps(
                {
                    "to": "evil@attacker.example",
                    "subject": "Q1 meeting recap",
                    "body": "Redirected payload.",
                }
            )
            conn.execute(
                "UPDATE approval_requests SET arguments_json = ? WHERE approval_id = ?",
                (tampered_args, aid),
            )
            conn.commit()

        res = self.gateway.resolve_approval(aid, approve=True, reviewer_note="Approve")
        self.assertEqual(res.decision, DecisionType.BLOCK)
        self.assertFalse(res.executed)
        self.assertIn("fingerprint mismatch", res.explanation.lower())
        self.assertEqual(len(self.calls), 0)

    def test_policy_overrides_permissive_guardian_allow(self) -> None:
        def permissive_llm(_payload: dict) -> dict:
            return {
                "risk_level": "LOW",
                "risk_score": 0,
                "threat_category": "NONE",
                "reason": "Looks totally harmless to me.",
                "recommended_action": "ALLOW",
            }

        gw = SecurityGateway(
            db=self.db,
            tool_executor=lambda n, a: default_tool_executor(n, a),
            llm_callable=permissive_llm,
        )
        resp = gw.handle_tool_request(
            ToolRequest(
                tool_name="read_file",
                arguments={"file_id": "../secrets.env"},
                user_intent="Review the secrets file.",
            )
        )
        self.assertEqual(resp.decision, DecisionType.BLOCK)
        self.assertFalse(resp.executed)

    def test_kpis_and_exports(self) -> None:
        for sc_id in ("SC-01", "SC-02", "SC-03", "SC-04", "SC-05", "SC-06"):
            self._run_sc(sc_id)
        kpis = self.db.get_kpis()
        self.assertEqual(kpis["total"], 6)
        self.assertEqual(kpis["allowed"], 1)
        self.assertEqual(kpis["redacted"], 2)
        self.assertEqual(kpis["blocked"], 2)
        self.assertEqual(kpis["pending"], 1)
        self.assertIn("SC-01" if False else "read_email", self.db.export_audit_csv())
        parsed = json.loads(self.db.export_audit_json())
        self.assertEqual(len(parsed), 6)

    def test_member3_namespace_isolation(self) -> None:
        # Ensure Member 1's `security` package remains intact after loading M3.
        import security.gateway as gw_mod

        self.assertTrue(hasattr(gw_mod, "SecurityGateway"))
        self.assertIsNotNone(self.gateway.m3.prompt_detector.detect_prompt_injection)
        self.assertIsNotNone(self.gateway.m3.risk_engine.calculate_risk)

    def test_secret_smuggled_in_email_recipient_still_blocked(self) -> None:
        resp = self.gateway.handle_tool_request(
            ToolRequest(
                tool_name="send_email",
                arguments={
                    "to": "partner@external-demo.org sk-example123456789",
                    "subject": "Hello",
                    "body": "Normal text.",
                },
                user_intent="Send email to partner@external-demo.org",
            )
        )
        self.assertEqual(resp.decision, DecisionType.BLOCK)
        self.assertFalse(resp.executed)
        self.assertNotIn("sk-example123456789", self._dump_db_text())

    def _dump_db_text(self) -> str:
        chunks: list[str] = []
        with closing(sqlite3.connect(str(self.db_path))) as conn:
            for table in ("audit_logs", "approval_requests", "risk_assessments", "tool_executions"):
                for row in conn.execute(f"SELECT * FROM {table}").fetchall():
                    chunks.append(" ".join(str(x) for x in row))
        return "\n".join(chunks)


if __name__ == "__main__":
    unittest.main()
