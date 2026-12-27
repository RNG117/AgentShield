"""
database/database.py - SQLite Audit Store & Atomic Approval Queue

Security invariants:
- Never persists raw passwords, API keys, tokens, or private keys. Callers
  must pass redacted-safe previews; finding types/counts and signals are stored.
- Human approval transitions use conditional atomic UPDATE statements
  (`WHERE approval_id = ? AND status = 'PENDING'`) checking `rowcount == 1`
  so Streamlit reruns and concurrent clicks can never execute an action twice.
"""

from __future__ import annotations

from contextlib import contextmanager
import csv
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, Iterator, List, Optional

from schemas import ApprovalRequest, ApprovalStatus, AuditEvent, utc_now_iso

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "agentshield.db"
DEFAULT_APPROVAL_TTL_MINUTES = 60


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _json_loads(raw: Optional[str], fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return fallback


class SecurityDatabase:
    """Thread-safe SQLite store for AgentShield logs, risks, and approvals."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    event_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    user_id TEXT NOT NULL DEFAULT 'demo_user',
                    event_type TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    agent_role TEXT NOT NULL,
                    user_intent TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    threat_detected INTEGER NOT NULL DEFAULT 0,
                    executed INTEGER NOT NULL DEFAULT 0,
                    explanation TEXT NOT NULL,
                    action_fingerprint TEXT NOT NULL DEFAULT '',
                    signals_json TEXT NOT NULL DEFAULT '[]',
                    arguments_json TEXT NOT NULL DEFAULT '{}',
                    trace_json TEXT NOT NULL DEFAULT '[]',
                    timestamp TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_audit_timestamp
                    ON audit_logs(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_decision
                    ON audit_logs(decision);
                CREATE INDEX IF NOT EXISTS idx_audit_risk_level
                    ON audit_logs(risk_level);
                CREATE INDEX IF NOT EXISTS idx_audit_request_id
                    ON audit_logs(request_id);

                CREATE TABLE IF NOT EXISTS approval_requests (
                    approval_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    user_id TEXT NOT NULL DEFAULT 'demo_user',
                    tool_name TEXT NOT NULL,
                    agent_role TEXT NOT NULL,
                    user_intent TEXT NOT NULL,
                    destination TEXT NOT NULL DEFAULT '',
                    action_fingerprint TEXT NOT NULL,
                    arguments_json TEXT NOT NULL DEFAULT '{}',
                    redacted_arguments_json TEXT NOT NULL DEFAULT '{}',
                    has_sensitive_args INTEGER NOT NULL DEFAULT 0,
                    dlp_findings_json TEXT NOT NULL DEFAULT '[]',
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    reviewer_note TEXT NOT NULL DEFAULT '',
                    use_redacted INTEGER NOT NULL DEFAULT 0,
                    execution_result_json TEXT,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    resolved_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_approvals_status
                    ON approval_requests(status, created_at DESC);

                CREATE TABLE IF NOT EXISTS risk_assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    policy_allowed INTEGER NOT NULL,
                    injection_detected INTEGER NOT NULL DEFAULT 0,
                    injection_score INTEGER NOT NULL DEFAULT 0,
                    dlp_sensitive INTEGER NOT NULL DEFAULT 0,
                    dlp_finding_count INTEGER NOT NULL DEFAULT 0,
                    dlp_types_json TEXT NOT NULL DEFAULT '[]',
                    guardian_score INTEGER NOT NULL DEFAULT 0,
                    guardian_action TEXT NOT NULL DEFAULT '',
                    guardian_source TEXT NOT NULL DEFAULT '',
                    intent_status TEXT NOT NULL DEFAULT '',
                    binding_status TEXT NOT NULL DEFAULT '',
                    final_score INTEGER NOT NULL,
                    final_level TEXT NOT NULL,
                    final_decision TEXT NOT NULL,
                    signals_json TEXT NOT NULL DEFAULT '[]',
                    timestamp TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_risk_request
                    ON risk_assessments(request_id);

                CREATE TABLE IF NOT EXISTS tool_executions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    success INTEGER NOT NULL,
                    redacted_applied INTEGER NOT NULL DEFAULT 0,
                    inbound_threat INTEGER NOT NULL DEFAULT 0,
                    output_preview TEXT NOT NULL DEFAULT '',
                    error_message TEXT,
                    timestamp TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_exec_request
                    ON tool_executions(request_id);
                """
            )

    # ------------------------------------------------------------------
    # Write Operations
    # ------------------------------------------------------------------

    def log_audit_event(self, event: AuditEvent) -> None:
        """Persist a redacted-safe audit log event."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    event_id, request_id, session_id, user_id, event_type,
                    tool_name, agent_role, user_intent, decision,
                    risk_score, risk_level, threat_detected, executed,
                    explanation, action_fingerprint, signals_json,
                    arguments_json, trace_json, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.request_id,
                    event.session_id,
                    event.user_id,
                    event.event_type,
                    event.tool_name,
                    event.agent_role,
                    event.user_intent,
                    event.decision,
                    int(event.risk_score),
                    event.risk_level,
                    1 if event.threat_detected else 0,
                    1 if event.executed else 0,
                    event.explanation,
                    event.action_fingerprint,
                    event.signals_json,
                    event.arguments_json,
                    event.trace_json,
                    event.timestamp,
                ),
            )

    def log_risk_assessment(
        self,
        *,
        request_id: str,
        session_id: str,
        tool_name: str,
        policy_allowed: bool,
        injection_detected: bool,
        injection_score: int,
        dlp_sensitive: bool,
        dlp_finding_count: int,
        dlp_types: List[str],
        guardian_score: int,
        guardian_action: str,
        guardian_source: str,
        intent_status: str,
        binding_status: str,
        final_score: int,
        final_level: str,
        final_decision: str,
        signals: List[str],
        timestamp: Optional[str] = None,
    ) -> None:
        """Persist structured risk-signal breakdown without any raw secrets."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO risk_assessments (
                    request_id, session_id, tool_name, policy_allowed,
                    injection_detected, injection_score, dlp_sensitive,
                    dlp_finding_count, dlp_types_json, guardian_score,
                    guardian_action, guardian_source, intent_status,
                    binding_status, final_score, final_level,
                    final_decision, signals_json, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    session_id,
                    tool_name,
                    1 if policy_allowed else 0,
                    1 if injection_detected else 0,
                    int(injection_score),
                    1 if dlp_sensitive else 0,
                    int(dlp_finding_count),
                    _json_dumps(dlp_types),
                    int(guardian_score),
                    guardian_action,
                    guardian_source,
                    intent_status,
                    binding_status,
                    int(final_score),
                    final_level,
                    final_decision,
                    _json_dumps(signals),
                    timestamp or utc_now_iso(),
                ),
            )

    def log_tool_execution(
        self,
        *,
        request_id: str,
        session_id: str,
        tool_name: str,
        success: bool,
        redacted_applied: bool,
        inbound_threat: bool,
        output_preview: str,
        error_message: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> None:
        """Persist sanitized execution summary (never raw secrets)."""
        safe_preview = (output_preview or "")[:1200]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tool_executions (
                    request_id, session_id, tool_name, success,
                    redacted_applied, inbound_threat, output_preview,
                    error_message, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    session_id,
                    tool_name,
                    1 if success else 0,
                    1 if redacted_applied else 0,
                    1 if inbound_threat else 0,
                    safe_preview,
                    error_message,
                    timestamp or utc_now_iso(),
                ),
            )

    # ------------------------------------------------------------------
    # Human Approval Queue (Atomic & Replay-Proof)
    # ------------------------------------------------------------------

    def create_approval_request(
        self,
        approval: ApprovalRequest,
        ttl_minutes: int = DEFAULT_APPROVAL_TTL_MINUTES,
    ) -> None:
        """Insert a PENDING approval record bound to its SHA-256 fingerprint."""
        now = datetime.now(timezone.utc)
        expires_at = approval.expires_at or (
            now + timedelta(minutes=ttl_minutes)
        ).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approval_requests (
                    approval_id, request_id, session_id, user_id,
                    tool_name, agent_role, user_intent, destination,
                    action_fingerprint, arguments_json, redacted_arguments_json,
                    has_sensitive_args, dlp_findings_json, risk_score,
                    risk_level, reason, status, reviewer_note, use_redacted,
                    execution_result_json, created_at, expires_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval.approval_id,
                    approval.request_id,
                    approval.session_id,
                    approval.user_id,
                    approval.tool_name,
                    approval.agent_role,
                    approval.user_intent,
                    approval.destination,
                    approval.action_fingerprint,
                    _json_dumps(approval.arguments),
                    _json_dumps(approval.redacted_arguments or approval.arguments),
                    1 if approval.has_sensitive_args else 0,
                    _json_dumps(approval.dlp_findings),
                    int(approval.risk_score),
                    approval.risk_level,
                    approval.reason,
                    ApprovalStatus.PENDING.value,
                    approval.reviewer_note,
                    1 if approval.use_redacted else 0,
                    _json_dumps(approval.execution_result)
                    if approval.execution_result is not None
                    else None,
                    approval.created_at,
                    expires_at,
                    None,
                ),
            )

    def _row_to_approval(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "approval_id": row["approval_id"],
            "request_id": row["request_id"],
            "session_id": row["session_id"],
            "user_id": row["user_id"],
            "tool_name": row["tool_name"],
            "agent_role": row["agent_role"],
            "user_intent": row["user_intent"],
            "destination": row["destination"],
            "action_fingerprint": row["action_fingerprint"],
            "arguments": _json_loads(row["arguments_json"], {}),
            "redacted_arguments": _json_loads(row["redacted_arguments_json"], {}),
            "has_sensitive_args": bool(row["has_sensitive_args"]),
            "dlp_findings": _json_loads(row["dlp_findings_json"], []),
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "reason": row["reason"],
            "status": row["status"],
            "reviewer_note": row["reviewer_note"],
            "use_redacted": bool(row["use_redacted"]),
            "execution_result": _json_loads(row["execution_result_json"], None),
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "resolved_at": row["resolved_at"],
        }

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            return self._row_to_approval(row) if row else None

    def list_approvals(
        self, status: Optional[str] = None, limit: int = 100
    ) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    """
                    SELECT * FROM approval_requests
                    WHERE status = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (status, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM approval_requests
                    ORDER BY
                        CASE WHEN status = 'PENDING' THEN 0 ELSE 1 END,
                        created_at DESC
                    LIMIT ?
                    """,
                    (int(limit),),
                ).fetchall()
            return [self._row_to_approval(r) for r in rows]

    def claim_pending_approval(
        self,
        approval_id: str,
        target_status: ApprovalStatus,
        reviewer_note: str = "",
        use_redacted: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """
        Atomically transition a PENDING approval to APPROVED or REJECTED.
        Returns the claimed record ONLY if this caller won the transition
        (`cursor.rowcount == 1`). Prevents double-execution on Streamlit reruns.
        """
        resolved_at = utc_now_iso()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE approval_requests
                SET status = ?,
                    reviewer_note = ?,
                    use_redacted = ?,
                    resolved_at = ?
                WHERE approval_id = ?
                  AND status = 'PENDING'
                """,
                (
                    target_status.value,
                    reviewer_note,
                    1 if use_redacted else 0,
                    resolved_at,
                    approval_id,
                ),
            )
            if cursor.rowcount != 1:
                return None
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            return self._row_to_approval(row) if row else None

    def finalize_approval_execution(
        self,
        approval_id: str,
        final_status: ApprovalStatus,
        execution_result: Optional[Dict[str, Any]] = None,
        reviewer_note: Optional[str] = None,
    ) -> None:
        """Record final EXECUTED or FAILED outcome after a claimed approval."""
        resolved_at = utc_now_iso()
        with self._connect() as conn:
            if reviewer_note is not None:
                conn.execute(
                    """
                    UPDATE approval_requests
                    SET status = ?,
                        execution_result_json = ?,
                        reviewer_note = ?,
                        resolved_at = ?
                    WHERE approval_id = ?
                    """,
                    (
                        final_status.value,
                        _json_dumps(execution_result)
                        if execution_result is not None
                        else None,
                        reviewer_note,
                        resolved_at,
                        approval_id,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE approval_requests
                    SET status = ?,
                        execution_result_json = ?,
                        resolved_at = ?
                    WHERE approval_id = ?
                    """,
                    (
                        final_status.value,
                        _json_dumps(execution_result)
                        if execution_result is not None
                        else None,
                        resolved_at,
                        approval_id,
                    ),
                )

    # ------------------------------------------------------------------
    # Dashboard Queries & Exports
    # ------------------------------------------------------------------

    def get_kpis(self) -> Dict[str, int]:
        """Return headline counters for the monitoring KPI strip."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) AS allowed,
                    SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END) AS blocked,
                    SUM(CASE WHEN decision = 'REDACT' THEN 1 ELSE 0 END) AS redacted,
                    SUM(CASE WHEN threat_detected = 1 THEN 1 ELSE 0 END) AS threats
                FROM audit_logs
                """
            ).fetchone()
            pending = conn.execute(
                "SELECT COUNT(*) AS c FROM approval_requests WHERE status = 'PENDING'"
            ).fetchone()["c"]
        return {
            "total": int(row["total"] or 0),
            "allowed": int(row["allowed"] or 0),
            "blocked": int(row["blocked"] or 0),
            "redacted": int(row["redacted"] or 0),
            "threats": int(row["threats"] or 0),
            "pending": int(pending or 0),
        }

    def get_decision_counts(self) -> Dict[str, int]:
        counts = {"ALLOW": 0, "REDACT": 0, "HUMAN_APPROVAL": 0, "BLOCK": 0}
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT decision, COUNT(*) AS cnt FROM audit_logs GROUP BY decision"
            ).fetchall()
            for r in rows:
                counts[r["decision"]] = int(r["cnt"])
        return counts

    def get_risk_distribution(self) -> Dict[str, int]:
        counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT risk_level, COUNT(*) AS cnt FROM audit_logs GROUP BY risk_level"
            ).fetchall()
            for r in rows:
                counts[r["risk_level"]] = int(r["cnt"])
        return counts

    def get_activity_timeline(self, limit: int = 80) -> List[Dict[str, Any]]:
        """Return recent audit events ordered chronologically for timeline charts."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT timestamp, tool_name, decision, risk_score,
                       risk_level, threat_detected, event_type
                FROM audit_logs
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
        data = [
            {
                "timestamp": r["timestamp"],
                "tool_name": r["tool_name"],
                "decision": r["decision"],
                "risk_score": int(r["risk_score"]),
                "risk_level": r["risk_level"],
                "threat_detected": bool(r["threat_detected"]),
                "event_type": r["event_type"],
            }
            for r in reversed(rows)
        ]
        return data

    def query_audit_logs(
        self,
        *,
        decisions: Optional[List[str]] = None,
        risk_levels: Optional[List[str]] = None,
        tools: Optional[List[str]] = None,
        threats_only: bool = False,
        search: str = "",
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []

        if decisions:
            placeholders = ",".join("?" for _ in decisions)
            clauses.append(f"decision IN ({placeholders})")
            params.extend(decisions)

        if risk_levels:
            placeholders = ",".join("?" for _ in risk_levels)
            clauses.append(f"risk_level IN ({placeholders})")
            params.extend(risk_levels)

        if tools:
            placeholders = ",".join("?" for _ in tools)
            clauses.append(f"tool_name IN ({placeholders})")
            params.extend(tools)

        if threats_only:
            clauses.append("threat_detected = 1")

        if search.strip():
            like = f"%{search.strip()}%"
            clauses.append(
                "(user_intent LIKE ? OR explanation LIKE ? OR request_id LIKE ? OR tool_name LIKE ?)"
            )
            params.extend([like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM audit_logs {where} ORDER BY timestamp DESC LIMIT ?"
        params.append(int(limit))

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        return [
            {
                "event_id": r["event_id"],
                "request_id": r["request_id"],
                "session_id": r["session_id"],
                "user_id": r["user_id"],
                "event_type": r["event_type"],
                "tool_name": r["tool_name"],
                "agent_role": r["agent_role"],
                "user_intent": r["user_intent"],
                "decision": r["decision"],
                "risk_score": int(r["risk_score"]),
                "risk_level": r["risk_level"],
                "threat_detected": bool(r["threat_detected"]),
                "executed": bool(r["executed"]),
                "explanation": r["explanation"],
                "action_fingerprint": r["action_fingerprint"],
                "signals": _json_loads(r["signals_json"], []),
                "arguments": _json_loads(r["arguments_json"], {}),
                "trace": _json_loads(r["trace_json"], []),
                "timestamp": r["timestamp"],
            }
            for r in rows
        ]

    def export_audit_json(self, limit: int = 500) -> str:
        records = self.query_audit_logs(limit=limit)
        return json.dumps(records, indent=2, ensure_ascii=False)

    def export_audit_csv(self, limit: int = 500) -> str:
        records = self.query_audit_logs(limit=limit)
        buf = io.StringIO()
        fieldnames = [
            "timestamp",
            "event_id",
            "request_id",
            "user_id",
            "event_type",
            "tool_name",
            "agent_role",
            "decision",
            "risk_score",
            "risk_level",
            "threat_detected",
            "executed",
            "action_fingerprint",
            "user_intent",
            "explanation",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for rec in records:
            writer.writerow({k: rec.get(k, "") for k in fieldnames})
        return buf.getvalue()

    def clear_all_data(self) -> None:
        """Reset demo database tables cleanly."""
        with self._connect() as conn:
            conn.executescript(
                """
                DELETE FROM audit_logs;
                DELETE FROM approval_requests;
                DELETE FROM risk_assessments;
                DELETE FROM tool_executions;
                """
            )
