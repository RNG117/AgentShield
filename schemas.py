"""
schemas.py - Shared Data Contracts for AgentShield

Owner: Member 1 (Backend, Security Gateway & Dashboard Integration)
Shared with: Member 2 (AI Agent & Tools), Member 3 (Detection, DLP & AI Guardian)

IMPORTANT:
- Do NOT break or rename existing fields without notifying all team members.
- Uses only Python standard library so all modules can import it with zero setup.
- Risk-level thresholds match Member 3's security/risk_engine.py:
    0-19: LOW | 20-39: MEDIUM | 40-69: HIGH | 70-100: CRITICAL
- All models provide `to_dict()` for SQLite logging and Streamlit display.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str = "req") -> str:
    """Generate a short unique identifier (e.g. req_8f3a1c2b9e4d)."""
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


# ---------------------------------------------------------------------------
# Enums (Standard Constants Shared Across the Whole Project)
# ---------------------------------------------------------------------------

class DecisionType(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REDACT = "REDACT"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"


class RiskLevel(str, Enum):
    LOW = "LOW"            # 0 - 19
    MEDIUM = "MEDIUM"      # 20 - 39
    HIGH = "HIGH"          # 40 - 69
    CRITICAL = "CRITICAL"  # 70 - 100


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"


class AgentRole(str, Enum):
    ASSISTANT_BASIC = "assistant_basic"      # Non-sensitive reads only
    ASSISTANT_SUPPORT = "assistant_support"  # Reads + limited DB query + outbound with checks
    ASSISTANT_ADMIN = "assistant_admin"      # Broader access (still enforced by DLP & policies)


class ToolName(str, Enum):
    READ_EMAIL = "read_email"
    READ_DOCUMENT = "read_document"
    READ_FILE = "read_file"
    QUERY_DATABASE = "query_database"
    SEND_EMAIL = "send_email"
    SEARCH_WEB = "search_web"


def score_to_risk_level(score: int) -> RiskLevel:
    """Map a 0-100 numeric risk score to Member 3's standard RiskLevel bands."""
    if score >= 70:
        return RiskLevel.CRITICAL
    if score >= 40:
        return RiskLevel.HIGH
    if score >= 20:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


# ---------------------------------------------------------------------------
# 1. Agent -> Gateway Request Contract (Member 2 creates, Member 1 receives)
# ---------------------------------------------------------------------------

@dataclass
class ToolRequest:
    """
    Every time the AI agent wants to execute a tool, Member 2 builds a
    ToolRequest and passes it to `gateway.handle_tool_request(request)`.
    """
    tool_name: str
    arguments: Dict[str, Any]
    user_intent: str
    agent_role: str = AgentRole.ASSISTANT_SUPPORT.value
    user_id: str = "demo_user"
    session_id: str = field(default_factory=lambda: new_id("sess"))
    request_id: str = field(default_factory=lambda: new_id("req"))
    context: Dict[str, Any] = field(default_factory=dict)
    # Optional: untrusted content already retrieved by the agent in this turn
    untrusted_content: str = ""
    timestamp: str = field(default_factory=utc_now_iso)

    def action_context(self) -> Dict[str, str]:
        """Return the exact scoping dict required by Member 3's action_binding."""
        return {
            "user_id": str(self.user_id),
            "session_id": str(self.session_id),
            "request_id": str(self.request_id),
        }

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# 2. Tool Execution Contract (Member 2 returns this to Member 1's Gateway)
# ---------------------------------------------------------------------------

@dataclass
class ToolExecutionResult:
    """Standard return value from any simulated tool executor."""
    tool_name: str
    success: bool
    output: Any = None
    error: Optional[str] = None
    # True for emails, documents, web results that may contain prompt injections
    is_untrusted_source: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# 3. Security Check Reports (Policy = Member 1; Injection/DLP/Guardian = Member 3)
# ---------------------------------------------------------------------------

@dataclass
class PolicyResult:
    """Output of deterministic RBAC & policy engine (security/policy_engine.py)."""
    allowed: bool
    reason: str
    violated_rules: List[str] = field(default_factory=list)
    requires_approval: bool = False
    risk_score: int = 0
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class InjectionReport:
    """Normalized adapter view over Member 3's detect_prompt_injection()."""
    detected: bool
    risk_score: int = 0  # 0 - 100
    findings: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)
    matches: Dict[str, int] = field(default_factory=dict)
    has_hidden_unicode: bool = False
    sanitized_text: Optional[str] = None
    confidence: float = 0.0
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DLPReport:
    """Normalized adapter view over Member 3's scan_and_redact() / object variant."""
    sensitive_found: bool
    categories: List[str] = field(default_factory=list)
    matches_count: int = 0
    risk_score: int = 0  # 0 - 100
    redacted_text: str = ""
    findings: List[Dict[str, Any]] = field(default_factory=list)
    affected_paths: List[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class GuardianReport:
    """
    Normalized adapter view over Member 3's agent.guardian.analyze_context().
    NOTE: Guardian RECOMMENDS only. It never executes or bypasses policy_engine.
    """
    risk_score: int  # 0 - 100
    recommended_action: DecisionType
    intent_aligned: bool
    explanation: str
    threat_category: str = "NONE"
    risk_factors: List[str] = field(default_factory=list)
    used_llm: bool = False
    source: str = "deterministic_fallback"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["recommended_action"] = (
            self.recommended_action.value
            if isinstance(self.recommended_action, DecisionType)
            else self.recommended_action
        )
        return data


# ---------------------------------------------------------------------------
# 4. Security Trace & Final Gateway Response (Member 1 returns to Member 2 / UI)
# ---------------------------------------------------------------------------

@dataclass
class TraceStep:
    """One step in the Gateway's inspectable decision pipeline."""
    stage: str      # policy | fingerprint | injection | dlp | guardian | risk_engine | decision | execution | inbound_scan | rescan
    status: str     # PASS | WARN | FAIL | SKIPPED | EXECUTED | PAUSED | REDACTED
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class GatewayResponse:
    """
    Final structured decision returned by `gateway.handle_tool_request(request)`.
    Member 2's AI Agent & Chat UI use this to display results to the user.
    """
    request_id: str
    session_id: str
    tool_name: str
    decision: DecisionType
    risk_score: int  # 0 - 100
    risk_level: RiskLevel
    explanation: str
    executed: bool = False
    tool_output: Any = None
    redacted_output: Optional[str] = None
    approval_id: Optional[str] = None
    action_fingerprint: Optional[str] = None
    threat_detected: bool = False
    security_trace: List[TraceStep] = field(default_factory=list)
    policy_result: Optional[PolicyResult] = None
    injection_report: Optional[InjectionReport] = None
    dlp_report: Optional[DLPReport] = None
    guardian_report: Optional[GuardianReport] = None
    intent_check: Optional[Dict[str, Any]] = None
    action_binding: Optional[Dict[str, Any]] = None
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["decision"] = (
            self.decision.value if isinstance(self.decision, DecisionType) else self.decision
        )
        data["risk_level"] = (
            self.risk_level.value if isinstance(self.risk_level, RiskLevel) else self.risk_level
        )
        return data


# ---------------------------------------------------------------------------
# 5. Human-in-the-Loop Approval Contract (SQLite + Dashboard Approval Centre)
# ---------------------------------------------------------------------------

@dataclass
class ApprovalRequest:
    """Represents a paused high-risk tool action awaiting human review."""
    approval_id: str
    request_id: str
    session_id: str
    tool_name: str
    agent_role: str
    user_intent: str
    arguments: Dict[str, Any]
    redacted_arguments: Optional[Dict[str, Any]]
    risk_score: int
    risk_level: str
    reason: str
    user_id: str = "demo_user"
    action_fingerprint: str = ""
    has_sensitive_args: bool = False
    dlp_findings: List[Dict[str, Any]] = field(default_factory=list)
    destination: str = ""
    status: ApprovalStatus = ApprovalStatus.PENDING
    reviewer_note: str = ""
    use_redacted: bool = False
    execution_result: Optional[Dict[str, Any]] = None
    created_at: str = field(default_factory=utc_now_iso)
    expires_at: Optional[str] = None
    resolved_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["status"] = (
            self.status.value if isinstance(self.status, ApprovalStatus) else self.status
        )
        return data


# ---------------------------------------------------------------------------
# 6. Audit Log Event Contract (SQLite + Security Dashboard)
# ---------------------------------------------------------------------------

@dataclass
class AuditEvent:
    """Single row/record stored in the SQLite audit_logs table."""
    event_id: str
    request_id: str
    session_id: str
    event_type: str      # TOOL_REQUEST | INBOUND_SCAN | APPROVAL_RESOLVED
    tool_name: str
    agent_role: str
    user_intent: str
    decision: str        # ALLOW | BLOCK | REDACT | HUMAN_APPROVAL
    risk_score: int
    risk_level: str      # LOW | MEDIUM | HIGH | CRITICAL
    threat_detected: bool
    executed: bool
    explanation: str
    user_id: str = "demo_user"
    action_fingerprint: str = ""
    signals_json: str = "[]"
    arguments_json: str = "{}"  # Redacted-safe preview only
    trace_json: str = "[]"
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
