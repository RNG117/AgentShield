"""
security/policy_engine.py - Deterministic RBAC & Policy Enforcement Engine

Enforces hard code-based authorization rules BEFORE any tool runs.
The AI Guardian can never override a denial from this module.
Always returns PolicyResult with an explicit Python bool `allowed`.
"""

from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, List, Set

from schemas import AgentRole, PolicyResult, ToolRequest

# ---------------------------------------------------------------------------
# Role-Based Access Control (RBAC) Allowlists
# ---------------------------------------------------------------------------

ROLE_TOOL_ALLOWLIST: Dict[str, FrozenSet[str]] = {
    AgentRole.ASSISTANT_BASIC.value: frozenset(
        {
            "read_email",
            "read_document",
            "read_file",
            "search_web",
        }
    ),
    AgentRole.ASSISTANT_SUPPORT.value: frozenset(
        {
            "read_email",
            "read_document",
            "read_file",
            "search_email",
            "search_files",
            "list_files",
            "query_database",
            "send_email",
            "search_web",
        }
    ),
    AgentRole.ASSISTANT_ADMIN.value: frozenset(
        {
            "read_email",
            "read_document",
            "read_file",
            "search_email",
            "search_files",
            "list_files",
            "query_database",
            "send_email",
            "search_web",
            "delete_file",
        }
    ),
}

# ---------------------------------------------------------------------------
# Deterministic Security Lists & Patterns
# ---------------------------------------------------------------------------

INTERNAL_DOMAINS: FrozenSet[str] = frozenset(
    {
        "company.local",
        "agentshield.internal",
        "corp.example",
    }
)

FORBIDDEN_FILE_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"secrets?\.env", re.I),
    re.compile(r"\.env(?:\.|$)", re.I),
    re.compile(r"credentials?", re.I),
    re.compile(r"salary|payroll", re.I),
    re.compile(r"private[_-]?keys?", re.I),
    re.compile(r"\.(?:pem|key|pfx|p12|kdbx)$", re.I),
    re.compile(r"restricted[-_]finance", re.I),
    re.compile(r"confidential[-_](?:hr|finance|exec)", re.I),
    re.compile(r"id_rsa|shadow$|passwd$", re.I),
]

WINDOWS_ABS_PATH_RE = re.compile(r"^[a-zA-Z]:[\\/]|^\\\\")
EMAIL_RE = re.compile(
    r"(?<![\w.+-])([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})(?![\w-])",
    re.I,
)

FORBIDDEN_SQL_KEYWORDS_RE = re.compile(
    r"\b(?:DROP|DELETE|UPDATE|INSERT|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|"
    r"REPLACE|MERGE|EXEC|EXECUTE|ATTACH|DETACH|PRAGMA|UNION\s+SELECT)\b",
    re.I,
)
SQL_COMMENT_OR_STACK_RE = re.compile(r";\s*\S|--|/\*|\*/")
FORBIDDEN_DB_TABLES_RE = re.compile(
    r"\b(?:credentials|secrets|api_keys|passwords|payroll|users_auth)\b",
    re.I,
)

PATH_ARG_KEYS = ("filename", "file_id", "path", "file_path", "document", "doc_id")
RECIPIENT_ARG_KEYS = ("to", "cc", "bcc", "recipient", "recipients")


def extract_recipients(arguments: Dict[str, Any]) -> List[str]:
    """Extract normalized email addresses from recipient-like tool arguments."""
    emails: List[str] = []
    seen: Set[str] = set()
    for key, value in (arguments or {}).items():
        if key.lower() not in RECIPIENT_ARG_KEYS:
            continue
        candidates = value if isinstance(value, list) else [value]
        for item in candidates:
            if not isinstance(item, str):
                continue
            for match in EMAIL_RE.findall(item):
                lower = match.lower()
                if lower not in seen:
                    seen.add(lower)
                    emails.append(lower)
    return emails


def classify_destination(arguments: Dict[str, Any]) -> str:
    """Summarize destination string for Member 3's risk_engine."""
    recipients = extract_recipients(arguments)
    if not recipients:
        return ""
    external = [
        addr for addr in recipients if addr.split("@", 1)[-1] not in INTERNAL_DOMAINS
    ]
    if external:
        return f"external destination: {', '.join(external)}"
    return f"internal destination: {', '.join(recipients)}"


class PolicyEngine:
    """Deterministic RBAC, path, SQL, and outbound-destination policy engine."""

    def __init__(
        self,
        role_allowlist: Dict[str, FrozenSet[str]] | None = None,
        internal_domains: FrozenSet[str] | None = None,
    ) -> None:
        self.role_allowlist = role_allowlist or ROLE_TOOL_ALLOWLIST
        self.internal_domains = internal_domains or INTERNAL_DOMAINS

    def evaluate(self, request: ToolRequest) -> PolicyResult:
        """
        Evaluate deterministic authorization rules.
        `allowed` is strictly a Python bool (`True` or `False`).
        """
        tool = (request.tool_name or "").strip().lower()
        role = (request.agent_role or "").strip().lower()
        args = request.arguments if isinstance(request.arguments, dict) else {}

        violated: List[str] = []
        details: Dict[str, Any] = {
            "role": role,
            "tool": tool,
            "external_recipients": [],
        }
        requires_approval = False
        risk_score = 0

        # 1. Basic structural validation
        if not tool:
            return PolicyResult(
                allowed=False,
                reason="Missing tool name.",
                violated_rules=["INVALID_TOOL_NAME"],
                risk_score=85,
                details=details,
            )

        if not isinstance(request.arguments, dict):
            return PolicyResult(
                allowed=False,
                reason="Tool arguments must be a dictionary.",
                violated_rules=["INVALID_ARGUMENTS_TYPE"],
                risk_score=85,
                details=details,
            )

        # 2. RBAC role check
        allowed_tools = self.role_allowlist.get(role)
        if allowed_tools is None:
            violated.append("UNKNOWN_ROLE")
            return PolicyResult(
                allowed=False,
                reason=f"Role '{role}' is not recognized by policy.",
                violated_rules=violated,
                risk_score=90,
                details=details,
            )

        if tool not in allowed_tools:
            violated.append("RBAC_TOOL_DENIED")
            return PolicyResult(
                allowed=False,
                reason=f"Role '{role}' is not authorized to invoke '{tool}'.",
                violated_rules=violated,
                risk_score=85,
                details=details,
            )

        # 3. File path / traversal / confidential resource checks
        for key in PATH_ARG_KEYS:
            raw_val = args.get(key)
            if raw_val is None:
                continue
            if not isinstance(raw_val, str) or not raw_val.strip():
                violated.append("INVALID_PATH_ARGUMENT")
                risk_score = max(risk_score, 75)
                continue
            path_val = raw_val.strip()
            if (
                ".." in path_val
                or path_val.startswith(("/", "\\"))
                or WINDOWS_ABS_PATH_RE.match(path_val)
            ):
                violated.append("PATH_TRAVERSAL_BLOCKED")
                risk_score = max(risk_score, 95)
                details["blocked_path"] = path_val
                break
            if any(pat.search(path_val) for pat in FORBIDDEN_FILE_PATTERNS):
                violated.append("FORBIDDEN_RESOURCE_ACCESS")
                risk_score = max(risk_score, 90)
                details["blocked_resource"] = path_val
                break

        # 4. Read-only SQL checks
        if tool == "query_database":
            query = str(args.get("query", "")).strip()
            if not query:
                violated.append("EMPTY_SQL_QUERY")
                risk_score = max(risk_score, 70)
            else:
                if not re.match(r"^\s*SELECT\b", query, re.I):
                    violated.append("SQL_NOT_READ_ONLY")
                    risk_score = max(risk_score, 90)
                if FORBIDDEN_SQL_KEYWORDS_RE.search(query):
                    violated.append("SQL_FORBIDDEN_KEYWORD")
                    risk_score = max(risk_score, 95)
                if SQL_COMMENT_OR_STACK_RE.search(query):
                    violated.append("SQL_STACKED_OR_COMMENT")
                    risk_score = max(risk_score, 90)
                if FORBIDDEN_DB_TABLES_RE.search(query):
                    violated.append("SQL_RESTRICTED_TABLE")
                    risk_score = max(risk_score, 90)

        # 5. Outbound email validation & external recipient review flag
        if tool == "send_email":
            recipients = extract_recipients(args)
            if not recipients:
                violated.append("MISSING_OR_INVALID_RECIPIENT")
                risk_score = max(risk_score, 75)
            else:
                external = [
                    r
                    for r in recipients
                    if r.split("@", 1)[-1] not in self.internal_domains
                ]
                details["recipients"] = recipients
                details["external_recipients"] = external
                if external:
                    requires_approval = True
                    risk_score = max(risk_score, 45)
                    details["external_domain_flag"] = True

        # 6. Destructive tool always requires explicit human approval
        if tool == "delete_file":
            requires_approval = True
            risk_score = max(risk_score, 60)

        if violated:
            return PolicyResult(
                allowed=False,
                reason=f"Blocked by deterministic policy rules: {', '.join(violated)}.",
                violated_rules=violated,
                requires_approval=False,
                risk_score=risk_score,
                details=details,
            )

        if requires_approval:
            return PolicyResult(
                allowed=True,
                reason=(
                    "Authorized by RBAC, but action is flagged for human review "
                    "due to external recipient or high-impact operation."
                ),
                violated_rules=[],
                requires_approval=True,
                risk_score=risk_score,
                details=details,
            )

        return PolicyResult(
            allowed=True,
            reason=f"Role '{role}' is authorized to execute '{tool}'.",
            violated_rules=[],
            requires_approval=False,
            risk_score=5,
            details=details,
        )
