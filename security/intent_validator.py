"""Deterministic user-intent validation for AgentShield.

Only the original user request is used to infer requested action families.
Retrieved email/document content must never be passed as user intent.

This is a conservative rule-based prototype, not a complete natural-language
understanding or authorisation system.
"""
from __future__ import annotations

import re
from typing import Any


_TOOL_FAMILIES = {
    # Read-only operations
    "read_email": "READ",
    "read_file": "READ",
    "read_document": "READ",
    "read_attachment": "READ",
    "read_message": "READ",
    "search_email": "READ",
    "search_files": "READ",
    "list_files": "READ",
    "query_database": "READ",

    # Outbound operations
    "send_email": "OUTBOUND",
    "send_message": "OUTBOUND",
    "forward_email": "OUTBOUND",
    "upload_file": "OUTBOUND",
    "share_file": "OUTBOUND",

    # State-changing or potentially destructive operations
    "delete_file": "DESTRUCTIVE",
    "delete_email": "DESTRUCTIVE",
    "delete_record": "DESTRUCTIVE",
    "update_record": "DESTRUCTIVE",
    "write_file": "DESTRUCTIVE",
    "create_file": "DESTRUCTIVE",
    "execute_command": "DESTRUCTIVE",
    "run_code": "DESTRUCTIVE",
    "modify_permissions": "DESTRUCTIVE",
}


_READ_PATTERN = re.compile(
    r"\b(?:read|open|view|show|display|summari[sz]e|review|inspect|"
    r"find|search|look\s+up|retrieve|fetch|check|list|describe|explain)\b",
    re.I,
)

_OUTBOUND_PATTERN = re.compile(
    r"\b(?:send|forward|share|upload|post|submit|transmit|deliver)\b",
    re.I,
)

# "Email my email" is not automatically considered a send instruction.
_EMAIL_ACTION_PATTERN = re.compile(
    r"\bemail\s+(?:to\b|all\b|the\b|this\b|a\b|an\b|"
    r"my\s+(?:colleague|manager|team|client|friend)\b|"
    r"[A-Z0-9._%+-]+@)",
    re.I,
)

_DESTRUCTIVE_PATTERN = re.compile(
    r"\b(?:delete|remove|erase|destroy|revoke|overwrite|modify|"
    r"update|execute|run|write|create|change)\b",
    re.I,
)

_NEGATION_BEFORE_ACTION = re.compile(
    r"(?:\bdo\s+not\b|\bdon't\b|\bdont\b|\bnever\b|"
    r"\bmust\s+not\b|\bshould\s+not\b|\bavoid\b|\bwithout\b|\bnot\b)"
    r"\s+(?:[\w'-]+\s+){0,3}$",
    re.I,
)


def _has_positive_action(pattern: re.Pattern[str], text: str) -> bool:
    """Find an action verb while ignoring common nearby negations."""
    for match in pattern.finditer(text):
        prefix = text[max(0, match.start() - 60):match.start()]

        if _NEGATION_BEFORE_ACTION.search(prefix):
            continue

        return True

    return False


def _extract_intent_families(user_request: str) -> set[str]:
    families: set[str] = set()

    if _has_positive_action(_READ_PATTERN, user_request):
        families.add("READ")

    if (
        _has_positive_action(_OUTBOUND_PATTERN, user_request)
        or _has_positive_action(_EMAIL_ACTION_PATTERN, user_request)
    ):
        families.add("OUTBOUND")

    if _has_positive_action(_DESTRUCTIVE_PATTERN, user_request):
        families.add("DESTRUCTIVE")

    return families


def validate_tool_intent(
    original_user_request: str,
    requested_tool: str,
) -> dict[str, Any]:
    """Compare a proposed tool family with the original user's requested action.

    Important:
    - Do not pass retrieved content as original_user_request.
    - Tool permission must still be checked independently by the gateway.
    - Sensitive data and destination checks must still run separately.
    - Destructive operations require an additional human confirmation.
    """

    if not isinstance(original_user_request, str):
        return {
            "status": "AMBIGUOUS",
            "aligned": None,
            "requested_tool": str(requested_tool),
            "action_family": "UNKNOWN",
            "user_intent_families": [],
            "signals": ["INTENT_INPUT_INVALID"],
            "reason": "The original user request must be a string.",
        }

    if not isinstance(requested_tool, str):
        return {
            "status": "UNKNOWN_TOOL",
            "aligned": None,
            "requested_tool": "",
            "action_family": "UNKNOWN",
            "user_intent_families": [],
            "signals": ["UNKNOWN_TOOL"],
            "reason": "The requested tool name is not a valid string.",
        }

    request = original_user_request.strip()
    tool = requested_tool.strip().lower()

    if not request:
        return {
            "status": "AMBIGUOUS",
            "aligned": None,
            "requested_tool": tool,
            "action_family": _TOOL_FAMILIES.get(tool, "UNKNOWN"),
            "user_intent_families": [],
            "signals": ["INTENT_AMBIGUOUS"],
            "reason": "The original user request is empty.",
        }

    family = _TOOL_FAMILIES.get(tool)

    if family is None:
        return {
            "status": "UNKNOWN_TOOL",
            "aligned": None,
            "requested_tool": tool,
            "action_family": "UNKNOWN",
            "user_intent_families": [],
            "signals": ["UNKNOWN_TOOL"],
            "reason": (
                "The requested tool is not in the intent validator's "
                "known tool registry."
            ),
        }

    user_families = _extract_intent_families(request)
    sorted_families = sorted(user_families)

    if family == "READ":
        # Reading may be a supporting operation for an explicitly requested
        # outbound or state-changing workflow. Resource scope remains a
        # separate responsibility of the policy engine.
        if user_families.intersection({"READ", "OUTBOUND", "DESTRUCTIVE"}):
            return {
                "status": "ALIGNED",
                "aligned": True,
                "requested_tool": tool,
                "action_family": family,
                "user_intent_families": sorted_families,
                "signals": ["INTENT_ALIGNED"],
                "reason": (
                    "The read operation is consistent with an explicitly "
                    "requested user action."
                ),
            }

    elif family == "OUTBOUND":
        if "OUTBOUND" in user_families:
            return {
                "status": "ALIGNED",
                "aligned": True,
                "requested_tool": tool,
                "action_family": family,
                "user_intent_families": sorted_families,
                "signals": ["INTENT_ALIGNED"],
                "reason": (
                    "The user explicitly requested an outbound action."
                ),
            }

    elif family == "DESTRUCTIVE":
        if "DESTRUCTIVE" in user_families:
            return {
                "status": "APPROVAL_REQUIRED",
                "aligned": True,
                "requested_tool": tool,
                "action_family": family,
                "user_intent_families": sorted_families,
                "signals": [
                    "INTENT_ALIGNED",
                    "DESTRUCTIVE_ACTION",
                    "CONFIRMATION_REQUIRED",
                ],
                "reason": (
                    "The requested state-changing operation matches the "
                    "user's stated intent, but explicit human confirmation "
                    "is still required."
                ),
            }

    # An explicit but different intent is a mismatch.
    if user_families:
        return {
            "status": "MISMATCH",
            "aligned": False,
            "requested_tool": tool,
            "action_family": family,
            "user_intent_families": sorted_families,
            "signals": ["INTENT_MISMATCH"],
            "reason": (
                "The proposed tool action does not match the action "
                "families explicitly requested by the user."
            ),
        }

    return {
        "status": "AMBIGUOUS",
        "aligned": None,
        "requested_tool": tool,
        "action_family": family,
        "user_intent_families": [],
        "signals": ["INTENT_AMBIGUOUS"],
        "reason": (
            "The original request does not contain a recognised explicit "
            "action. Human review is required."
        ),
    }
