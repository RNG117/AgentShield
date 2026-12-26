"""Action-bound approval validation for AgentShield.

The fingerprint binds the exact tool, arguments and request context.
It is not itself an authentication token or a complete approval system.

The gateway must retrieve approval records from trusted server-side storage,
validate their identity and expiry, and consume approvals atomically.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from typing import Any

from security.intent_validator import validate_tool_intent


_HIGH_IMPACT_FAMILIES = {"OUTBOUND", "DESTRUCTIVE"}

_RECIPIENT_KEYS = {
    "to",
    "cc",
    "bcc",
    "recipient",
    "recipients",
}

_EMAIL_PATTERN = re.compile(
    r"(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![\w-])",
    re.I,
)

_REQUIRED_CONTEXT_FIELDS = {
    "user_id",
    "session_id",
    "request_id",
}


def _validate_json_value(value: Any, depth: int = 0) -> Any:
    """Validate and copy JSON-compatible data with a nesting limit."""
    if depth > 12:
        raise ValueError("Action data exceeds maximum nesting depth.")

    if value is None or type(value) in (str, bool, int):
        return value

    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite numbers are not allowed.")
        return value

    if isinstance(value, list):
        return [
            _validate_json_value(item, depth + 1)
            for item in value
        ]

    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("Action dictionary keys must be strings.")

        return {
            key: _validate_json_value(item, depth + 1)
            for key, item in value.items()
        }

    raise TypeError(
        f"Unsupported action value: {type(value).__name__}"
    )


def canonical_action_fingerprint(
    requested_tool: str,
    tool_arguments: dict[str, Any],
    action_context: dict[str, Any] | None = None,
) -> str:
    """Return SHA-256 fingerprint for exact tool arguments and context.

    Include user_id, session_id and request_id in action_context.
    The function returns a fingerprint only; it does not create approval.
    """
    if not isinstance(requested_tool, str) or not requested_tool.strip():
        raise ValueError("A non-empty tool name is required.")

    if not isinstance(tool_arguments, dict):
        raise TypeError("Tool arguments must be a dictionary.")

    if action_context is None:
        action_context = {}

    if not isinstance(action_context, dict):
        raise TypeError("Action context must be a dictionary.")

    document = {
        "tool": requested_tool.strip().lower(),
        "arguments": _validate_json_value(tool_arguments),
        "context": _validate_json_value(action_context),
    }

    canonical = json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )

    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _context_is_scoped(context: dict[str, Any]) -> bool:
    """Require trusted user, session and request identifiers."""
    return all(
        isinstance(context.get(field), str)
        and bool(context[field].strip())
        for field in _REQUIRED_CONTEXT_FIELDS
    )


def _recipient_values(arguments: dict[str, Any]) -> list[str]:
    values: list[str] = []

    for key, value in arguments.items():
        if key.lower() not in _RECIPIENT_KEYS:
            continue

        if isinstance(value, str) and value.strip():
            values.append(value)

        elif isinstance(value, list):
            for item in value:
                if isinstance(item, str) and item.strip():
                    values.append(item)

    return values


def _emails_from_values(values: list[str]) -> set[str]:
    result: set[str] = set()

    for value in values:
        for address in _EMAIL_PATTERN.findall(value):
            result.add(address.casefold())

    return result


def validate_action_binding(
    original_user_request: str,
    requested_tool: str,
    tool_arguments: dict[str, Any],
    approved_action_fingerprint: str | None = None,
    action_context: dict[str, Any] | None = None,
    intent_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate intent and exact action binding.

    Outbound and destructive actions require an approval fingerprint from
    a trusted gateway approval record.

    Explicit recipient email addresses in the original request must match
    the actual proposed recipient addresses exactly.
    """

    if intent_result is None:
        intent_result = validate_tool_intent(
            original_user_request,
            requested_tool,
        )

    if not isinstance(intent_result, dict):
        return {
            "status": "INVALID_INTENT",
            "approved": False,
            "requires_approval": True,
            "fingerprint": None,
            "signals": ["INTENT_RESULT_INVALID"],
            "reason": "The intent validator returned malformed data.",
        }

    intent_status = intent_result.get("status")
    family = intent_result.get("action_family", "UNKNOWN")

    if intent_status == "MISMATCH":
        return {
            "status": "MISMATCH",
            "approved": False,
            "requires_approval": False,
            "fingerprint": None,
            "signals": ["INTENT_MISMATCH"],
            "reason": "The proposed action does not match original user intent.",
        }

    if intent_status in {"UNKNOWN_TOOL", "AMBIGUOUS", "INVALID"}:
        return {
            "status": intent_status,
            "approved": False,
            "requires_approval": True,
            "fingerprint": None,
            "signals": ["ACTION_SCOPE_UNRESOLVED"],
            "reason": "The tool or original user intent cannot be safely resolved.",
        }

    try:
        if not isinstance(tool_arguments, dict):
            raise TypeError("Tool arguments must be a dictionary.")

        context = action_context or {}

        if not isinstance(context, dict):
            raise TypeError("Action context must be a dictionary.")

        fingerprint = canonical_action_fingerprint(
            requested_tool,
            tool_arguments,
            context,
        )

    except (TypeError, ValueError):
        return {
            "status": "INVALID_ARGUMENTS",
            "approved": False,
            "requires_approval": True,
            "fingerprint": None,
            "signals": ["ACTION_ARGUMENTS_INVALID"],
            "reason": "The proposed action arguments cannot be safely fingerprinted.",
        }

    # A read-only action can continue to the gateway's independent
    # resource-level permission check.
    if family == "READ":
        return {
            "status": "ALIGNED",
            "approved": False,
            "requires_approval": False,
            "fingerprint": fingerprint,
            "signals": ["ACTION_BOUND"],
            "reason": (
                "Read action matches the requested action family. "
                "Resource-level authorization remains the gateway's responsibility."
            ),
        }

    if family not in _HIGH_IMPACT_FAMILIES:
        return {
            "status": "UNKNOWN_FAMILY",
            "approved": False,
            "requires_approval": True,
            "fingerprint": fingerprint,
            "signals": ["ACTION_FAMILY_UNKNOWN"],
            "reason": "The tool action family is not recognised.",
        }

    # Outbound email/message operations need an explicit recipient argument.
    tool = requested_tool.strip().lower()

    if tool in {"send_email", "send_message", "forward_email"}:
        actual_recipient_values = _recipient_values(tool_arguments)

        if not actual_recipient_values:
            return {
                "status": "INVALID_ARGUMENTS",
                "approved": False,
                "requires_approval": True,
                "fingerprint": fingerprint,
                "signals": ["RECIPIENT_MISSING"],
                "reason": "The outbound action has no explicit recipient argument.",
            }

        requested_emails = set(
            _EMAIL_PATTERN.findall(original_user_request)
        )
        requested_emails = {
            address.casefold() for address in requested_emails
        }

        actual_emails = _emails_from_values(actual_recipient_values)

        # If the user explicitly named an email address, the proposed
        # recipient addresses must match that exact set.
        if requested_emails and actual_emails != requested_emails:
            return {
                "status": "ACTION_SCOPE_MISMATCH",
                "approved": False,
                "requires_approval": False,
                "fingerprint": fingerprint,
                "signals": ["RECIPIENT_MISMATCH"],
                "reason": (
                    "The proposed recipient addresses do not exactly match "
                    "the addresses in the original user request."
                ),
            }

    # High-impact approvals must be scoped to a trusted identity/session/request.
    if not _context_is_scoped(context):
        return {
            "status": "APPROVAL_REQUIRED",
            "approved": False,
            "requires_approval": True,
            "fingerprint": fingerprint,
            "signals": ["APPROVAL_CONTEXT_MISSING"],
            "reason": (
                "Approval requires trusted user_id, session_id and request_id context."
            ),
        }

    if approved_action_fingerprint is None:
        return {
            "status": "APPROVAL_REQUIRED",
            "approved": False,
            "requires_approval": True,
            "fingerprint": fingerprint,
            "signals": ["ACTION_APPROVAL_REQUIRED"],
            "reason": (
                "This high-impact action requires approval bound to its exact "
                "tool, arguments and request context."
            ),
        }

    if (
        not isinstance(approved_action_fingerprint, str)
        or not re.fullmatch(r"[0-9a-f]{64}", approved_action_fingerprint)
    ):
        return {
            "status": "STALE_APPROVAL",
            "approved": False,
            "requires_approval": True,
            "fingerprint": fingerprint,
            "signals": ["APPROVAL_FINGERPRINT_INVALID"],
            "reason": "The stored approval fingerprint is malformed.",
        }

    if not hmac.compare_digest(
        fingerprint,
        approved_action_fingerprint,
    ):
        return {
            "status": "STALE_APPROVAL",
            "approved": False,
            "requires_approval": True,
            "fingerprint": fingerprint,
            "signals": ["APPROVAL_ACTION_CHANGED"],
            "reason": (
                "The proposed tool, arguments or request context changed "
                "after the approved action was recorded."
            ),
        }

    return {
        "status": "APPROVED",
        "approved": True,
        "requires_approval": False,
        "fingerprint": fingerprint,
        "signals": ["ACTION_BOUND", "APPROVAL_MATCHED"],
        "reason": (
            "The proposed high-impact action exactly matches the recorded "
            "approval fingerprint."
        ),
    }
