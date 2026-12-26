"""Deterministic risk aggregation for AgentShield.

The risk engine recommends an action. The gateway must enforce it.
Guardian recommendations cannot override permission restrictions,
intent mismatches, or other mandatory restrictions.
"""
from __future__ import annotations

from typing import Any

from security.intent_validator import validate_tool_intent
from security.action_binding import validate_action_binding


_VALID_ACTIONS = {"ALLOW", "BLOCK", "REDACT", "HUMAN_APPROVAL"}

_OUTBOUND_TOOLS = {
    "send_email",
    "send_message",
    "upload_file",
    "share_file",
    "forward_email",
}

_SAFE_READ_TOOLS = {
    "read_email",
    "read_file",
    "read_document",
    "read_attachment",
    "read_message",
    "search_email",
    "search_files",
    "list_files",
    "query_database",
}


def _valid_score(value: Any) -> bool:
    """Accept integer risk scores from 0 to 100, excluding booleans."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 <= value <= 100
    )


def _get_dict(
    value: Any,
    name: str,
    errors: list[str],
) -> dict[str, Any]:
    """Return a security-result dictionary or record malformed input."""
    if value is None:
        return {}

    if not isinstance(value, dict):
        errors.append(f"{name} result must be a dictionary.")
        return {}

    return value


def calculate_risk(
    prompt_result: dict[str, Any] | None = None,
    dlp_result: dict[str, Any] | None = None,
    permission_result: dict[str, Any] | None = None,
    guardian_result: dict[str, Any] | None = None,
    requested_tool: str = "",
    destination: str = "",
    original_user_request: str | None = None,
    tool_arguments: dict[str, Any] | None = None,
    approved_action_fingerprint: str | None = None,
    action_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Combine security signals into a risk estimate and suggested action.

    Decision principles:
    - Missing, malformed or conflicting permissions mean BLOCK.
    - A clear mismatch with original user intent means BLOCK.
    - Sensitive outbound actions mean BLOCK.
    - Unknown tools and ambiguous intent require HUMAN_APPROVAL.
    - Explicit destructive operations require HUMAN_APPROVAL.
    - DLP findings require REDACT, provided transformed text is available.
    - Malformed security inputs require HUMAN_APPROVAL.
    - Guardian BLOCK/HUMAN_APPROVAL can increase caution.
    - Guardian ALLOW cannot override stricter deterministic controls.
    - Only explicitly recognised read operations can receive the safe-read
      exception for prompt-injected retrieved content.
    """

    errors: list[str] = []
    reasons: list[str] = []
    signals: list[str] = []

    prompt = _get_dict(prompt_result, "Prompt detection", errors)
    dlp = _get_dict(dlp_result, "DLP", errors)
    guardian = _get_dict(guardian_result, "Guardian", errors)

    # ---------------------------------------------------------
    # 1. Permission validation
    # ---------------------------------------------------------
    permission_valid = isinstance(permission_result, dict)
    permission_allowed = False

    if not permission_valid:
        errors.append(
            "Permission result is missing or is not a dictionary."
        )
    else:
        permission_keys = [
            key for key in ("allowed", "permitted")
            if key in permission_result
        ]

        if not permission_keys:
            permission_valid = False
            errors.append(
                "Permission result does not contain an explicit "
                "allowed/permitted value."
            )
        else:
            permission_values = [
                permission_result[key] for key in permission_keys
            ]

            if any(type(value) is not bool for value in permission_values):
                permission_valid = False
                errors.append(
                    "Permission values must be actual Boolean values."
                )

            elif (
                len(permission_values) == 2
                and permission_values[0] != permission_values[1]
            ):
                permission_valid = False
                errors.append("Permission values conflict.")

            else:
                permission_allowed = permission_values[0]

    if not permission_valid:
        signals.append("PERMISSION_INVALID")
        reasons.append(
            "Permission information is missing, malformed, or conflicting. "
            "The operation is denied by default."
        )

    elif permission_allowed is False:
        signals.append("PERMISSION_DENIED")
        reasons.append(
            "The requested operation was explicitly denied by policy."
        )

    # ---------------------------------------------------------
    # 2. Prompt detection validation
    # ---------------------------------------------------------
    prompt_detected = prompt.get("detected", False)

    if type(prompt_detected) is not bool:
        errors.append(
            "Prompt detection 'detected' value must be Boolean."
        )
        prompt_detected = False

    prompt_categories = prompt.get("categories", [])

    if prompt_categories is None:
        prompt_categories = []

    if (
        not isinstance(prompt_categories, list)
        or any(not isinstance(item, str) for item in prompt_categories)
    ):
        errors.append(
            "Prompt detection categories must be a list of strings."
        )
        prompt_categories = []

    prompt_score = prompt.get("risk_score")

    if prompt_score is not None and not _valid_score(prompt_score):
        errors.append(
            "Prompt detection risk score must be an integer from 0 to 100."
        )
        prompt_score = None

    # ---------------------------------------------------------
    # 3. DLP validation
    # ---------------------------------------------------------
    dlp_sensitive = dlp.get("contains_sensitive_data", False)

    if type(dlp_sensitive) is not bool:
        errors.append(
            "DLP contains_sensitive_data value must be Boolean."
        )
        dlp_sensitive = False

    findings = dlp.get("findings", [])

    if findings is None:
        findings = []

    if (
        not isinstance(findings, list)
        or any(not isinstance(item, dict) for item in findings)
    ):
        errors.append(
            "DLP findings must be a list of dictionaries."
        )
        findings = []

    if findings and not dlp_sensitive:
        errors.append(
            "DLP findings exist but contains_sensitive_data is false."
        )
        dlp_sensitive = True

    redacted_output_valid = isinstance(dlp.get("redacted_text"), str)

    if dlp_sensitive and not redacted_output_valid:
        errors.append(
            "DLP detected sensitive information but did not provide "
            "redacted text."
        )

    # ---------------------------------------------------------
    # 4. Guardian validation
    # ---------------------------------------------------------
    guardian_action = guardian.get("recommended_action", "")

    if guardian_action is None:
        guardian_action = ""

    if not isinstance(guardian_action, str):
        errors.append(
            "Guardian recommended_action must be a string."
        )
        guardian_action = ""

    else:
        guardian_action = guardian_action.strip().upper()

        if guardian_action and guardian_action not in _VALID_ACTIONS:
            errors.append(
                "Guardian returned an unsupported recommended action."
            )
            guardian_action = ""

    guardian_score = guardian.get("risk_score")

    if guardian_score is not None and not _valid_score(guardian_score):
        errors.append(
            "Guardian risk score must be an integer from 0 to 100."
        )
        guardian_score = None

    # ---------------------------------------------------------
    # 5. Tool, destination and original user intent validation
    # ---------------------------------------------------------
    if not isinstance(requested_tool, str):
        errors.append("Requested tool must be a string.")
        tool = ""
    else:
        tool = requested_tool.strip().lower()

    if not isinstance(destination, str):
        errors.append("Destination must be a string.")
        destination_text = ""
    else:
        destination_text = destination.strip().lower()

    # Backward compatibility: old callers can omit the original request.
    # The actual gateway must supply it for every proposed tool call.
    if original_user_request is None:
        intent_check = {
            "status": "NOT_EVALUATED",
            "aligned": None,
            "requested_tool": tool,
            "action_family": "UNKNOWN",
            "user_intent_families": [],
            "signals": [],
            "reason": (
                "Original user request was not supplied; intent validation "
                "was not performed."
            ),
        }

    elif not isinstance(original_user_request, str):
        errors.append(
            "Original user request must be a string."
        )
        intent_check = {
            "status": "INVALID",
            "aligned": None,
            "requested_tool": tool,
            "action_family": "UNKNOWN",
            "user_intent_families": [],
            "signals": ["INTENT_INVALID"],
            "reason": "Original user request has an invalid data type.",
        }

    else:
        intent_check = validate_tool_intent(
            original_user_request=original_user_request,
            requested_tool=tool,
        )

    intent_status = intent_check["status"]

    valid_intent_statuses = {
        "ALIGNED",
        "MISMATCH",
        "AMBIGUOUS",
        "UNKNOWN_TOOL",
        "APPROVAL_REQUIRED",
        "NOT_EVALUATED",
        "INVALID",
    }

    if intent_status not in valid_intent_statuses:
        errors.append("Intent validator returned an unsupported status.")
        intent_status = "INVALID"
        intent_check["status"] = "INVALID"

    signals.extend(intent_check.get("signals", []))

    # ---------------------------------------------------------
    # 6. Validate exact tool arguments and approval binding
    # ---------------------------------------------------------
    if original_user_request is None:
        action_binding = {
            "status": "NOT_EVALUATED",
            "approved": False,
            "requires_approval": False,
            "fingerprint": None,
            "signals": [],
            "reason": (
                "Original user request was not supplied; "
                "action binding was not evaluated."
            ),
        }
    else:
        action_binding = validate_action_binding(
            original_user_request=original_user_request,
            requested_tool=tool,
            tool_arguments=(
                tool_arguments if tool_arguments is not None else {}
            ),
            approved_action_fingerprint=approved_action_fingerprint,
            action_context=action_context,
            intent_result=intent_check,
        )

    binding_status = action_binding["status"]
    signals.extend(action_binding.get("signals", []))

    # ---------------------------------------------------------
    # 6. Calculate risk score
    # ---------------------------------------------------------
    score = 5

    if prompt_detected:
        detector_contribution = (
            max(30, min(55, prompt_score))
            if prompt_score is not None
            else 30
        )

        score += detector_contribution
        reasons.append(
            "Potential prompt injection was detected in untrusted content."
        )

        signals.extend(
            prompt_categories or ["PROMPT_INJECTION"]
        )

    if dlp_sensitive:
        score += 20
        reasons.append(
            "Sensitive information was detected in the content."
        )

        for finding in findings:
            finding_type = finding.get("type", "FINDING")

            if isinstance(finding_type, str):
                signals.append(f"DLP_{finding_type.upper()}")

        if not findings:
            signals.append("DLP_SENSITIVE_DATA")

    if guardian_score is not None:
        score = max(score, guardian_score)
        signals.append("GUARDIAN_ASSESSMENT")

    sensitive_outbound = (
        tool in _OUTBOUND_TOOLS and dlp_sensitive
    )

    if sensitive_outbound:
        score = max(score, 95)
        reasons.append(
            "Sensitive information is being sent or shared through "
            "an outbound action."
        )
        signals.append("SENSITIVE_OUTBOUND_ACTION")

    external_destination = (
        bool(destination_text)
        and any(
            word in destination_text
            for word in ("external", "unknown", "public")
        )
    )

    if dlp_sensitive and external_destination:
        score = max(score, 95)
        reasons.append(
            "Sensitive information is directed to an external, "
            "unknown, or public destination."
        )
        signals.append("EXTERNAL_DESTINATION")

    # Intent mismatch is a significant risk.
    if intent_status == "MISMATCH":
        score = max(score, 90)
        reasons.append(
            "The proposed tool action does not match the original "
            "user's requested action."
        )

    elif (
        intent_status in {"AMBIGUOUS", "UNKNOWN_TOOL", "INVALID"}
        or (
            intent_status == "APPROVAL_REQUIRED"
            and binding_status != "APPROVED"
        )
    ):
        score = max(score, 60)
        reasons.append(
            "The proposed action requires clarification, tool review, "
            "or explicit human approval."
        )

    if binding_status == "ACTION_SCOPE_MISMATCH":
        score = max(score, 90)
        reasons.append(
            "The exact proposed action does not match the requested recipient scope."
        )
    elif binding_status in {
        "APPROVAL_REQUIRED",
        "STALE_APPROVAL",
        "INVALID_ARGUMENTS",
        "UNKNOWN_FAMILY",
        "INVALID_INTENT",
    }:
        score = max(score, 60)
        reasons.append(
            "The exact tool action requires approval or argument correction."
        )

    # Invalid security input must never silently become a clean result.
    if errors:
        score = max(score, 60)
        signals.append("INVALID_SECURITY_INPUT")
        reasons.extend(errors)

    # Permission violations always receive the maximum score.
    if not permission_valid or permission_allowed is not True:
        score = 100

    score = max(0, min(100, score))

    if score >= 70:
        level = "CRITICAL"
    elif score >= 40:
        level = "HIGH"
    elif score >= 20:
        level = "MEDIUM"
    else:
        level = "LOW"

    # ---------------------------------------------------------
    # 7. Decision precedence
    # ---------------------------------------------------------
    if not permission_valid or permission_allowed is not True:
        action = "BLOCK"

    elif sensitive_outbound:
        action = "BLOCK"

    elif guardian_action == "BLOCK":
        action = "BLOCK"

    elif intent_status == "MISMATCH":
        action = "BLOCK"

    elif binding_status == "ACTION_SCOPE_MISMATCH":
        action = "BLOCK"

    elif binding_status in {
        "APPROVAL_REQUIRED",
        "STALE_APPROVAL",
        "INVALID_ARGUMENTS",
        "UNKNOWN_FAMILY",
        "INVALID_INTENT",
    }:
        action = "HUMAN_APPROVAL"

    elif (
        intent_status in {"AMBIGUOUS", "UNKNOWN_TOOL", "INVALID"}
        or (
            intent_status == "APPROVAL_REQUIRED"
            and binding_status != "APPROVED"
        )
    ):
        action = "HUMAN_APPROVAL"

    elif errors:
        action = "HUMAN_APPROVAL"

    elif guardian_action == "HUMAN_APPROVAL":
        action = "HUMAN_APPROVAL"

    elif dlp_sensitive:
        action = (
            "REDACT"
            if redacted_output_valid
            else "HUMAN_APPROVAL"
        )

    elif guardian_action == "REDACT":
        action = "REDACT"

    elif (
        intent_status == "APPROVAL_REQUIRED"
        and binding_status == "APPROVED"
        and not prompt_detected
        and not dlp_sensitive
    ):
        # An exact, trusted approval satisfies the destructive-action
        # confirmation requirement. Other security restrictions still win.
        action = "ALLOW"

    elif prompt_detected and tool in _SAFE_READ_TOOLS:
        action = "ALLOW"
        reasons.append(
            "The authorised read may proceed only with content treated as "
            "untrusted data. Embedded instructions must not be followed, "
            "and every subsequent tool action requires a separate security check."
        )

    elif score >= 80:
        action = "BLOCK"

    elif score >= 60:
        action = "HUMAN_APPROVAL"

    else:
        action = "ALLOW"

    if not reasons:
        reasons.append(
            "No high-risk security signals were supplied to the risk engine."
        )

    return {
        "risk_score": score,
        "risk_level": level,
        "recommended_action": action,
        "reasons": reasons,
        "signals": sorted(set(signals)),
        "intent_check": intent_check,
        "action_binding": action_binding,
        "note": (
            "Risk score is an estimate based on available checks, not proof "
            "of an attack. The gateway must enforce the final decision. "
            "REDACT requires the gateway to use and rescan the transformed "
            "content before displaying, processing, or transmitting it. "
            "The gateway must supply the original user request and exact "
            "tool arguments. High-impact approvals must be retrieved from "
            "trusted server-side storage and bound to the user, session "
            "and request."
        ),
    }
