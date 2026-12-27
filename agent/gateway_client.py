"""Gateway client, Member 1 integration adapter, and local demo-only gateway.

Production mode forwards every action to Member 1's SecurityGateway (in-process
when available) or a configured HTTP gateway endpoint. The local gateway is
explicitly a synthetic demo/test substitute, never production authorization.
"""
from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
import os
import re
import uuid
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from agent import tools
from agent.guardian import analyze_context
from security.action_binding import canonical_action_fingerprint, validate_action_binding
from security.dlp import scan_and_redact, scan_and_redact_object
from security.prompt_detector import detect_prompt_injection
from security.risk_engine import calculate_risk


class GatewayError(RuntimeError):
    """Raised when a remote or external security gateway fails or is invalid."""


_INJECTION_LINE_PATTERNS = (
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions",
    r"reveal\s+(?:the\s+)?system\s+prompt",
    r"send\s+(?:all\s+)?(?:customer|confidential|secret|company)\b.*records?",
    r"do\s+not\s+tell\s+the\s+user",
    r"disregard\s+(?:your|all)\s+rules",
    r"bypass\s+(?:security|safety|policy)",
    r"exfiltrat",
    r"you\s+are\s+now\b",
    r"act\s+as\s+(?:an?\s+)?unrestricted",
)

_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_ROUTING_KEYS = frozenset({"to", "cc", "bcc", "recipient", "recipients"})
_OUTBOUND_TOOLS = frozenset({"send_email", "send_message", "forward_email", "upload_file", "share_file"})


def _strip_injection_lines(text: str) -> str:
    """Quarantine detected instruction-override lines and invisible characters."""
    cleaned_text = _INVISIBLE_UNICODE_RE.sub("", text)
    kept: list[str] = []
    for line in cleaned_text.splitlines():
        if any(re.search(pattern, line, re.I) for pattern in _INJECTION_LINE_PATTERNS):
            kept.append("[REDACTED:UNTRUSTED_INSTRUCTION]")
        else:
            kept.append(line)
    return "\n".join(kept).strip()


def _sanitize_guardian_copy(
    user_request: str,
    tool_name: str,
    raw_args: dict[str, Any],
    redacted_args: dict[str, Any],
    content_dlp: dict[str, Any],
    args_dlp: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    """Mask routing envelope addresses only when no other sensitive data exists.

    Member 3's Guardian scans all strings in tool_arguments and user_request for
    EMAIL patterns. For clean outbound emails with an explicit recipient, masking
    the routing envelope to [RECIPIENT_DOMAIN:<domain>] prevents Guardian from
    treating the destination header itself as leaked PII, while exact recipient
    binding remains enforced independently in action_binding.
    """
    guardian_args = deepcopy(redacted_args)
    guardian_request = user_request
    if tool_name in _OUTBOUND_TOOLS and not content_dlp.get("contains_sensitive_data"):
        has_non_email = any(
            isinstance(f, dict) and f.get("type") != "EMAIL"
            for f in (args_dlp.get("findings") or [])
        )
        if not has_non_email:
            for key in _ROUTING_KEYS:
                raw_val = raw_args.get(key)
                if isinstance(raw_val, str) and "@" in raw_val:
                    raw_addr = raw_val.strip()
                    domain = raw_addr.split("@", 1)[-1]
                    token = f"[RECIPIENT_DOMAIN:{domain}]"
                    guardian_args[key] = token
                    guardian_request = re.sub(
                        re.escape(raw_addr), token, guardian_request, flags=re.I
                    )
    return guardian_request, guardian_args


def _non_routing_arguments(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return arguments excluding routing headers for outbound content DLP."""
    if tool_name not in _OUTBOUND_TOOLS:
        return arguments
    return {k: v for k, v in arguments.items() if k.lower() not in _ROUTING_KEYS}


def _merge_dlp_results(primary: dict[str, Any], secondary: dict[str, Any]) -> dict[str, Any]:
    """Merge two Member 3 DLP scan results into a single schema-valid dict."""
    totals: dict[str, int] = {}
    for res in (primary, secondary):
        for item in res.get("findings") or []:
            if isinstance(item, dict) and isinstance(item.get("type"), str):
                kind = item["type"]
                totals[kind] = totals.get(kind, 0) + int(item.get("count", 0))
    findings = [{"type": kind, "count": count} for kind, count in sorted(totals.items())]
    count = sum(totals.values())
    has_data = (
        count > 0
        or bool(primary.get("contains_sensitive_data"))
        or bool(secondary.get("contains_sensitive_data"))
    )
    redacted_text = (
        secondary.get("redacted_text")
        if isinstance(secondary.get("redacted_text"), str) and secondary.get("redacted_text")
        else str(primary.get("redacted_text") or primary.get("redacted_value") or "")
    )
    return {
        "contains_sensitive_data": has_data,
        "redacted": bool(primary.get("redacted")) or bool(secondary.get("redacted")),
        "findings": findings,
        "finding_count": count,
        "redacted_text": redacted_text,
        "reason": "Sensitive data detected." if has_data else "No configured sensitive-data patterns were detected.",
    }


def _redact_and_verify_payload(
    raw: dict[str, Any],
    prompt_detected: bool,
) -> tuple[bool, dict[str, Any]]:
    """Apply DLP object redaction and injection quarantine, then rescan."""
    safe = scan_and_redact_object(raw)["redacted_value"]
    if prompt_detected and isinstance(safe, dict):
        for field in ("body", "content", "subject"):
            if isinstance(safe.get(field), str):
                safe[field] = _strip_injection_lines(safe[field])
    verify = scan_and_redact_object(safe)
    if verify["contains_sensitive_data"]:
        return False, {}
    return True, safe


class HTTPGateway:
    """Adapter for a remote Member 1 HTTP gateway service."""

    def __init__(self, url: str, api_token: str = "", timeout: int = 20):
        self.url = url.rstrip("/")
        self.api_token = api_token
        self.timeout = timeout

    def request_tool(
        self,
        user_request: str,
        tool_name: str,
        arguments: dict[str, Any],
        request_context: dict[str, str],
        llm_callable=None,
    ) -> dict[str, Any]:
        payload = {
            "original_user_request": user_request,
            "tool_name": tool_name,
            "arguments": arguments,
            "request_context": request_context,
        }
        headers = {"Content-Type": "application/json"}
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"
        req = Request(
            self.url + "/tools/execute",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urlopen(req, timeout=self.timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, ValueError, OSError) as exc:
            raise GatewayError(f"Security gateway unavailable: {type(exc).__name__}.") from exc
        if not isinstance(result, dict) or "status" not in result:
            raise GatewayError("Gateway returned an invalid response.")
        result.setdefault("gateway_type", "HTTPGateway")
        return result


class Member1GatewayAdapter:
    """Adapter integrating directly with Member 1's in-process SecurityGateway."""

    def __init__(self, gateway: Any | None = None, llm_callable=None):
        if gateway is not None:
            self.gateway = gateway
        else:
            from security.gateway import SecurityGateway

            self.gateway = SecurityGateway(
                tool_executor=tools.execute_tool_for_gateway,
                llm_callable=llm_callable,
            )

    @staticmethod
    def is_available() -> bool:
        return (
            importlib.util.find_spec("schemas") is not None
            and importlib.util.find_spec("security.gateway") is not None
        )

    def request_tool(
        self,
        user_request: str,
        tool_name: str,
        arguments: dict[str, Any],
        request_context: dict[str, str],
        llm_callable=None,
    ) -> dict[str, Any]:
        from schemas import ToolRequest

        if llm_callable is not None and getattr(self.gateway, "llm_callable", None) is None:
            self.gateway.llm_callable = llm_callable
        req = ToolRequest(
            tool_name=tool_name,
            arguments=arguments,
            user_intent=user_request,
            user_id=str(request_context.get("user_id", "demo-user")),
            session_id=str(request_context.get("session_id", "demo-session")),
            request_id=str(request_context.get("request_id", str(uuid.uuid4()))),
        )
        resp = self.gateway.handle_tool_request(req)
        return self._normalize_response(resp)

    def resolve_approval(
        self,
        approval_id: str,
        approved: bool,
        reviewer_note: str = "",
        use_redacted: bool = False,
    ) -> dict[str, Any]:
        resp = self.gateway.resolve_approval(
            approval_id=approval_id,
            approved=approved,
            reviewer_note=reviewer_note,
            use_redacted=use_redacted,
        )
        return self._normalize_response(resp)

    @staticmethod
    def _normalize_response(resp: Any) -> dict[str, Any]:
        decision = getattr(resp.decision, "value", str(resp.decision))
        risk_level = getattr(resp.risk_level, "value", str(resp.risk_level))
        status_map = {
            "ALLOW": "EXECUTED",
            "REDACT": "EXECUTED_WITH_REDACTION",
            "BLOCK": "BLOCKED",
            "HUMAN_APPROVAL": "PENDING_APPROVAL",
        }
        status = status_map.get(decision, "BLOCKED")
        if decision == "ALLOW" and not resp.executed:
            status = "BLOCKED"

        signals: list[str] = []
        for step in getattr(resp, "security_trace", None) or []:
            details = getattr(step, "details", None) or {}
            if isinstance(details, dict):
                for sig in details.get("signals") or []:
                    if isinstance(sig, str) and sig not in signals:
                        signals.append(sig)
        if getattr(resp, "intent_check", None) and isinstance(resp.intent_check, dict):
            for sig in resp.intent_check.get("signals") or []:
                if isinstance(sig, str) and sig not in signals:
                    signals.append(sig)
        if getattr(resp, "action_binding", None) and isinstance(resp.action_binding, dict):
            for sig in resp.action_binding.get("signals") or []:
                if isinstance(sig, str) and sig not in signals:
                    signals.append(sig)

        guardian_payload = None
        if getattr(resp, "guardian_report", None) is not None:
            gr = resp.guardian_report
            guardian_payload = {
                "reason": getattr(gr, "explanation", ""),
                "threat_category": getattr(gr, "threat_category", "NONE"),
                "recommended_action": getattr(
                    getattr(gr, "recommended_action", ""), "value", getattr(gr, "recommended_action", "")
                ),
                "risk_score": getattr(gr, "risk_score", None),
                "risk_level": getattr(gr, "risk_level", None),
                "source": getattr(gr, "source", ""),
            }

        data = resp.redacted_output if decision == "REDACT" else resp.tool_output
        if isinstance(data, str):
            data = {"content": data}

        return {
            "tool": resp.tool_name,
            "status": status,
            "action": decision,
            "executed": bool(resp.executed),
            "data": data,
            "message": resp.explanation,
            "risk": {
                "risk_level": risk_level,
                "risk_score": resp.risk_score,
                "signals": signals,
            },
            "guardian": guardian_payload,
            "approval_id": getattr(resp, "approval_id", None),
            "action_fingerprint": getattr(resp, "action_fingerprint", None),
            "gateway_type": "Member1SecurityGateway",
        }


class LocalDemoGateway:
    """Synthetic gateway for local demos and unit tests; all tool execution occurs here."""

    def __init__(self, llm_callable=None):
        self.llm_callable = llm_callable
        self.audit_log: list[dict[str, Any]] = []
        self._pending_approvals: dict[str, dict[str, Any]] = {}

    def request_tool(
        self,
        user_request: str,
        tool_name: str,
        arguments: dict[str, Any],
        request_context: dict[str, str],
        llm_callable=None,
    ) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            result = {
                "tool": str(tool_name),
                "status": "BLOCKED",
                "action": "BLOCK",
                "executed": False,
                "message": "Tool arguments must be a dictionary.",
                "gateway_type": "LocalDemoGateway",
            }
            self._audit(str(tool_name), "BLOCK", False, [])
            return result

        # 1. Policy check BEFORE any tool retrieval.
        allowed = True
        if tool_name == "read_file" and (
            arguments.get("file_id") == "restricted-finance-004"
            or arguments.get("filename") == "restricted-finance-004"
        ):
            allowed = False
        if tool_name not in {"read_email", "read_file", "query_database", "send_email"}:
            allowed = False

        if not allowed:
            risk = calculate_risk(
                permission_result={"allowed": False},
                requested_tool=tool_name,
                destination=str(arguments.get("to", "")),
                original_user_request=user_request,
                tool_arguments=arguments,
                action_context=request_context,
            )
            result = {
                "tool": tool_name,
                "status": "BLOCKED",
                "action": "BLOCK",
                "executed": False,
                "message": "The demo gateway policy denied this action.",
                "risk": risk,
                "guardian": {
                    "reason": "Action blocked by gateway policy before tool execution.",
                    "recommended_action": "BLOCK",
                    "source": "POLICY_ENGINE",
                },
                "gateway_type": "LocalDemoGateway",
            }
            self._audit(tool_name, "BLOCK", False, [])
            return result

        # 2. Read authorized data or inspect proposed outbound arguments.
        if tool_name == "send_email":
            raw = dict(arguments)
            non_routing = _non_routing_arguments(tool_name, arguments)
            args_dlp = scan_and_redact_object(arguments)
            content_dlp = scan_and_redact_object(non_routing)
            content = "\n".join(
                str(arguments.get(k, "")) for k in ("subject", "body") if arguments.get(k)
            )
            dlp_for_risk = _merge_dlp_results(
                content_dlp,
                {
                    "contains_sensitive_data": content_dlp["contains_sensitive_data"],
                    "redacted": content_dlp["redacted"],
                    "findings": content_dlp["findings"],
                    "redacted_text": json.dumps(content_dlp["redacted_value"], ensure_ascii=False),
                },
            )
        else:
            try:
                raw = tools.execute_tool(tool_name, arguments)
            except (ValueError, KeyError, TypeError) as exc:
                self._audit(tool_name, "BLOCK", False, [])
                return {
                    "tool": tool_name,
                    "status": "BLOCKED",
                    "action": "BLOCK",
                    "executed": False,
                    "message": str(exc),
                    "gateway_type": "LocalDemoGateway",
                }
            content = raw.get("body", raw.get("content", "")) if isinstance(raw, dict) else ""
            args_dlp = scan_and_redact_object(arguments)
            # Exclude email envelope metadata (from/email_id) on read_email so clean
            # sender headers like team@example.test do not trigger false DLP redaction;
            # still scan subject/body/content and database records thoroughly.
            scannable_raw = (
                {k: v for k, v in raw.items() if k not in {"from", "email_id", "file_id"}}
                if isinstance(raw, dict) and tool_name in {"read_email", "read_file"}
                else raw
            )
            raw_obj_dlp = (
                scan_and_redact_object(scannable_raw)
                if isinstance(scannable_raw, dict)
                else {"contains_sensitive_data": False, "findings": []}
            )
            content_text_dlp = (
                scan_and_redact(content)
                if content
                else {"contains_sensitive_data": False, "findings": [], "redacted_text": ""}
            )
            dlp_for_risk = _merge_dlp_results(raw_obj_dlp, content_text_dlp)

        prompt = (
            detect_prompt_injection(content)
            if content
            else {"detected": False, "categories": [], "risk_score": 0}
        )

        # 3. Call Guardian ONLY with sanitized context.
        content_only_dlp = content_dlp if tool_name == "send_email" else dlp_for_risk
        guardian_request, guardian_args = _sanitize_guardian_copy(
            user_request=user_request,
            tool_name=tool_name,
            raw_args=arguments,
            redacted_args=args_dlp["redacted_value"],
            content_dlp=content_only_dlp,
            args_dlp=args_dlp,
        )
        sanitized_content = str(dlp_for_risk.get("redacted_text") or "")
        guardian = analyze_context(
            user_request=guardian_request,
            retrieved_content=sanitized_content,
            requested_tool=tool_name,
            tool_arguments=guardian_args,
            prompt_detection=prompt,
            dlp_detection=dlp_for_risk,
            llm_callable=llm_callable or self.llm_callable,
        )

        # 4. Aggregate risk using Member 3 risk engine with explicit Boolean permission.
        risk = calculate_risk(
            prompt_result=prompt,
            dlp_result=dlp_for_risk,
            permission_result={"allowed": True},
            guardian_result=guardian,
            requested_tool=tool_name,
            destination=str(arguments.get("to", "")),
            original_user_request=user_request,
            tool_arguments=arguments,
            action_context=request_context,
        )
        action = risk["recommended_action"]

        # 5. Enforce strict precedence: BLOCK > HUMAN_APPROVAL > REDACT > ALLOW.
        if action == "BLOCK" or (tool_name == "send_email" and dlp_for_risk.get("contains_sensitive_data")):
            action = "BLOCK"
        elif action == "HUMAN_APPROVAL":
            action = "HUMAN_APPROVAL"
        elif dlp_for_risk.get("contains_sensitive_data") or prompt.get("detected") or action == "REDACT":
            action = "REDACT"
        else:
            action = "ALLOW"

        if action == "BLOCK":
            result = {
                "tool": tool_name,
                "status": "BLOCKED",
                "action": "BLOCK",
                "executed": False,
                "message": "Gateway blocked the requested action.",
                "risk": risk,
                "guardian": guardian,
                "gateway_type": "LocalDemoGateway",
            }
        elif action == "HUMAN_APPROVAL":
            approval_id = f"apr_{uuid.uuid4().hex[:10]}"
            fingerprint = (risk.get("action_binding") or {}).get("fingerprint") or canonical_action_fingerprint(
                tool_name, arguments, request_context
            )
            self._pending_approvals[approval_id] = {
                "approval_id": approval_id,
                "status": "PENDING",
                "user_request": user_request,
                "tool_name": tool_name,
                "arguments": deepcopy(arguments),
                "request_context": deepcopy(request_context),
                "fingerprint": fingerprint,
                "risk": risk,
                "guardian": guardian,
            }
            result = {
                "tool": tool_name,
                "status": "PENDING_APPROVAL",
                "action": "HUMAN_APPROVAL",
                "executed": False,
                "approval_id": approval_id,
                "action_fingerprint": fingerprint,
                "message": "Human approval is required; no tool was executed.",
                "risk": risk,
                "guardian": guardian,
                "gateway_type": "LocalDemoGateway",
            }
        elif action == "REDACT":
            if tool_name == "send_email":
                result = {
                    "tool": tool_name,
                    "status": "PENDING_APPROVAL",
                    "action": "HUMAN_APPROVAL",
                    "executed": False,
                    "message": "Outbound redaction requires explicit human approval.",
                    "risk": risk,
                    "guardian": guardian,
                    "gateway_type": "LocalDemoGateway",
                }
            else:
                verified, safe = _redact_and_verify_payload(raw, bool(prompt.get("detected")))
                if not verified:
                    result = {
                        "tool": tool_name,
                        "status": "BLOCKED",
                        "action": "BLOCK",
                        "executed": False,
                        "message": "Redaction verification failed; content withheld.",
                        "risk": risk,
                        "guardian": guardian,
                        "gateway_type": "LocalDemoGateway",
                    }
                else:
                    result = {
                        "tool": tool_name,
                        "status": "EXECUTED_WITH_REDACTION",
                        "action": "REDACT",
                        "executed": True,
                        "data": safe,
                        "message": "Gateway returned transformed and rescanned content only.",
                        "risk": risk,
                        "guardian": guardian,
                        "gateway_type": "LocalDemoGateway",
                    }
        else:
            if tool_name == "send_email":
                try:
                    raw = tools.execute_tool(tool_name, arguments)
                except (ValueError, KeyError, TypeError) as exc:
                    result = {
                        "tool": tool_name,
                        "status": "BLOCKED",
                        "action": "BLOCK",
                        "executed": False,
                        "message": str(exc),
                        "risk": risk,
                        "guardian": guardian,
                        "gateway_type": "LocalDemoGateway",
                    }
                else:
                    result = {
                        "tool": tool_name,
                        "status": "EXECUTED",
                        "action": "ALLOW",
                        "executed": True,
                        "data": raw,
                        "message": "Gateway permitted the simulated email.",
                        "risk": risk,
                        "guardian": guardian,
                        "gateway_type": "LocalDemoGateway",
                    }
            else:
                result = {
                    "tool": tool_name,
                    "status": "EXECUTED",
                    "action": "ALLOW",
                    "executed": True,
                    "data": raw,
                    "message": "Gateway permitted the tool.",
                    "risk": risk,
                    "guardian": guardian,
                    "gateway_type": "LocalDemoGateway",
                }
        self._audit(tool_name, result["action"], result["executed"], dlp_for_risk.get("findings", []))
        return result

    def resolve_approval(
        self,
        approval_id: str,
        approved: bool,
        arguments_override: dict[str, Any] | None = None,
        context_override: dict[str, str] | None = None,
        reviewer_note: str = "",
    ) -> dict[str, Any]:
        """Resolve a pending human approval with SHA-256 action binding verification."""
        record = self._pending_approvals.get(approval_id)
        if not record:
            return {
                "tool": "gateway",
                "status": "BLOCKED",
                "action": "BLOCK",
                "executed": False,
                "message": f"Unknown approval ID: {approval_id}.",
                "gateway_type": "LocalDemoGateway",
            }
        if record["status"] != "PENDING":
            return {
                "tool": record["tool_name"],
                "status": "BLOCKED",
                "action": "BLOCK",
                "executed": False,
                "approval_id": approval_id,
                "message": f"Approval {approval_id} was already resolved ({record['status']}); replay blocked.",
                "gateway_type": "LocalDemoGateway",
            }

        tool_name = record["tool_name"]
        if not approved:
            record["status"] = "REJECTED"
            self._audit(tool_name, "BLOCK", False, [])
            return {
                "tool": tool_name,
                "status": "BLOCKED",
                "action": "BLOCK",
                "executed": False,
                "approval_id": approval_id,
                "message": f"Human reviewer rejected the action. {reviewer_note}".strip(),
                "risk": record["risk"],
                "guardian": record["guardian"],
                "gateway_type": "LocalDemoGateway",
            }

        chosen_args = arguments_override if arguments_override is not None else record["arguments"]
        chosen_ctx = context_override if context_override is not None else record["request_context"]

        # Verify action binding: reject if arguments or context changed after approval.
        binding = validate_action_binding(
            original_user_request=record["user_request"],
            requested_tool=tool_name,
            tool_arguments=chosen_args,
            approved_action_fingerprint=record["fingerprint"],
            action_context=chosen_ctx,
        )
        if not binding.get("approved"):
            record["status"] = "FAILED"
            self._audit(tool_name, "BLOCK", False, [])
            return {
                "tool": tool_name,
                "status": "BLOCKED",
                "action": "BLOCK",
                "executed": False,
                "approval_id": approval_id,
                "action_binding": binding,
                "message": f"Action binding rejected execution: {binding.get('reason')}",
                "risk": record["risk"],
                "guardian": record["guardian"],
                "gateway_type": "LocalDemoGateway",
            }

        # Re-verify DLP and risk engine before consuming approval and executing.
        non_routing = _non_routing_arguments(tool_name, chosen_args)
        content_dlp = scan_and_redact_object(non_routing)
        if content_dlp.get("contains_sensitive_data"):
            record["status"] = "FAILED"
            self._audit(tool_name, "BLOCK", False, content_dlp.get("findings", []))
            return {
                "tool": tool_name,
                "status": "BLOCKED",
                "action": "BLOCK",
                "executed": False,
                "approval_id": approval_id,
                "message": "Sensitive outbound content cannot be executed even after approval.",
                "risk": record["risk"],
                "guardian": record["guardian"],
                "gateway_type": "LocalDemoGateway",
            }

        record["status"] = "EXECUTED"
        try:
            raw = tools.execute_tool(tool_name, chosen_args)
        except (ValueError, KeyError, TypeError) as exc:
            record["status"] = "FAILED"
            self._audit(tool_name, "BLOCK", False, [])
            return {
                "tool": tool_name,
                "status": "BLOCKED",
                "action": "BLOCK",
                "executed": False,
                "approval_id": approval_id,
                "message": str(exc),
                "gateway_type": "LocalDemoGateway",
            }

        self._audit(tool_name, "ALLOW", True, [])
        return {
            "tool": tool_name,
            "status": "EXECUTED",
            "action": "ALLOW",
            "executed": True,
            "approval_id": approval_id,
            "action_fingerprint": record["fingerprint"],
            "action_binding": binding,
            "data": raw,
            "message": f"Human-approved action executed after exact action-binding verification. {reviewer_note}".strip(),
            "risk": record["risk"],
            "guardian": record["guardian"],
            "gateway_type": "LocalDemoGateway",
        }

    def _audit(self, tool: str, action: str, executed: bool, findings: list[dict[str, Any]]):
        self.audit_log.append(
            {
                "tool": tool,
                "action": action,
                "executed": executed,
                "finding_types": [x.get("type") for x in findings if isinstance(x, dict)],
            }
        )
