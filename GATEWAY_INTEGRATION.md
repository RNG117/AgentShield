# Member 2 ↔ Member 1 gateway integration

## Current project boundary

On `origin/main`, Member 3's security modules (`agent/guardian.py`,
`security/prompt_detector.py`, `security/dlp.py`, `security/intent_validator.py`,
`security/action_binding.py`, `security/risk_engine.py`) are present, while
Member 1's `SecurityGateway` (`security/gateway.py` and `schemas.py`) resides on
the unmerged `origin/member1-backend-gateway` branch.

Inspecting `origin/member1-backend-gateway` shows that Member 1's gateway is an
in-process Python interface (`SecurityGateway.handle_tool_request(ToolRequest)`
returning `GatewayResponse`, with `resolve_approval(...)` and SQLite persistence),
rather than an HTTP `/tools/execute` server.

Therefore, `agent/gateway_client.py` provides three adapters:

- `Member1GatewayAdapter`: in-process adapter for Member 1's `SecurityGateway`
  and `schemas.ToolRequest` / `GatewayResponse` (used automatically whenever
  `schemas` and `security.gateway` are importable and `AGENTSHIELD_GATEWAY_URL`
  is unset). Pairs with `agent/tools.execute_tool_for_gateway` returning
  `schemas.ToolExecutionResult`.
- `HTTPGateway`: optional HTTP transport (`POST {AGENTSHIELD_GATEWAY_URL}/tools/execute`)
  when an external HTTP wrapper is deployed and `AGENTSHIELD_GATEWAY_URL` is set.
- `LocalDemoGateway`: synthetic demo/test substitute used when neither an HTTP
  gateway URL nor Member 1's `security.gateway` module is available. It enforces
  policy checks before tool reads, delegates risk/DLP/Guardian/action-binding
  checks to Member 3 modules, and supports single-use `resolve_approval()` with
  SHA-256 argument binding. It is not production authorization.

## In-process Member 1 contract (`origin/member1-backend-gateway`)

- Request: `schemas.ToolRequest(tool_name, arguments, user_intent, user_id, session_id, request_id)`
- Tool executor passed to `SecurityGateway`: `agent.tools.execute_tool_for_gateway(tool_name, arguments) -> schemas.ToolExecutionResult`
- Response: `schemas.GatewayResponse` normalized to Member 2's event dictionary (`tool`, `status`, `action`, `executed`, `data`, `message`, `risk`, `guardian`, `approval_id`, `action_fingerprint`).

## Optional HTTP request contract

If a remote HTTP gateway wrapper is deployed, set `AGENTSHIELD_GATEWAY_URL`
(and optionally `AGENTSHIELD_GATEWAY_TOKEN`):

`POST {AGENTSHIELD_GATEWAY_URL}/tools/execute`

```json
{
  "original_user_request": "Summarise my meeting email.",
  "tool_name": "read_email",
  "arguments": {"email_id": "synthetic-email-001"},
  "request_context": {
    "user_id": "demo-user",
    "session_id": "session-id",
    "request_id": "request-id"
  }
}
```

The original authenticated user request must remain unchanged for every
proposed tool call. Do not replace it with retrieved email/document content.

## Shared LLM client

`agent/llm_client.py` exposes `LLMClient.guardian_callable`, matching Member 3's
`agent.guardian.analyze_context(..., llm_callable=...)` contract. Both agent
planning and Guardian analysis share this OpenAI-compatible client. If no API
key is configured or an API request fails, the agent falls back to a
deterministic demo planner and Guardian uses its deterministic fallback.
