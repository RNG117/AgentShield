# Member 2 implementation notes

## Added and updated modules
- `agent/agent.py`: bounded multi-step tool-calling loop, gateway routing (`HTTPGateway`, `Member1GatewayAdapter`, or `LocalDemoGateway`), and deterministic fallback planner.
- `agent/tools.py`: synthetic email, file, customer-booking, and simulated email tools, plus `execute_tool_for_gateway()` returning `schemas.ToolExecutionResult` when Member 1's `schemas.py` is present. The dispatcher is called only by a gateway implementation.
- `agent/llm_client.py`: OpenAI-compatible client with retries, malformed-response protection, and shared `guardian_callable` adapter for Member 3's Guardian.
- `agent/gateway_client.py`: `Member1GatewayAdapter` (in-process Member 1 contract), `HTTPGateway` (optional remote endpoint), and hardened `LocalDemoGateway` (policy check before reads, strict `BLOCK > HUMAN_APPROVAL > REDACT > ALLOW` precedence, DLP object rescanning, and SHA-256 action-bound `resolve_approval`).
- `frontend/assistant_ui.py` and `app.py`: Streamlit assistant UI displaying user requests, agent responses, requested tools, gateway decision badges (`ALLOW` / `REDACT` / `HUMAN_APPROVAL` / `BLOCK`), risk scores, security signals, Guardian explanations, execution status, quick synthetic demo prompts, and interactive Human Approval buttons.
- `tests/test_member2_agent.py` and `tests/test_assistant_ui.py`: security, integration, contract-adapter, LLM fallback, action-binding tamper, and headless Streamlit `AppTest` UI tests.
- `.env.example`, `requirements.txt`, `GATEWAY_INTEGRATION.md`.

## Security invariants
1. The agent never imports or calls `agent.tools.execute_tool` directly.
2. Every proposed tool action is routed through a gateway adapter.
3. Policy denials execute zero tools and report `risk_score=100` (`CRITICAL`).
4. `BLOCK` and `HUMAN_APPROVAL` never execute the target tool.
5. `REDACT` applies Member 3 DLP object redaction and prompt-injection quarantine, rescans the transformed payload before return, and fails closed (`BLOCK`) if sensitive patterns remain.
6. No real email is sent; `send_email` is a synthetic simulation and cannot execute if arguments or context change after approval (`validate_action_binding`).
7. Guardian receives only DLP-sanitized context; raw secrets are never sent to the LLM.
8. `LocalDemoGateway` is a local demo/test substitute, not Member 1's production SQLite-backed `SecurityGateway`.

## Installation & Run
```bash
python -m pip install -r requirements.txt
streamlit run app.py
```

### Environment variables (see `.env.example`)
- `OPENAI_API_KEY`: optional OpenAI-compatible API key (empty = deterministic fallback).
- `OPENAI_MODEL`: model name (default `gpt-4o-mini`).
- `OPENAI_BASE_URL`: OpenAI-compatible base URL (default `https://api.openai.com/v1`).
- `AGENTSHIELD_GATEWAY_URL`: optional remote HTTP gateway base URL.
- `AGENTSHIELD_GATEWAY_TOKEN`: optional bearer token for remote HTTP gateway.

Never commit `.env` or real credentials.

## Integration status & limitations
- **Member 3 integration:** Verified live against `agent/guardian.py`, `security/prompt_detector.py`, `security/dlp.py`, `security/intent_validator.py`, `security/action_binding.py`, and `security/risk_engine.py`.
- **Member 1 gateway integration:** `Member1GatewayAdapter` matches `origin/member1-backend-gateway`'s `SecurityGateway` and `schemas.py` contract (verified via unit contract test). Live combined execution awaits merging `origin/member1-backend-gateway` with this branch.
- **LLM integration:** Verified via `LLMClient` error/fallback tests and mocked `guardian_callable`; live external OpenAI API calls were not run because `OPENAI_API_KEY` is unset in `.env`.
- **Verified tests:** `pytest` passed **119 tests and 12 subtests** (including 102 Member 3 security tests, 14 Member 2 security/gateway/LLM/contract tests, and 3 Streamlit `AppTest` UI tests).
