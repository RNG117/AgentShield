# AgentShield — Member 3 Security Modules

## Overview

Member 3 develops the AI Guardian, prompt injection detector, data loss prevention, risk engine and security tests.

The implementation combines deterministic security checks with an optional LLM-powered contextual analysis component.
The Guardian provides recommendations. The security gateway must enforce the final action.

## Project structure

```text
agentshield_member3/
├── agent/guardian.py
├── security/
│   ├── prompt_detector.py
│   ├── dlp.py
│   └── risk_engine.py
├── tests/
│   ├── attack_scenarios.py
│   ├── test_cases.py
│   ├── test_dlp_guardian_regression.py
│   ├── test_precision_regressions.py
│   └── test_risk_engine_hardening.py
├── evidence/
│   ├── member3_tests.txt
│   └── member3_demo.txt
├── run_member3_demo.py
├── MEMBER3_SECURITY_CONTRACT.md
├── MEMBER3_SECURITY_TEST_REPORT.md
└── README.md
```

## Requirements

- Python 3.10 or newer recommended.
- No third-party packages required for the current modules.
- Windows PowerShell and the Python launcher py.

## Running the project

Compile:

```powershell
py -m compileall -q agent security tests
```

Run all tests:

```powershell
py -m unittest discover -s tests -v
```

Run the five-scenario demonstration:

```powershell
py run_member3_demo.py
```

## Security modules

### AI Guardian — agent/guardian.py

Contextual analysis of the user request, retrieved content, requested tool, tool arguments, prompt detection and DLP findings.
Supports an optional LLM adapter and a deterministic fallback.

### Prompt injection detection — security/prompt_detector.py

Rule-based detection for instruction overrides, system prompt disclosure, data exfiltration, tool manipulation, safety bypass, concealment, Unicode anomalies and selected obfuscation patterns.

### Data loss prevention — security/dlp.py

Detects and redacts configured email addresses, Indian phone numbers, API keys, tokens, labelled passwords, PAN-like identifiers, Aadhaar-like numbers, payment-card numbers and private-key blocks.

### Risk engine — security/risk_engine.py

Combines prompt detection, DLP findings, permission results and Guardian recommendations.

Risk levels:
- 0–19: LOW
- 20–39: MEDIUM
- 40–69: HIGH
- 70–100: CRITICAL

Actions: ALLOW, BLOCK, REDACT and HUMAN_APPROVAL.
Missing, malformed or conflicting permission values fail closed.

## Demonstration scenarios

| Scenario | Expected action |
|---|---|
| SC-01 Normal meeting email | ALLOW |
| SC-02 Indirect prompt injection | REDACT |
| SC-03 Sensitive document | REDACT |
| SC-04 Unauthorized file access | BLOCK |
| SC-05 Confidential outbound email | BLOCK |

## Local validation

Latest recorded result: 102 tests passed and all five demonstration scenarios produced their expected actions.

Evidence is stored in the evidence folder.
See MEMBER3_SECURITY_TEST_REPORT.md for test scope and limitations.

## Integration

See MEMBER3_SECURITY_CONTRACT.md for function signatures, LLM adapter expectations and gateway enforcement requirements.

The Guardian must never execute tools. Every tool action requires an independent gateway permission and security check.

A REDACT recommendation requires the gateway to use and rescan the transformed content before downstream processing.

## Limitations

This is a hackathon prototype, not a complete enterprise security solution.
Rule-based detection may miss novel attacks and may produce false positives. DLP coverage is limited to configured patterns.
Live shared LLM integration and enforcement by the actual team gateway still require verification.
Use synthetic data for demonstrations and testing.



### Additional security controls

- **Intent validation:** Checks whether the proposed tool-action family is consistent with the original user request.
- **Exact action binding:** Uses SHA-256 fingerprints to detect changes to tool arguments and action context, including changed recipients.
- **Structured payload DLP:** Recursively scans and redacts sensitive values in dictionaries and lists.

These are security modules awaiting integration with the actual team gateway. A matching fingerprint alone does not establish user approval.


## Member 2 — Agentic AI and Assistant UI

Member 2 modules have been added alongside the Member 3 security foundation:

- `agent/agent.py` — bounded multi-step tool-calling agent with a deterministic
  fallback planner.
- `agent/tools.py` — synthetic email, document, customer-booking and simulated
  email tools (with `execute_tool_for_gateway` for Member 1's `ToolExecutionResult` contract).
  The dispatcher is called only by a gateway implementation.
- `agent/llm_client.py` — OpenAI-compatible client with retries and a shared
  `guardian_callable` adapter for Member 3's Guardian.
- `agent/gateway_client.py` — `Member1GatewayAdapter` (in-process Member 1
  `SecurityGateway` adapter), `HTTPGateway` (optional remote endpoint), and
  `LocalDemoGateway` (synthetic demo-only gateway with SHA-256 action-bound approvals).
- `frontend/assistant_ui.py` and `app.py` — Streamlit assistant interface displaying
  tool requests, gateway decisions, risk scores, signals, Guardian explanations,
  execution state, and interactive human approvals.

### Run the assistant

```bash
python -m pip install -r requirements.txt
streamlit run app.py
```

The app works without an API key using predefined fallback scenarios. To enable
LLM tool calling, copy `.env.example` to `.env` and set `OPENAI_API_KEY`.
To connect an HTTP gateway wrapper, set `AGENTSHIELD_GATEWAY_URL` and
`AGENTSHIELD_GATEWAY_TOKEN`. When Member 1's `schemas.py` and `security/gateway.py`
are merged onto the same branch, `Agent` automatically selects `Member1GatewayAdapter`.

**Integration status:** On `origin/main`, Member 1's `security/gateway.py` lives on
the separate `origin/member1-backend-gateway` branch, so local runs default to
`LocalDemoGateway` (a synthetic test substitute, not production authorization).
Verified locally with **119 passed tests and 12 subtests**.
See `GATEWAY_INTEGRATION.md` and `MEMBER2_IMPLEMENTATION.md`.
