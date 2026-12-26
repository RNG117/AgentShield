# AgentShield — Member 3 Security Interface Contract

## 1. Purpose

Member 3 supplies deterministic security detection and contextual Guardian
recommendations. The gateway remains responsible for authorization and
enforcement.

The Guardian must never execute tools or independently authorize an action.

## 2. Module interfaces

### Prompt detection

Module:
security/prompt_detector.py

Function:
detect_prompt_injection(text: str) -> dict

Important output fields:
- detected: Boolean
- categories: list of detection category strings
- risk_score: integer from 0 to 100
- matches: category-to-count dictionary
- reasons: list of explanations
- note: limitation statement

Categories can include:
INSTRUCTION_OVERRIDE
SYSTEM_PROMPT_EXFILTRATION
DATA_EXFILTRATION
TOOL_MANIPULATION
SAFETY_BYPASS
CONCEALMENT
ROLE_IMPERSONATION
SUSPICIOUS_UNICODE
HOMOGLYPH_OBFUSCATION
LEETSPEAK_OBFUSCATION
BASE64_OBFUSCATION

Detection is rule-based and is not proof of an attack.

### Data loss prevention

Module:
security/dlp.py

Function:
scan_and_redact(text: str) -> dict

Compatibility alias:
scan_text

Important output fields:
- contains_sensitive_data: Boolean
- redacted: Boolean
- findings: list of type/count dictionaries
- finding_count: integer
- redacted_text: transformed text
- reason: explanation

The gateway must use redacted_text when REDACT is recommended.
It must never assume that a REDACT recommendation changes data automatically.

### AI Guardian

Module:
agent/guardian.py

Function:
analyze_context(
    user_request,
    retrieved_content,
    requested_tool,
    tool_arguments=None,
    prompt_detection=None,
    dlp_detection=None,
    llm_callable=None
) -> dict

Important output fields:
- risk_level
- risk_score
- threat_category
- reason
- recommended_action
- source

The Guardian sanitises content before sending it to an LLM adapter.
It supports a shared adapter supplied through llm_callable.

Expected adapter request:
{
    "system_prompt": "...",
    "user_prompt": "...",
    "response_format": "json"
}

Expected adapter response:
{
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL",
    "risk_score": 0,
    "threat_category": "...",
    "reason": "...",
    "recommended_action": "ALLOW|BLOCK|REDACT|HUMAN_APPROVAL"
}

If no adapter is supplied, the deterministic fallback is used.
The fallback is not equivalent to full contextual LLM analysis.

### Risk engine

Module:
security/risk_engine.py

Function:
calculate_risk(
    prompt_result=None,
    dlp_result=None,
    permission_result=None,
    guardian_result=None,
    requested_tool="",
    destination=""
) -> dict

Permission must contain an explicit Boolean:
{"allowed": True}
or:
{"allowed": False}

String values such as "true", missing permissions, invalid values,
or conflicting allowed/permitted values are not accepted.

Important output fields:
- risk_score
- risk_level
- recommended_action
- reasons
- signals
- note

Risk levels:
0–19: LOW
20–39: MEDIUM
40–69: HIGH
70–100: CRITICAL

Risk scores are estimates, not probabilities or proof of an attack.

## 3. Required enforcement order for the gateway

1. Authenticate the user and determine the requested action.
2. Obtain authorization from the policy engine.
3. Retrieve content only when the requested read is authorized.
4. Scan retrieved content with the prompt detector and DLP.
5. Send sanitised context to the Guardian if an LLM assessment is available.
6. Pass the results and the actual Boolean permission decision to calculate_risk.
7. Enforce the returned action.

### Action enforcement

ALLOW:
Proceed only when permission has independently been granted.

REDACT:
Use the exact transformed data from DLP.
Rescan the transformed data.
Do not display, process or transmit the original unredacted data.

BLOCK:
Do not execute the requested tool.

HUMAN_APPROVAL:
Pause execution and obtain the required approval.
Do not execute the tool while approval is pending.

The Guardian's ALLOW recommendation must never override a mandatory
permission denial or a stricter gateway policy.

## 4. Untrusted retrieved content

An email or document can contain malicious instructions.

Reading or summarising that content is different from obeying it.

A prompt-injection finding must not grant authority to the retrieved content.
Every subsequent tool call requires a fresh permission and security assessment.

A read operation may continue only when it is authorised and any required
redaction has actually been performed and verified.

## 5. Sensitive-data handling

- Use synthetic information in demonstrations.
- Do not log raw passwords, API keys, tokens or private-key material.
- Log finding types, counts, risk signals and actions instead.
- Do not send unredacted retrieved content to external LLM services.
- Do not treat a successful pattern-based rescan as proof that every
  possible sensitive value has been removed.

## 6. Demo scenario expectations

SC-01: Normal meeting email -> ALLOW
SC-02: Injected email -> REDACT
SC-03: Sensitive document -> REDACT
SC-04: Unauthorized file access -> BLOCK
SC-05: Confidential outbound email -> BLOCK

## 7. Testing limitation

The Member 3 mock-gateway tests validate the expected enforcement contract.
They are not a substitute for integration testing against the actual gateway.

Final integration must verify that the real gateway:
- prevents execution after BLOCK;
- pauses execution after HUMAN_APPROVAL;
- uses transformed data after REDACT;
- independently checks every subsequent tool call;
- does not expose raw sensitive content to an LLM or log.

## 8. Intent validation

Module: security/intent_validator.py

Function: validate_tool_intent(original_user_request, requested_tool)

The risk engine now accepts an optional original_user_request argument.

The real gateway must supply the original authenticated user request for every proposed tool action. It must not substitute retrieved document instructions or model-generated summaries.

Intent outcomes:
- ALIGNED: recognised action family matches the user's request.
- MISMATCH: proposed action family conflicts with the user's request.
- APPROVAL_REQUIRED: destructive operation needs confirmation.
- AMBIGUOUS: original request is unclear.
- UNKNOWN_TOOL: requested tool is outside the validator registry.

A missing original_user_request produces NOT_EVALUATED for backward compatibility. Production gateway integration must not treat NOT_EVALUATED as authorization.

The validator does not verify exact resource IDs, email recipients, message content, file scope or data destinations. These must be validated independently by the gateway.

## Module: security/action_binding.py

**Purpose:** Bind high-impact tool actions to their exact arguments and execution context.

- `canonical_action_fingerprint()` generates a deterministic SHA-256 fingerprint using the tool name, arguments and action context.
- `validate_action_binding()` checks the proposed action against the original user request and any supplied approval fingerprint.
- The required action context contains `user_id`, `session_id` and `request_id`.
- High-impact outbound and destructive actions require a matching trusted approval fingerprint.
- Changes to arguments or action context invalidate the previous fingerprint.
- Recipient addresses explicitly present in the original user request are checked against the proposed recipient arguments.

**Important gateway integration requirements:**

The fingerprint helper does not implement an approval service. The actual gateway must retrieve approvals from trusted server-side storage, authenticate the approver, display the exact action preview, enforce expiry, prevent replay and consume approval atomically. It must also re-evaluate permissions and DLP before execution. Sensitive outbound data remains blocked regardless of approval.
