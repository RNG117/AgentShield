# AgentShield — Team Integration Contract (Share This First)

> **Owner:** Member 1 (Backend, Security Gateway & Dashboard Integration)  
> **Single Source of Truth:** [`schemas.py`](schemas.py)

This document locks the exact **file structure** and **function signatures** connecting Member 1, Member 2, and Member 3. Once we agree on this, all three of us can build in parallel without blocking each other.

---

## 1. Repository Layout

```text
hackathon ai/
├── schemas.py                 # [Member 1] Shared data contracts (DO NOT rename fields)
├── INTEGRATION_CONTRACT.md    # [Member 1] This handoff guide
├── security/
│   ├── gateway.py             # [Member 1] Central security gateway (ONLY path to tools)
│   ├── policy_engine.py       # [Member 1] Deterministic RBAC & policy rules
│   ├── prompt_injection.py    # [Member 3] Prompt injection & Unicode scanner
│   ├── dlp.py                 # [Member 3] Sensitive data detection & redaction
│   └── guardian.py            # [Member 3] AI Guardian contextual risk analyzer
├── database/
│   └── database.py            # [Member 1] SQLite audit logs & atomic approvals
├── agent/                     # [Member 2] Demo AI agent + simulated tools
│   ├── ai_agent.py
│   └── tools.py
└── frontend/
    ├── dashboard.py           # [Member 1] Security monitoring & Approval Centre
    └── app.py                 # [Member 2 / Shared] Main Streamlit app (Chat + Scenarios + Tabs)
```

---

## 2. What Member 2 (AI Agent, Tools & Chat UI) Must Know

### A. Calling the Security Gateway (NEVER call tools directly!)
Whenever your AI agent decides to use a tool, wrap the request in `ToolRequest` and pass it to Member 1's gateway:

```python
from schemas import ToolRequest, AgentRole, ToolName
from security.gateway import SecurityGateway

gateway = SecurityGateway()

req = ToolRequest(
    tool_name=ToolName.READ_DOCUMENT.value,
    arguments={"filename": "meeting_notes.txt"},
    user_intent="Read the meeting document and tell me the meeting date.",
    agent_role=AgentRole.ASSISTANT_SUPPORT.value,
    session_id="sess_demo_01",
)

response = gateway.handle_tool_request(req)
# response is a GatewayResponse:
# - response.decision      -> ALLOW | BLOCK | REDACT | HUMAN_APPROVAL
# - response.risk_score    -> 0 to 100
# - response.risk_level    -> LOW | MEDIUM | HIGH | CRITICAL
# - response.explanation   -> human-readable reason for the UI
# - response.executed      -> True only if tool actually ran
# - response.tool_output   -> tool result (already scanned for prompt injection!)
# - response.redacted_output -> masked text if REDACT applied
# - response.approval_id   -> set if paused for HUMAN_APPROVAL
# - response.security_trace -> list of TraceStep objects for UI expander
```

### B. Tool Executor Function Member 2 Provides to the Gateway
Please expose one clean dispatcher function in `agent/tools.py`:

```python
from schemas import ToolExecutionResult

def execute_tool(tool_name: str, arguments: dict) -> ToolExecutionResult:
    """
    Runs the requested simulated tool and returns ToolExecutionResult.
    Set is_untrusted_source=True for emails, documents, and web content.
    """
```

**Agreed Tool Names (`ToolName` enum in `schemas.py`):**
- `read_email` — args: `{"email_id": str}`
- `read_document` — args: `{"filename": str}`
- `query_database` — args: `{"query": str}`
- `send_email` — args: `{"to": str, "subject": str, "body": str}`
- `search_web` — args: `{"query": str}`

**Agreed Agent Roles (`AgentRole` enum in `schemas.py`):**
- `assistant_basic`
- `assistant_support`
- `assistant_admin`

---

## 3. What Member 3 (Injection Scanner, DLP & AI Guardian) Must Provide

### A. Prompt Injection Scanner (`security/prompt_injection.py`)
```python
from schemas import InjectionReport

def scan_input(text: str, source: str = "unknown") -> InjectionReport:
    """
    Scans untrusted text (emails, docs, web text, tool outputs) for:
    - Instruction override / prompt injection patterns
    - Suspicious commands / data exfiltration prompts
    - Hidden / zero-width / bidirectional Unicode characters
    Returns InjectionReport.
    """
```

### B. DLP Scanner (`security/dlp.py`)
```python
from schemas import DLPReport

def scan_dlp(payload: str) -> DLPReport:
    """
    Scans outgoing tool arguments or returned content for:
    - Emails, phone numbers, SSNs, credit cards, API keys, passwords
    Returns DLPReport with `redacted_text` already masked.
    """
```

### C. AI Guardian (`security/guardian.py`)
```python
from schemas import GuardianReport, ToolRequest

def analyze_intent(
    user_intent: str,
    tool_request: ToolRequest,
    findings: dict,
) -> GuardianReport:
    """
    Compares the user's original intent against the requested tool action
    and upstream findings ({'policy': ..., 'injection': ..., 'dlp': ...}).

    IMPORTANT: Guardian ONLY analyzes and recommends (`recommended_action`).
    Member 1's Policy Engine + Gateway enforce the final decision.
    """
```

> **Note:** Until Member 3 finishes these three functions, `security/gateway.py` will include clean fallback stubs so the entire system can still run and be tested right away.

---

## 4. Decision Precedence (Enforced by Member 1's Gateway)

1. **`BLOCK`** — Any deterministic policy/RBAC violation or high-confidence injection exfiltration. *(Overrides everything, even Guardian.)*
2. **`HUMAN_APPROVAL`** — Risky/sensitive operations (e.g., external `send_email` with PII) paused in SQLite until a human clicks Approve or Reject.
3. **`REDACT`** — Sensitive data masked before returning or executing when policy allows redacted output.
4. **`ALLOW`** — Safe and authorized; tool executes normally.

---

## 5. Quick Rules to Avoid Merge Conflicts

- Only **Member 1** edits `schemas.py` (ping the group first if you need a new field).
- Only call tools through `gateway.handle_tool_request(...)`.
- Always return the exact dataclasses from `schemas.py` — do not return random dicts with different key names.
- Never commit API keys; use `.env` locally and Streamlit Secrets on deployment.
