# AgentShield — OWASP Security Mapping

Date: 27 December 2026

## Reference frameworks

- OWASP Top 10 for Agentic Applications 2026
  https://genai.owasp.org/top-10-for-agentic-applications-2026/
- OWASP Top 10 for Web Applications 2025
  https://owasp.org/projects/Top-ten

## Agentic AI risk mapping

| OWASP category | AgentShield controls | Status |
|---|---|---|
| ASI01 Agent Goal Hijack | Prompt detector, untrusted content handling, intent validator | Partial |
| ASI02 Tool Misuse and Exploitation | Tool registry, DLP, risk engine, action-family validation | Partial |
| ASI03 Identity and Privilege Abuse | Strict permission validation and fail-closed decisions | Partial |
| ASI04 Agentic Supply Chain Vulnerabilities | No provenance or tool-integrity control yet | Not implemented |
| ASI05 Unexpected Code Execution | No dedicated execution sandbox yet | Not implemented |
| ASI06 Memory and Context Poisoning | Per-request untrusted-content treatment; no persistent-memory protection | Partial |
| ASI07 Insecure Inter-Agent Communication | No authenticated inter-agent protocol implemented | Not implemented |
| ASI08 Cascading Failures | No dedicated circuit breaker or workflow-wide containment | Not implemented |
| ASI09 Human-Agent Trust Exploitation | Destructive-action approval recommendations; no transaction-bound approval yet | Partial |
| ASI10 Rogue Agents | No dedicated agent-drift monitoring | Not implemented |

## LLM application risks

- LLM01 Prompt Injection: rule-based prompt detection and contextual Guardian analysis.
- LLM02 Sensitive Information Disclosure: DLP, recursive payload scanning and redaction.
- LLM06 Excessive Agency: action-family intent checks, tool registry and risk decisions.

These controls provide partial mitigation and must be verified in the complete application.

## Web application risks

- A01 Broken Access Control: Member 3 checks explicit permission results, but actual resource-level authorization belongs in the gateway.
- A09 Security Logging and Monitoring Failures: Member 3 returns structured reasons and signals, but the real audit pipeline remains a team integration responsibility.

## Important limitations

An OWASP mapping does not mean the project is OWASP compliant or certified.
Intent classification is heuristic and does not validate exact recipient, resource or payload scope.
Permission validation in the risk engine is not a replacement for authentication, authorization or identity management.
Human-approval recommendations do not establish a secure approval workflow by themselves.
Mock-gateway tests do not establish that the actual gateway enforces the required controls.

## Evidence

- evidence/member3_tests.txt
- evidence/member3_demo.txt
- MEMBER3_SECURITY_TEST_REPORT.md
